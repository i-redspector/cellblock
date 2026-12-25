package container

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Mounts are handled as descriptors, with the calls that came with Linux 5.2.
// A mount can then be made while the host's files are visible, and put in its
// place after they are gone.

// newMount creates a file system and returns it as a detached mount.
func newMount(fstype string, attrs int, options ...string) (int, error) {
	fail := func(err error) (int, error) { return -1, fmt.Errorf("mount %s: %w", fstype, err) }
	fd, err := unix.Fsopen(fstype, unix.FSOPEN_CLOEXEC)
	if err != nil {
		return fail(err)
	}
	defer unix.Close(fd)
	for _, o := range options {
		if key, value, ok := strings.Cut(o, "="); ok {
			err = unix.FsconfigSetString(fd, key, value)
		} else {
			err = unix.FsconfigSetFlag(fd, key)
		}
		if err != nil {
			return fail(fmt.Errorf("%s: %w", o, err))
		}
	}
	if err := unix.FsconfigCreate(fd); err != nil {
		// The kernel says more in the context's log than in the errno.
		b := make([]byte, 1024)
		if n, _ := unix.Read(fd, b); n > 0 {
			err = fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(b[:n])))
		}
		return fail(err)
	}
	m, err := unix.Fsmount(fd, unix.FSMOUNT_CLOEXEC, attrs)
	if err != nil {
		return fail(err)
	}
	return m, nil
}

// copyMount returns a detached mount of the tree at path.
func copyMount(name string, attrs uint64, recursive bool, userns *os.File) (int, error) {
	flags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC)
	setFlags := uint(unix.AT_EMPTY_PATH)
	if recursive {
		flags |= unix.AT_RECURSIVE
		setFlags |= unix.AT_RECURSIVE
	}
	fd, err := unix.OpenTree(unix.AT_FDCWD, name, flags)
	if err != nil {
		return -1, &fs.PathError{Op: "open_tree", Path: name, Err: err}
	}
	a := unix.MountAttr{Attr_set: attrs}
	if userns != nil {
		a.Attr_set |= unix.MOUNT_ATTR_IDMAP
		a.Userns_fd = uint64(userns.Fd())
	}
	if err := unix.MountSetattr(fd, "", setFlags, &a); err != nil {
		unix.Close(fd)
		if userns != nil && err == unix.EINVAL {
			err = errors.New("this file system can't map user ids")
		}
		return -1, &fs.PathError{Op: "mount_setattr", Path: name, Err: err}
	}
	return fd, nil
}

// attach puts a detached mount on the file or directory that target refers to,
// and closes both.
func attach(mount, target int) error {
	defer unix.Close(mount)
	defer unix.Close(target)
	return os.NewSyscallError("move_mount", unix.MoveMount(mount, "", target, "",
		unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH))
}

// Volume is a file or directory of the host inside the container.
type Volume struct {
	Source   string
	Target   string
	ReadOnly bool
	IsDir    bool
}

// ParseVolume parses source:target[:ro].
func ParseVolume(s string) (Volume, error) {
	parts := strings.Split(s, ":")
	if len(parts) == 3 && parts[2] == "ro" {
		parts = parts[:2]
	} else if len(parts) != 2 {
		return Volume{}, fmt.Errorf("invalid volume %q, want source:target[:ro]", s)
	}
	v := Volume{Target: path.Clean(parts[1]), ReadOnly: strings.HasSuffix(s, ":ro")}
	if !path.IsAbs(v.Target) || v.Target == "/" {
		return Volume{}, fmt.Errorf("volume target %q is not an absolute path below /", parts[1])
	}
	for _, d := range []string{"/proc", "/sys", "/dev"} {
		if v.Target == d || strings.HasPrefix(v.Target, d+"/") {
			return Volume{}, fmt.Errorf("a volume can't be in %s", d)
		}
	}
	var err error
	if v.Source, err = filepath.Abs(parts[0]); err != nil {
		return Volume{}, err
	}
	fi, err := os.Stat(v.Source)
	if err != nil {
		return Volume{}, err
	}
	if !fi.IsDir() && !fi.Mode().IsRegular() {
		return Volume{}, fmt.Errorf("%s is neither a file nor a directory", v.Source)
	}
	v.IsDir = fi.IsDir()
	return v, nil
}

// mount returns the volume as a detached mount. In the container, root takes
// the place of the owner of the source, so it can write there and what it
// makes belongs to that owner. Everybody else is shown as "nobody".
func (v Volume) mount(base int) (int, error) {
	fi, err := os.Stat(v.Source)
	if err != nil {
		return -1, err
	}
	st := fi.Sys().(*syscall.Stat_t)
	userns, err := newUserns(
		syscall.SysProcIDMap{ContainerID: int(st.Uid), HostID: base, Size: 1},
		syscall.SysProcIDMap{ContainerID: int(st.Gid), HostID: base, Size: 1})
	if err != nil {
		return -1, err
	}
	defer userns.Close()
	return copyMount(v.Source, v.attrs(), false, userns)
}

func (v Volume) attrs() uint64 {
	a := uint64(unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV)
	if v.ReadOnly {
		a |= unix.MOUNT_ATTR_RDONLY
	}
	return a
}

// idleName is what argv[0] is for the process below.
const idleName = "cellblock-idle"

// newUserns returns a user namespace with the given map, for a mount. The
// kernel has no call that makes just a namespace, so a process is started in
// one and ends when its input does.
func newUserns(uid, gid syscall.SysProcIDMap) (*os.File, error) {
	cmd := exec.Cmd{
		Path: "/proc/self/exe",
		Args: []string{idleName},
		SysProcAttr: &syscall.SysProcAttr{
			Cloneflags:  unix.CLONE_NEWUSER,
			UidMappings: []syscall.SysProcIDMap{uid},
			GidMappings: []syscall.SysProcIDMap{gid},
		},
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("user namespace: %w", err)
	}
	defer cmd.Wait()
	defer in.Close()
	return os.Open("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/ns/user")
}
