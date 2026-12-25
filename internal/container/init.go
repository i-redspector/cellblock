package container

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/network"
	"github.com/i-redspector/cellblock/internal/seccomp"
)

const (
	// initName is what argv[0] is for the first process of a container.
	initName = "cellblock-init"

	// initSock is its descriptor for the socket to the parent.
	initSock = 3
)

// Reexec runs the parts of this package that need a process of their own. It
// has to be called first in main and returns only in a normal start.
func Reexec() {
	switch os.Args[0] {
	case idleName:
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	case initName:
		// Namespaces, capabilities and the filter belong to a thread. All of
		// this has to stay on the one that calls execve in the end.
		runtime.LockOSThread()
		err := runInit()
		r := reply{Error: err.Error(), Code: 125}
		var ce *commandError
		if errors.As(err, &ce) {
			r.Code = ce.code
		}
		send(initSock, r)
		os.Exit(r.Code)
	}
}

// commandError is a failure to start the command, with the exit status that
// shells use for it.
type commandError struct {
	err  error
	code int
}

func (e *commandError) Error() string { return e.err.Error() }

// runInit turns this process, which is already in its new namespaces, into the
// command of the container. It returns only if that fails.
func runInit() error {
	unix.CloseOnExec(initSock)
	var s setup
	fds, err := receive(initSock, &s)
	if err != nil {
		return err
	}
	unix.Umask(0o022)

	// While the host's files are still visible, make all mounts that need them
	// or need to see the host's /proc.
	root, volumes, err := s.openMounts(fds)
	if err != nil {
		return err
	}
	sys, err := newSystemMounts()
	if err != nil {
		return err
	}
	if err := enterRoot(root); err != nil {
		return err
	}

	// From here on only the container's files exist. A symlink in the image
	// can't lead a mount or a write to the host.
	for i, v := range s.Volumes {
		if err := v.attach(volumes[i]); err != nil {
			return fmt.Errorf("volume %s: %w", v.Target, err)
		}
	}
	if err := s.writeFiles(); err != nil {
		return err
	}
	if err := sys.attach(); err != nil {
		return err
	}
	if s.ReadOnly {
		if err := unix.MountSetattr(unix.AT_FDCWD, "/", 0, &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
			return os.NewSyscallError("mount_setattr", err)
		}
	}

	if err := unix.Sethostname([]byte(s.Hostname)); err != nil {
		return os.NewSyscallError("sethostname", err)
	}
	if err := network.Setup(s.Slot, s.Connected); err != nil {
		return err
	}
	u, err := lookupUser(s.User)
	if err != nil {
		return err
	}
	if s.Rootless && (u.uid != 0 || u.gid != 0) {
		return errors.New("without root on the host, the container has only user 0")
	}
	if err := s.openStdio(u); err != nil {
		return err
	}
	return s.exec(u)
}

// openMounts mounts the root file system and returns it with the volumes.
func (s *setup) openMounts(fds []int) (root int, volumes []int, err error) {
	// Nothing that is mounted here may show up on the host.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return -1, nil, fmt.Errorf("make mounts private: %w", err)
	}
	if s.Rootless {
		if fds, err = s.copyMounts(); err != nil {
			return -1, nil, err
		}
	}
	if len(fds) != len(s.Layers)+1+len(s.Volumes) {
		return -1, nil, fmt.Errorf("got %d mounts", len(fds))
	}

	// Overlayfs takes its layers as paths, so they get a place in a small
	// tmpfs. It covers /tmp, but only in this mount namespace.
	const stage = "/tmp"
	if err := unix.Mount("tmpfs", stage, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=64k,mode=700"); err != nil {
		return -1, nil, fmt.Errorf("mount tmpfs: %w", err)
	}
	if err := os.Chdir(stage); err != nil {
		return -1, nil, err
	}
	// The option string is limited to one page, hence the short names.
	var lower []string
	for i, fd := range fds[:len(s.Layers)+1] {
		name := fmt.Sprint(i)
		if i == len(s.Layers) {
			name = "rw"
		} else {
			lower = append(lower, name)
		}
		if err := os.Mkdir(name, 0o700); err != nil {
			return -1, nil, err
		}
		target, err := unix.Open(name, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, nil, err
		}
		if err := attach(fd, target); err != nil {
			return -1, nil, err
		}
	}
	options := "userxattr,lowerdir=" + strings.Join(lower, ":") + ",upperdir=rw/upper,workdir=rw/work"
	if err := os.Mkdir("root", 0o700); err != nil {
		return -1, nil, err
	}
	if err := unix.Mount("overlay", "root", "overlay", unix.MS_NOSUID|unix.MS_NODEV, options); err != nil {
		return -1, nil, fmt.Errorf("mount overlay: %w", err)
	}
	root, err = unix.Open("root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	return root, fds[len(s.Layers)+1:], err
}

// copyMounts does what the parent does if it is root, except for the user ids.
func (s *setup) copyMounts() (fds []int, err error) {
	for _, dir := range append(slices.Clone(s.Layers), s.Writable) {
		fd, err := copyMount(dir, 0, false, nil)
		if err != nil {
			return nil, err
		}
		fds = append(fds, fd)
	}
	for _, v := range s.Volumes {
		// The kernel refuses to copy a tree without the mounts in it, because
		// that could show files that they cover.
		fd, err := copyMount(v.Source, v.attrs(), true, nil)
		if err != nil {
			return nil, err
		}
		fds = append(fds, fd)
	}
	return fds, nil
}

// enterRoot makes the mount at root the root directory and lets go of the old
// one with everything below it.
func enterRoot(root int) error {
	if err := unix.Fchdir(root); err != nil {
		return os.NewSyscallError("fchdir", err)
	}
	unix.Close(root)
	// With "." for both, the old root is stacked on top of the new one, and no
	// directory is needed for it.
	if err := unix.PivotRoot(".", "."); err != nil {
		return os.NewSyscallError("pivot_root", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("unmount the old root: %w", err)
	}
	return os.Chdir("/")
}

// attach puts the volume in its place and creates that if necessary.
func (v Volume) attach(mount int) error {
	if v.IsDir {
		if err := os.MkdirAll(v.Target, 0o755); err != nil {
			return err
		}
	} else {
		if err := os.MkdirAll(path.Dir(v.Target), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(v.Target, os.O_CREATE|os.O_RDONLY|unix.O_NONBLOCK, 0o644)
		if err != nil {
			return err
		}
		f.Close()
	}
	target, err := unix.Open(v.Target, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return attach(mount, target)
}

// writeFiles writes the files in /etc that depend on the container.
func (s *setup) writeFiles() error {
	addr := "127.0.1.1"
	if s.Connected {
		addr = network.Addr(s.Slot).String()
	}
	files := map[string]string{
		"/etc/hostname": s.Hostname + "\n",
		"/etc/hosts":    "127.0.0.1\tlocalhost\n::1\tlocalhost\n" + addr + "\t" + s.Hostname + "\n",
	}
	if len(s.Nameservers) > 0 {
		files["/etc/resolv.conf"] = "nameserver " + strings.Join(s.Nameservers, "\nnameserver ") + "\n"
	}
	if err := os.MkdirAll("/etc", 0o755); err != nil {
		return err
	}
	for name, content := range files {
		if slices.ContainsFunc(s.Volumes, func(v Volume) bool { return v.Target == name || v.Target == "/etc" }) {
			continue
		}
		// It may be a symlink, for example to a file of systemd.
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// systemMounts are the file systems that come from the kernel, still detached.
type systemMounts struct {
	proc, sys, dev, pts, shm, mqueue int
	nodes                            []int // for deviceNodes
}

var deviceNodes = []string{"null", "zero", "full", "random", "urandom", "tty"}

// newSystemMounts creates them. For proc and sysfs a user namespace needs a
// full view of the host's ones, so this must happen before enterRoot.
func newSystemMounts() (*systemMounts, error) {
	const safe = unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NODEV | unix.MOUNT_ATTR_NOEXEC
	m := new(systemMounts)
	for _, x := range []struct {
		fd      *int
		fstype  string
		attrs   int
		options []string
	}{
		{&m.proc, "proc", safe, nil},
		{&m.sys, "sysfs", safe | unix.MOUNT_ATTR_RDONLY, nil},
		{&m.dev, "tmpfs", unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NOEXEC, []string{"mode=755", "size=64k"}},
		{&m.pts, "devpts", unix.MOUNT_ATTR_NOSUID | unix.MOUNT_ATTR_NOEXEC, []string{"mode=620", "ptmxmode=666"}},
		{&m.shm, "tmpfs", safe, []string{"mode=1777", "size=64m"}},
		{&m.mqueue, "mqueue", safe, nil},
	} {
		var err error
		if *x.fd, err = newMount(x.fstype, x.attrs, x.options...); err != nil {
			return nil, err
		}
	}
	for _, n := range deviceNodes {
		// Only the host's root can make device nodes, so borrow the host's.
		fd, err := copyMount("/dev/"+n, 0, false, nil)
		if err != nil {
			return nil, err
		}
		m.nodes = append(m.nodes, fd)
	}
	return m, nil
}

func (m *systemMounts) attach() error {
	place := func(fd int, dir string) error {
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		target, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return &fs.PathError{Op: "open", Path: dir, Err: err}
		}
		return attach(fd, target)
	}
	if err := errors.Join(place(m.proc, "/proc"), place(m.sys, "/sys"), place(m.dev, "/dev")); err != nil {
		return err
	}
	if err := errors.Join(place(m.pts, "/dev/pts"), place(m.shm, "/dev/shm"), place(m.mqueue, "/dev/mqueue")); err != nil {
		return err
	}
	for i, n := range deviceNodes {
		f, err := os.Create("/dev/" + n)
		if err != nil {
			return err
		}
		f.Close()
		target, err := unix.Open(f.Name(), unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		if err := attach(m.nodes[i], target); err != nil {
			return err
		}
	}
	for name, target := range map[string]string{
		"ptmx": "pts/ptmx", "fd": "/proc/self/fd",
		"stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2",
	} {
		if err := os.Symlink(target, "/dev/"+name); err != nil {
			return err
		}
	}
	return protectKernel()
}

// protectKernel closes the parts of /proc and /sys that show or change the
// host. The user namespace already forbids most of it.
func protectKernel() error {
	for _, name := range []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"} {
		if err := cover(name, func() (int, error) { return copyMount(name, unix.MOUNT_ATTR_RDONLY, true, nil) }); err != nil {
			return err
		}
	}
	for _, name := range []string{"/proc/kcore", "/proc/keys", "/proc/key-users", "/proc/kallsyms", "/proc/kpageflags",
		"/proc/latency_stats", "/proc/sched_debug", "/proc/timer_list", "/proc/timer_stats"} {
		if err := cover(name, func() (int, error) { return copyMount("/dev/null", 0, false, nil) }); err != nil {
			return err
		}
	}
	for _, name := range []string{"/proc/acpi", "/proc/asound", "/proc/scsi", "/sys/firmware", "/sys/kernel/security"} {
		empty := func() (int, error) { return newMount("tmpfs", unix.MOUNT_ATTR_RDONLY, "size=0") }
		if err := cover(name, empty); err != nil {
			return err
		}
	}
	return nil
}

// cover mounts something over name, unless this kernel doesn't have it.
func cover(name string, mount func() (int, error)) error {
	target, err := unix.Open(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return &fs.PathError{Op: "open", Path: name, Err: err}
	}
	fd, err := mount()
	if err != nil {
		return err
	}
	return attach(fd, target)
}

// openStdio replaces stdin, stdout and stderr and sends the other ends to the
// parent. They are made in here for two reasons. The host's own descriptors
// never get into the container: with a terminal, for example, it could type
// into the shell it was started from. And they belong to the container's
// user, who can then open /dev/stdout by name.
func (s *setup) openStdio(u user) error {
	if _, err := unix.Setsid(); err != nil {
		return os.NewSyscallError("setsid", err)
	}
	var inside, outside []int
	if s.TTY {
		master, slave, err := openTerminal()
		if err != nil {
			return fmt.Errorf("terminal: %w", err)
		}
		inside, outside = []int{slave, slave, slave}, []int{master}
	} else {
		for i := range 3 {
			var p [2]int
			if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
				return os.NewSyscallError("pipe2", err)
			}
			if i == 0 {
				inside, outside = append(inside, p[0]), append(outside, p[1])
			} else {
				inside, outside = append(inside, p[1]), append(outside, p[0])
			}
		}
	}
	for i, fd := range inside {
		if err := unix.Fchown(fd, u.uid, u.gid); err != nil {
			return os.NewSyscallError("fchown", err)
		}
		if err := unix.Dup3(fd, i, 0); err != nil {
			return os.NewSyscallError("dup3", err)
		}
	}
	if err := send(initSock, reply{}, outside...); err != nil {
		return err
	}
	closeAll(outside)
	return nil
}

func openTerminal() (master, slave int, err error) {
	if master, err = unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0); err != nil {
		return -1, -1, err
	}
	if err = unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		return -1, -1, err
	}
	// Ask the master for the slave, rather than open it by name.
	fd, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if errno != 0 {
		return -1, -1, errno
	}
	slave = int(fd)
	return master, slave, unix.IoctlSetInt(slave, unix.TIOCSCTTY, 0)
}

// exec gives up all privileges that the container shouldn't have and starts
// the command.
func (s *setup) exec(u user) error {
	// The session keyring is not part of any namespace.
	if _, err := unix.KeyctlInt(unix.KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0); err != nil && err != unix.ENOSYS {
		return os.NewSyscallError("keyctl", err)
	}
	env := s.Env
	if !slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, "HOME=") }) {
		env = append(env, "HOME="+u.home)
	}
	if err := os.MkdirAll(s.Dir, 0o755); err != nil && !s.ReadOnly {
		return err
	}

	if err := s.Caps.dropBounding(); err != nil {
		return err
	}
	if err := u.become(s.Rootless); err != nil {
		return err
	}
	caps := s.Caps
	if u.uid != 0 {
		caps = 0
	}
	if err := caps.apply(); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return os.NewSyscallError("no_new_privs", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return os.NewSyscallError("setrlimit", err)
	}

	// No descriptor but 0, 1 and 2 may stay open. Through a directory of the
	// host, the container would be out again.
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return os.NewSyscallError("close_range", err)
	}
	if err := os.Chdir(s.Dir); err != nil {
		return err
	}
	// The directory comes from the image and could be a path like
	// /proc/self/fd/7. If it led out, the kernel would say "(unreachable)".
	if err := checkInside(); err != nil {
		return fmt.Errorf("directory %s: %w", s.Dir, err)
	}
	file, err := lookPath(s.Args[0], env)
	if err != nil {
		return err
	}

	// Changing the user has cleared the signal that ends the container when
	// the parent dies. After it is set again, the parent has to answer, so it
	// can't have died in between.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return os.NewSyscallError("pdeathsig", err)
	}
	if _, err := receive(initSock, new(struct{})); err != nil {
		return err
	}
	if err := seccomp.Load(seccomp.Filter(s.Caps.Has(unix.CAP_SYS_PTRACE))); err != nil {
		return err
	}
	err = unix.Exec(file, s.Args, env)
	return &commandError{&fs.PathError{Op: "exec", Path: file, Err: err}, 126}
}

// checkInside uses the system call, because os.Getwd believes $PWD.
func checkInside() error {
	b := make([]byte, unix.PathMax)
	n, _, errno := unix.RawSyscall(unix.SYS_GETCWD, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	if errno != 0 {
		return os.NewSyscallError("getcwd", errno)
	}
	if n == 0 || b[0] != '/' {
		return errors.New("is outside of the container")
	}
	return nil
}

// lookPath finds the command with the PATH of the container.
func lookPath(name string, env []string) (string, error) {
	notFound := &commandError{fmt.Errorf("%s: %w", name, exec.ErrNotFound), 127}
	if strings.Contains(name, "/") {
		if _, err := os.Stat(name); err != nil {
			return "", &commandError{err, 127}
		}
		return name, nil
	}
	if name == "" {
		return "", notFound
	}
	for _, e := range env {
		dirs, ok := strings.CutPrefix(e, "PATH=")
		if !ok {
			continue
		}
		for _, dir := range filepath.SplitList(dirs) {
			file := filepath.Join(dir, name)
			if fi, err := os.Stat(file); err == nil && fi.Mode().IsRegular() && unix.Access(file, unix.X_OK) == nil {
				return file, nil
			}
		}
	}
	return "", notFound
}
