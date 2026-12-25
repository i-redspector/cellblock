package image

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	whiteoutPrefix = ".wh."
	opaqueMarker   = ".wh..wh..opq"

	// Containers mount their overlay from inside a user namespace, where
	// overlayfs keeps its marks in user.* attributes.
	opaqueXattr = "user.overlay.opaque"

	// maxID is the highest user or group id a container has.
	maxID = 65535
)

// layer unpacks tar archives into a directory. The archive is not trusted:
// every path is looked up by the kernel with RESOLVE_IN_ROOT, so neither ".."
// nor a symlink from the archive can lead out of the directory.
type layer struct {
	root     int  // O_PATH descriptor of the directory
	rootless bool // files can't be given to other users
	dirs     []*tar.Header
}

// unpack reads an uncompressed layer into dir, which must be empty.
func unpack(r io.Reader, dir string, rootless bool) error {
	root, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	l := &layer{root: root, rootless: rootless}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return l.finishDirs()
		}
		if err == nil {
			err = l.add(h, tr)
		}
		if err != nil {
			if h != nil {
				return fmt.Errorf("%s: %w", h.Name, err)
			}
			return err
		}
	}
}

// open looks up name as if the layer were the root directory.
func (l *layer) open(name string, flags int) (int, error) {
	return openInRoot(l.root, name, flags)
}

func openInRoot(root int, name string, flags int) (int, error) {
	how := unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	for {
		// EAGAIN means that something was renamed during the lookup.
		fd, err := unix.Openat2(root, name, &how)
		if err != unix.EINTR && err != unix.EAGAIN {
			return fd, err
		}
	}
}

// parent opens the directory that holds name, and makes it if it's missing.
func (l *layer) parent(name string) (int, error) {
	dir := path.Dir(name)
	fd, err := l.open(dir, unix.O_PATH|unix.O_DIRECTORY)
	if err != unix.ENOENT || dir == "/" {
		return fd, err
	}
	up, err := l.parent(dir)
	if err != nil {
		return -1, err
	}
	defer unix.Close(up)
	if err := unix.Mkdirat(up, path.Base(dir), 0o755); err != nil {
		return -1, err
	}
	return l.open(dir, unix.O_PATH|unix.O_DIRECTORY)
}

func (l *layer) add(h *tar.Header, r io.Reader) error {
	name := path.Clean("/" + h.Name)
	if name == "/" {
		if h.Typeflag == tar.TypeDir {
			l.dirs = append(l.dirs, h)
		}
		return nil
	}
	if !l.rootless && (h.Uid < 0 || h.Uid > maxID || h.Gid < 0 || h.Gid > maxID) {
		return fmt.Errorf("owner %d:%d is out of range", h.Uid, h.Gid)
	}
	dir, err := l.parent(name)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	base := path.Base(name)

	if base == opaqueMarker {
		return unix.Setxattr(fdPath(dir), opaqueXattr, []byte("y"), 0)
	}
	if hidden, ok := strings.CutPrefix(base, whiteoutPrefix); ok {
		if strings.HasPrefix(hidden, whiteoutPrefix) {
			return nil // bookkeeping of aufs
		}
		if hidden == "" || hidden == "." || hidden == ".." {
			return errors.New("bad whiteout")
		}
		if err := l.clear(dir, hidden, false); err != nil {
			return err
		}
		// Overlayfs hides a name that is a character device 0:0.
		return unix.Mknodat(dir, hidden, unix.S_IFCHR, 0)
	}

	if err := l.clear(dir, base, h.Typeflag == tar.TypeDir); err != nil {
		return err
	}
	switch h.Typeflag {
	case tar.TypeDir:
		if err := unix.Mkdirat(dir, base, 0o755); err != nil && err != unix.EEXIST {
			return err
		}
		// A directory gets its mode and time last. It may be read-only, and
		// each file put into it changes the time.
		l.dirs = append(l.dirs, h)
		return l.chown(dir, base, h)

	case tar.TypeReg:
		fd, err := unix.Openat(dir, base, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		if _, err := io.Copy(f, r); err != nil {
			return err
		}
		// Changing the owner clears the setuid bit, so the mode comes after.
		if err := l.chown(dir, base, h); err != nil {
			return err
		}
		if err := unix.Fchmod(fd, uint32(h.Mode&0o7777)); err != nil {
			return err
		}

	case tar.TypeSymlink:
		if err := unix.Symlinkat(h.Linkname, dir, base); err != nil {
			return err
		}
		if err := l.chown(dir, base, h); err != nil {
			return err
		}

	case tar.TypeLink:
		// The target is an earlier file of this layer. If its last part is a
		// symlink, linkat links the symlink itself.
		target := path.Clean("/" + h.Linkname)
		tdir, err := l.open(path.Dir(target), unix.O_PATH|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		defer unix.Close(tdir)
		return unix.Linkat(tdir, path.Base(target), dir, base, 0)

	case tar.TypeFifo:
		if err := unix.Mknodat(dir, base, unix.S_IFIFO|uint32(h.Mode&0o777), 0); err != nil {
			return err
		}
		if err := l.chown(dir, base, h); err != nil {
			return err
		}

	case tar.TypeChar, tar.TypeBlock:
		// Containers mount their root with nodev, so it would be useless.
		return nil

	default:
		return fmt.Errorf("unknown entry type %q", h.Typeflag)
	}
	return setTime(dir, base, h)
}

// clear removes what an earlier entry left under this name. A directory stays
// if it is about to be described again.
func (l *layer) clear(dir int, base string, keepDir bool) error {
	var st unix.Stat_t
	err := unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == unix.ENOENT || (err == nil && keepDir && st.Mode&unix.S_IFMT == unix.S_IFDIR) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.RemoveAll(fdPath(dir) + "/" + base)
}

func (l *layer) chown(dir int, base string, h *tar.Header) error {
	if l.rootless {
		return nil
	}
	return unix.Fchownat(dir, base, h.Uid, h.Gid, unix.AT_SYMLINK_NOFOLLOW)
}

func setTime(dir int, base string, h *tar.Header) error {
	ts := unix.NsecToTimespec(h.ModTime.UnixNano())
	return unix.UtimesNanoAt(dir, base, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
}

func (l *layer) finishDirs() error {
	for i := len(l.dirs) - 1; i >= 0; i-- {
		h := l.dirs[i]
		fd, err := l.open(path.Clean("/"+h.Name), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)
		if err == unix.ENOENT || err == unix.ENOTDIR || err == unix.ELOOP {
			continue // replaced by a later entry
		}
		if err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		mode := uint32(h.Mode & 0o7777)
		if l.rootless {
			mode |= 0o700 // or the layer couldn't be deleted again
		}
		if err = unix.Fchmod(fd, mode); err == nil {
			ts := unix.NsecToTimespec(h.ModTime.UnixNano())
			err = unix.UtimesNanoAt(unix.AT_FDCWD, fdPath(fd), []unix.Timespec{ts, ts}, 0)
		}
		unix.Close(fd)
		if err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
	}
	return nil
}

func fdPath(fd int) string { return fmt.Sprintf("/proc/self/fd/%d", fd) }
