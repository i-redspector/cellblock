package container

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// user is who the command runs as.
type user struct {
	uid, gid int
	groups   []int
	home     string
}

const maxID = 65535

// lookupUser finds "name", "uid", "name:group" or "uid:gid" in the files of
// the container. An empty string is root.
func lookupUser(s string) (user, error) {
	name, group, hasGroup := strings.Cut(s, ":")
	if name == "" {
		name = "0"
	}
	u := user{home: "/"}
	uid, numErr := strconv.Atoi(name)
	u.uid = uid
	login := ""
	err := eachLine("/etc/passwd", 7, func(f []string) bool {
		if f[0] != name && (numErr != nil || f[2] != name) {
			return false
		}
		id, err1 := strconv.Atoi(f[2])
		gid, err2 := strconv.Atoi(f[3])
		if err1 != nil || err2 != nil {
			return false
		}
		u.uid, u.gid, u.home, login = id, gid, f[5], f[0]
		return true
	})
	if err != nil {
		return u, err
	}
	if login == "" && numErr != nil {
		return u, fmt.Errorf("no user %q in the image", name)
	}

	gid, numErr := strconv.Atoi(group)
	found := false
	err = eachLine("/etc/group", 4, func(f []string) bool {
		id, err := strconv.Atoi(f[2])
		if err != nil {
			return false
		}
		if hasGroup {
			if f[0] == group {
				gid, found = id, true
			}
			return found
		}
		for m := range strings.SplitSeq(f[3], ",") {
			if m == login && login != "" {
				u.groups = append(u.groups, id)
			}
		}
		return false
	})
	if err != nil {
		return u, err
	}
	if hasGroup {
		if !found && numErr != nil {
			return u, fmt.Errorf("no group %q in the image", group)
		}
		u.gid = gid
	}
	if u.uid < 0 || u.uid > maxID || u.gid < 0 || u.gid > maxID {
		return u, fmt.Errorf("user %d:%d is out of range", u.uid, u.gid)
	}
	return u, nil
}

// eachLine calls f for the lines of a file like /etc/passwd until it returns
// true. A missing file is empty.
func eachLine(name string, fields int, f func([]string) bool) error {
	file, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	s := bufio.NewScanner(file)
	for s.Scan() {
		if p := strings.Split(s.Text(), ":"); len(p) >= fields && f(p) {
			return nil
		}
	}
	return s.Err()
}

// become changes the user of this thread. The functions of package syscall
// would do it for all threads, but the others end with execve anyway.
func (u user) become(rootless bool) error {
	if rootless {
		return nil // there is only user 0, and it is that already
	}
	groups := make([]uint32, len(u.groups)+1)
	for i, g := range u.groups {
		groups[i] = uint32(g)
	}
	if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, uintptr(len(u.groups)), uintptr(unsafe.Pointer(&groups[0])), 0); e != 0 {
		return os.NewSyscallError("setgroups", e)
	}
	gid, uid := uintptr(u.gid), uintptr(u.uid)
	if _, _, e := unix.RawSyscall(unix.SYS_SETRESGID, gid, gid, gid); e != 0 {
		return os.NewSyscallError("setresgid", e)
	}
	if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uid, uid, uid); e != 0 {
		return os.NewSyscallError("setresuid", e)
	}
	return nil
}
