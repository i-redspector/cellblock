// Package seccomp builds the filter that decides which system calls a
// container may make.
package seccomp

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Offsets in struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
	offArgs = 16
)

const (
	allow = uint32(unix.SECCOMP_RET_ALLOW)
	kill  = uint32(unix.SECCOMP_RET_KILL_PROCESS)
)

func fail(errno unix.Errno) uint32 {
	return unix.SECCOMP_RET_ERRNO | uint32(errno)
}

func stmt(code uint16, k uint32) unix.SockFilter {
	return unix.SockFilter{Code: code, K: k}
}

func jump(op uint16, k uint32, jt, jf int) unix.SockFilter {
	if jt > 255 || jf > 255 {
		panic("seccomp: jump is too long")
	}
	return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_K | op, K: k, Jt: uint8(jt), Jf: uint8(jf)}
}

func load(off uint32) unix.SockFilter { return stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, off) }
func ret(v uint32) unix.SockFilter    { return stmt(unix.BPF_RET|unix.BPF_K, v) }

// loadArg loads the low half of an argument. For the arguments that are
// checked here the kernel takes an int and ignores the high half. A filter
// that compared all 64 bits could be passed by setting one of the high ones.
func loadArg(n uint32) unix.SockFilter {
	off := offArgs + 8*n
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		off += 4
	}
	return load(off)
}

// Filter returns the program for a container. ptrace and its relatives are
// allowed only on request.
//
// System calls that are missing from both lists fail with ENOSYS rather than
// EPERM. To a C library that means an old kernel, so it falls back to an older
// call; EPERM would make it give up.
func Filter(ptrace bool) []unix.SockFilter {
	rules := make(map[int]uint32)
	for _, nr := range slices.Concat(allowed, allowedArch) {
		rules[nr] = allow
	}
	for _, nr := range denied {
		rules[nr] = fail(unix.EPERM)
	}
	for _, nr := range tracing {
		rules[nr] = fail(unix.EPERM)
		if ptrace {
			rules[nr] = allow
		}
	}

	p := []unix.SockFilter{
		load(offArch),
		jump(unix.BPF_JEQ, auditArch, 1, 0),
		ret(kill),
		load(offNr),
	}
	p = append(p, checkClone()...)
	p = append(p, checkIoctl()...)
	p = append(p, checkSocket()...)
	p = append(p, checkPersonality()...)
	return append(p, tree(ranges(rules))...)
}

// when wraps a check so that it runs only for one system call. The check has
// to end in a return.
func when(nr int, check ...unix.SockFilter) []unix.SockFilter {
	return append([]unix.SockFilter{jump(unix.BPF_JEQ, uint32(nr), 0, len(check))}, check...)
}

// checkClone keeps a container from making namespaces. In a user namespace of
// its own a process has all capabilities, and much of the kernel that only
// root reaches otherwise. clone3 has its flags in memory, where a filter can't
// see them, so it is missing from the lists.
func checkClone() []unix.SockFilter {
	const namespaces = unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWUSER |
		unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWCGROUP
	return when(unix.SYS_CLONE,
		loadArg(0),
		jump(unix.BPF_JSET, namespaces, 0, 1),
		ret(fail(unix.EPERM)),
		ret(allow),
	)
}

// checkIoctl stops the two calls that type into a terminal. Whoever shares the
// terminal would run what was typed.
func checkIoctl() []unix.SockFilter {
	return when(unix.SYS_IOCTL,
		loadArg(1),
		jump(unix.BPF_JEQ, unix.TIOCSTI, 1, 0),
		jump(unix.BPF_JEQ, unix.TIOCLINUX, 0, 1),
		ret(fail(unix.EPERM)),
		ret(allow),
	)
}

// checkSocket allows the common address families. The rare ones are where many
// of the kernel's local root bugs were.
func checkSocket() []unix.SockFilter {
	families := []uint32{unix.AF_UNIX, unix.AF_INET, unix.AF_INET6, unix.AF_NETLINK, unix.AF_PACKET}
	check := []unix.SockFilter{loadArg(0)}
	for i, f := range families {
		check = append(check, jump(unix.BPF_JEQ, f, len(families)-i, 0))
	}
	check = append(check, ret(fail(unix.EAFNOSUPPORT)), ret(allow))
	return when(unix.SYS_SOCKET, check...)
}

// checkPersonality allows to ask for the personality and to turn off address
// randomization, which debuggers and some runtimes do.
func checkPersonality() []unix.SockFilter {
	const noRandomize = 0x40000 // ADDR_NO_RANDOMIZE
	return when(unix.SYS_PERSONALITY,
		loadArg(0),
		jump(unix.BPF_JEQ, 0, 3, 0),
		jump(unix.BPF_JEQ, noRandomize, 2, 0),
		jump(unix.BPF_JEQ, 0xffffffff, 1, 0),
		ret(fail(unix.EPERM)),
		ret(allow),
	)
}

// span says what happens to all numbers from first up to the next span.
type span struct {
	first  uint32
	action uint32
}

// ranges turns rules for single numbers into spans that cover all numbers.
func ranges(rules map[int]uint32) []span {
	missing := fail(unix.ENOSYS)
	spans := []span{{0, missing}}
	add := func(first int, action uint32) {
		if last := &spans[len(spans)-1]; last.first == uint32(first) {
			last.action = action
		} else if last.action != action {
			spans = append(spans, span{uint32(first), action})
		}
	}
	numbers := make([]int, 0, len(rules))
	for nr := range rules {
		numbers = append(numbers, nr)
	}
	slices.SortFunc(numbers, cmp.Compare[int])
	next := 0
	for _, nr := range numbers {
		if nr > next {
			add(next, missing)
		}
		add(nr, rules[nr])
		next = nr + 1
	}
	add(next, missing)
	return spans
}

// tree makes a binary search over the spans. The filter runs on each system
// call, and a tree needs about 7 comparisons where a list would need up to a
// few hundred. Numbers of the x32 ABI are large and end up in the last span.
func tree(spans []span) []unix.SockFilter {
	if len(spans) == 1 {
		return []unix.SockFilter{ret(spans[0].action)}
	}
	mid := len(spans) / 2
	low, high := tree(spans[:mid]), tree(spans[mid:])
	p := []unix.SockFilter{jump(unix.BPF_JGE, spans[mid].first, len(low), 0)}
	return slices.Concat(p, low, high)
}

// Load puts the filter on the calling thread. The thread must have
// no_new_privs set.
func Load(p []unix.SockFilter) error {
	prog := unix.SockFprog{Len: uint16(len(p)), Filter: &p[0]}
	_, _, errno := unix.RawSyscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}
