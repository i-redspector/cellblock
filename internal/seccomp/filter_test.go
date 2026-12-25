package seccomp

import (
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// call is what the kernel shows to a filter, struct seccomp_data.
type call struct {
	nr   uint32
	arch uint32
	args [6]uint64
}

// eval runs a filter the way the kernel does. It covers the instructions that
// this package uses.
func eval(t *testing.T, p []unix.SockFilter, c call) uint32 {
	data := make([]byte, 64)
	native := binary.NativeEndian
	native.PutUint32(data[offNr:], c.nr)
	native.PutUint32(data[offArch:], c.arch)
	for i, a := range c.args {
		native.PutUint64(data[offArgs+8*i:], a)
	}
	var acc uint32
	for pc := 0; pc < len(p); pc++ {
		ins := p[pc]
		cond := false
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = native.Uint32(data[ins.K:])
			continue
		case unix.BPF_RET | unix.BPF_K:
			return ins.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			cond = acc == ins.K
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			cond = acc >= ins.K
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			cond = acc&ins.K != 0
		default:
			t.Fatalf("instruction %d has unknown code %#x", pc, ins.Code)
		}
		if cond {
			pc += int(ins.Jt)
		} else {
			pc += int(ins.Jf)
		}
	}
	t.Fatal("the filter ended without a return")
	return 0
}

// Compare the tree with the plain lists it was made from, for each number.
func TestNumbers(t *testing.T) {
	special := []int{unix.SYS_CLONE, unix.SYS_IOCTL, unix.SYS_SOCKET, unix.SYS_PERSONALITY}
	for _, ptrace := range []bool{false, true} {
		p := Filter(ptrace)
		for nr := range 2000 {
			want := fail(unix.ENOSYS)
			switch {
			case slices.Contains(special, nr):
				continue
			case slices.Contains(allowed, nr), slices.Contains(allowedArch, nr), ptrace && slices.Contains(tracing, nr):
				want = allow
			case slices.Contains(denied, nr), slices.Contains(tracing, nr):
				want = fail(unix.EPERM)
			}
			if got := eval(t, p, call{nr: uint32(nr), arch: auditArch}); got != want {
				t.Errorf("ptrace %v, system call %d: got %#x, want %#x", ptrace, nr, got, want)
			}
		}
		for _, nr := range []uint32{1 << 30, 1<<30 | unix.SYS_READ, 1<<31 - 1, 1 << 31, 1<<32 - 1} {
			if got := eval(t, p, call{nr: nr, arch: auditArch}); got != fail(unix.ENOSYS) {
				t.Errorf("system call %#x: got %#x", nr, got)
			}
		}
	}
}

func TestListsAreDisjoint(t *testing.T) {
	seen := make(map[int]bool)
	for _, nr := range slices.Concat(allowed, allowedArch, denied, tracing) {
		if seen[nr] {
			t.Errorf("system call %d is listed twice", nr)
		}
		seen[nr] = true
	}
}

func TestOtherArch(t *testing.T) {
	for _, arch := range []uint32{0, unix.AUDIT_ARCH_I386, unix.AUDIT_ARCH_ARM, auditArch ^ 1} {
		if got := eval(t, Filter(true), call{nr: unix.SYS_READ, arch: arch}); got != kill {
			t.Errorf("arch %#x: got %#x, want the process to be killed", arch, got)
		}
	}
}

func TestArguments(t *testing.T) {
	eperm, family := fail(unix.EPERM), fail(unix.EAFNOSUPPORT)
	for _, c := range []struct {
		name string
		nr   int
		args [6]uint64
		want uint32
	}{
		{"fork", unix.SYS_CLONE, [6]uint64{uint64(unix.SIGCHLD)}, allow},
		{"thread", unix.SYS_CLONE, [6]uint64{unix.CLONE_VM | unix.CLONE_THREAD | unix.CLONE_SIGHAND | unix.CLONE_SETTLS}, allow},
		{"user namespace", unix.SYS_CLONE, [6]uint64{unix.CLONE_NEWUSER | uint64(unix.SIGCHLD)}, eperm},
		{"network namespace", unix.SYS_CLONE, [6]uint64{unix.CLONE_NEWNET}, eperm},
		{"cgroup namespace", unix.SYS_CLONE, [6]uint64{unix.CLONE_NEWCGROUP}, eperm},
		{"mount namespace", unix.SYS_CLONE, [6]uint64{unix.CLONE_NEWNS | unix.CLONE_VM}, eperm},
		{"window size", unix.SYS_IOCTL, [6]uint64{0, unix.TIOCGWINSZ}, allow},
		{"TIOCSTI", unix.SYS_IOCTL, [6]uint64{0, unix.TIOCSTI}, eperm},
		{"TIOCSTI with a high bit", unix.SYS_IOCTL, [6]uint64{0, unix.TIOCSTI | 1<<32}, eperm},
		{"TIOCLINUX", unix.SYS_IOCTL, [6]uint64{0, unix.TIOCLINUX}, eperm},
		{"unix socket", unix.SYS_SOCKET, [6]uint64{unix.AF_UNIX}, allow},
		{"IPv6 socket", unix.SYS_SOCKET, [6]uint64{unix.AF_INET6}, allow},
		{"packet socket", unix.SYS_SOCKET, [6]uint64{unix.AF_PACKET}, allow},
		{"vsock", unix.SYS_SOCKET, [6]uint64{unix.AF_VSOCK}, family},
		{"alg with a high bit", unix.SYS_SOCKET, [6]uint64{unix.AF_ALG | 1<<40}, family},
		{"ask for the personality", unix.SYS_PERSONALITY, [6]uint64{0xffffffff}, allow},
		{"no randomization", unix.SYS_PERSONALITY, [6]uint64{0x40000}, allow},
		{"READ_IMPLIES_EXEC", unix.SYS_PERSONALITY, [6]uint64{0x400000}, eperm},
	} {
		if got := eval(t, Filter(false), call{uint32(c.nr), auditArch, c.args}); got != c.want {
			t.Errorf("%s: got %#x, want %#x", c.name, got, c.want)
		}
	}
}

// The tree must agree with the rules for any set of rules.
func TestTree(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		rules := make(map[int]uint32)
		for range r.IntN(120) {
			rules[r.IntN(200)] = []uint32{allow, fail(unix.EPERM), fail(unix.ENOSYS)}[r.IntN(3)]
		}
		p := append([]unix.SockFilter{load(offNr)}, tree(ranges(rules))...)
		for nr := range 210 {
			want, ok := rules[nr]
			if !ok {
				want = fail(unix.ENOSYS)
			}
			if got := eval(t, p, call{nr: uint32(nr)}); got != want {
				t.Fatalf("rules %v: number %d gives %#x, want %#x", rules, nr, got, want)
			}
		}
	}
}

func TestSize(t *testing.T) {
	p := Filter(false)
	if len(p) > unix.BPF_MAXINSNS {
		t.Errorf("%d instructions, the kernel allows %d", len(p), unix.BPF_MAXINSNS)
	}
	t.Logf("%d instructions", len(p))
}
