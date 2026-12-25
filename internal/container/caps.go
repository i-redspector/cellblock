package container

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// capNames has the names of all capabilities, by number.
var capNames = []string{
	"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP",
	"LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
	"SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE",
	"SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL", "SETFCAP",
	"MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF",
	"CHECKPOINT_RESTORE",
}

// CapSet is a set of capabilities, one bit each.
type CapSet uint64

// DefaultCaps is what root in a container needs to install packages, change
// owners and start a server that gives up its privileges.
const DefaultCaps CapSet = 1<<unix.CAP_CHOWN | 1<<unix.CAP_DAC_OVERRIDE | 1<<unix.CAP_FOWNER |
	1<<unix.CAP_FSETID | 1<<unix.CAP_KILL | 1<<unix.CAP_SETGID | 1<<unix.CAP_SETUID |
	1<<unix.CAP_SETPCAP | 1<<unix.CAP_NET_BIND_SERVICE | 1<<unix.CAP_SYS_CHROOT

// ParseCap returns the set for one name, with or without CAP_, or for ALL.
func ParseCap(name string) (CapSet, error) {
	want := strings.TrimPrefix(strings.ToUpper(name), "CAP_")
	if want == "ALL" {
		return 1<<len(capNames) - 1, nil
	}
	for i, n := range capNames {
		if n == want {
			return 1 << i, nil
		}
	}
	return 0, fmt.Errorf("unknown capability %q", name)
}

// Has reports whether capability n is in the set.
func (s CapSet) Has(n int) bool { return s&(1<<n) != 0 }

// dropBounding takes everything else out of the bounding set of this thread.
// What isn't in there can't come back, whatever program is started.
func (s CapSet) dropBounding() error {
	for n := 0; n <= 63; n++ {
		if s.Has(n) {
			continue
		}
		// EINVAL means that the kernel has no capability with this number.
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(n), 0, 0, 0); err != nil && err != unix.EINVAL {
			return fmt.Errorf("drop capability %d: %w", n, err)
		}
	}
	return nil
}

// apply makes s the permitted and effective set of this thread.
func (s CapSet) apply() error {
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	d := [2]unix.CapUserData{
		{Effective: uint32(s), Permitted: uint32(s)},
		{Effective: uint32(s >> 32), Permitted: uint32(s >> 32)},
	}
	if err := unix.Capset(&h, &d[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}
