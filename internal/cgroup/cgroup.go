// Package cgroup limits what a container can use, with cgroup v2.
package cgroup

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Limits of a container. Zero means no limit.
type Limits struct {
	Memory int64   // bytes, without any swap on top
	CPUs   float64 // 1.5 is one and a half processors
	PIDs   int64   // processes and threads
}

const cpuPeriod = 100000 // microseconds, the kernel's default

// Group is the cgroup of one container.
type Group struct {
	dir string
}

// mountpoint finds where cgroup v2 is mounted. That is /sys/fs/cgroup on most
// systems, and /sys/fs/cgroup/unified where v1 is still in use.
func mountpoint() (string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		mount, fstype, ok := strings.Cut(s.Text(), " - ")
		if fields := strings.Fields(mount); ok && strings.HasPrefix(fstype, "cgroup2 ") && fields[3] == "/" {
			return fields[4], nil
		}
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", errors.New("cgroup v2 is not mounted")
}

func read(dir, file string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	return strings.Fields(string(b)), err
}

func write(dir, file, value string) error {
	return os.WriteFile(filepath.Join(dir, file), []byte(value), 0)
}

// Has reports whether a controller, such as "pids", can be used.
func Has(controller string) bool {
	root, err := mountpoint()
	if err != nil {
		return false
	}
	list, err := read(root, "cgroup.controllers")
	return err == nil && slices.Contains(list, controller)
}

// New makes a cgroup under /cellblock and sets its limits. It fails if a limit
// can't be set, so that a container never runs without a limit it should have.
func New(id string, l Limits) (*Group, error) {
	root, err := mountpoint()
	if err != nil {
		return nil, err
	}
	have, err := read(root, "cgroup.controllers")
	if err != nil {
		return nil, err
	}
	var enable []string
	need := func(name string, on bool) error {
		if on && !slices.Contains(have, name) {
			return fmt.Errorf("can't limit %s: this system has no such controller in cgroup v2", name)
		}
		if on {
			enable = append(enable, "+"+name)
		}
		return nil
	}
	if err := errors.Join(need("memory", l.Memory > 0), need("cpu", l.CPUs > 0), need("pids", l.PIDs > 0)); err != nil {
		return nil, err
	}
	parent := filepath.Join(root, "cellblock")
	if err := os.Mkdir(parent, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	// A controller works in a cgroup only if all the cgroups above pass it on.
	if len(enable) > 0 {
		for _, dir := range []string{root, parent} {
			if err := write(dir, "cgroup.subtree_control", strings.Join(enable, " ")); err != nil {
				return nil, err
			}
		}
	}

	g := &Group{dir: filepath.Join(parent, id)}
	if err := os.Mkdir(g.dir, 0o755); err != nil {
		return nil, err
	}
	if err := g.set(l); err != nil {
		g.Close()
		return nil, err
	}
	return g, nil
}

func (g *Group) set(l Limits) error {
	if l.Memory > 0 {
		if err := write(g.dir, "memory.max", strconv.FormatInt(l.Memory, 10)); err != nil {
			return err
		}
		// Without this the container would go on in swap space. The file is
		// missing if the kernel doesn't count swap.
		if err := write(g.dir, "memory.swap.max", "0"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		// Kill the container as a whole. Otherwise the kernel picks one
		// process, and the rest goes on without it.
		if err := write(g.dir, "memory.oom.group", "1"); err != nil {
			return err
		}
	}
	if l.CPUs > 0 {
		quota := max(int64(l.CPUs*cpuPeriod), 1000) // the kernel's minimum
		if err := write(g.dir, "cpu.max", fmt.Sprintf("%d %d", quota, cpuPeriod)); err != nil {
			return err
		}
	}
	if l.PIDs > 0 {
		return write(g.dir, "pids.max", strconv.FormatInt(l.PIDs, 10))
	}
	return nil
}

// Open returns the directory, for starting a process inside the cgroup.
func (g *Group) Open() (*os.File, error) {
	return os.OpenFile(g.dir, unix.O_PATH|unix.O_DIRECTORY, 0)
}

// OOMKilled reports whether the kernel killed something for lack of memory.
func (g *Group) OOMKilled() bool {
	f, err := read(g.dir, "memory.events")
	i := slices.Index(f, "oom_kill")
	return err == nil && i >= 0 && f[i+1] != "0"
}

// Close kills all that is left in the cgroup and removes it.
func (g *Group) Close() error {
	return Remove(filepath.Base(g.dir))
}

// Remove does the same for the cgroup of a container whose parent died.
func Remove(id string) error {
	root, err := mountpoint()
	if err != nil {
		return nil
	}
	dir := filepath.Join(root, "cellblock", id)
	if err := write(dir, "cgroup.kill", "1"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// The processes are gone a moment after the signal, and the directory
	// can't be removed before.
	for wait := time.Millisecond; ; wait *= 2 {
		err := unix.Rmdir(dir)
		if err == unix.ENOENT {
			return nil
		}
		if err != unix.EBUSY || wait > 2*time.Second {
			if err != nil {
				return fmt.Errorf("remove cgroup %s: %w", dir, err)
			}
			return nil
		}
		time.Sleep(wait)
	}
}
