package container

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/cgroup"
	"github.com/i-redspector/cellblock/internal/image"
	"github.com/i-redspector/cellblock/internal/network"
)

// State describes a running container. It is kept in
// containers/<id>/state.json. The parent process holds a lock on the file
// "lock" next to it, so the container is dead when the lock is free.
type State struct {
	ID      string
	Image   string
	Command []string
	Started time.Time
	Slot    int // number of the user id range and of the network addresses
	Layers  []string
}

func containersDir(s *image.Store) string { return filepath.Join(s.Dir, "containers") }

// Running lists the running containers and cleans up after dead ones, whose
// parent was killed before it could do that. The caller holds the store's lock.
func Running(s *image.Store) ([]State, error) {
	dirs, err := os.ReadDir(containersDir(s))
	if err != nil {
		return nil, err
	}
	var list []State
	for _, d := range dirs {
		dir := filepath.Join(containersDir(s), d.Name())
		lock, err := lockContainer(dir)
		if err == unix.EWOULDBLOCK {
			b, err := os.ReadFile(filepath.Join(dir, "state.json"))
			var st State
			if err == nil {
				err = json.Unmarshal(b, &st)
			}
			if err != nil {
				return nil, err
			}
			list = append(list, st)
			continue
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		var st State
		if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
			json.Unmarshal(b, &st)
		}
		err = cleanup(s, d.Name(), st.Slot)
		if lock != nil {
			lock.Close()
		}
		if err != nil {
			return nil, err
		}
	}
	return list, nil
}

func lockContainer(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// cleanup removes all traces of a container. The processes go first, because
// they may still use the rest.
func cleanup(s *image.Store, id string, slot int) error {
	var errs []error
	if !s.Rootless {
		errs = append(errs, cgroup.Remove(id))
		if slot > 0 {
			errs = append(errs, network.Disconnect(slot))
		}
	}
	return errors.Join(append(errs, removeTree(filepath.Join(containersDir(s), id)))...)
}

// removeTree is os.RemoveAll for a tree with directories that their owner may
// not enter. Root doesn't need it, but a rootless user does.
func removeTree(dir string) error {
	if os.RemoveAll(dir) == nil {
		return nil
	}
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		// A directory is visited before it is read, so this is in time.
		if d != nil && d.IsDir() && err == nil {
			os.Chmod(path, 0o700)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// create reserves a slot and writes the state. The caller holds the store's
// lock, so that no two containers get the same slot and no layer is deleted
// before the state mentions it.
func create(s *image.Store, st *State) (lock *os.File, err error) {
	running, err := Running(s)
	if err != nil {
		return nil, err
	}
	used := make(map[int]bool)
	for _, r := range running {
		used[r.Slot] = true
	}
	for st.Slot = 1; used[st.Slot]; st.Slot++ {
	}
	if st.Slot > network.MaxSlot {
		return nil, fmt.Errorf("more than %d containers", network.MaxSlot)
	}
	dir := filepath.Join(containersDir(s), st.ID)
	for _, d := range []string{"", "rw", "rw/upper", "rw/work"} {
		// The upper directory becomes the root directory of the container.
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	if lock, err = lockContainer(dir); err != nil {
		return nil, err
	}
	b, err := json.Marshal(st)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "state.json"), b, 0o600)
	}
	if err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}
