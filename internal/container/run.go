// Package container starts programs in containers.
//
// The program that calls Run stays the parent of the container and waits for
// it. The first process of the container is this same executable, started
// again in new namespaces (see init.go). It builds the container from inside
// and then becomes the command.
package container

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/cgroup"
	"github.com/i-redspector/cellblock/internal/image"
	"github.com/i-redspector/cellblock/internal/network"
)

// Options say what to run and how. Empty fields take the image's value.
type Options struct {
	Args       []string // replace the image's command
	Entrypoint string   // replaces the image's entrypoint
	Env        []string
	Dir        string
	User       string
	Hostname   string

	Volumes  []Volume
	Ports    []network.Port
	Network  bool
	Limits   cgroup.Limits
	Caps     CapSet
	ReadOnly bool

	// Stdin and the others are where the container's input comes from and its
	// output goes to. If Stdin and Stdout are terminals, the container gets a
	// terminal too.
	Stdin          *os.File
	Stdout, Stderr io.Writer
}

// firstID is where the user ids of the containers start on the host. Each
// container has 65536 of its own, below the ids that systemd reserves.
const firstID = 0x70000000

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Run runs a command in a new container made from a pulled image and returns
// its exit status, or 128 and the signal that ended it. The container is
// removed afterwards.
func Run(s *image.Store, ref image.Ref, o Options) (status int, err error) {
	unlock, err := s.Lock()
	if err != nil {
		return 0, err
	}
	img, err := s.Get(ref)
	if err != nil {
		unlock()
		return 0, err
	}
	args := o.command(img)
	if len(args) == 0 {
		unlock()
		return 0, fmt.Errorf("%s has no default command, name one", ref)
	}
	st := &State{ID: newID(), Image: img.Name, Command: args, Started: time.Now(), Layers: img.Config.Layers()}
	lock, err := create(s, st)
	unlock()
	if err != nil {
		return 0, err
	}
	defer func() {
		unlock, lerr := s.Lock()
		if lerr == nil {
			lerr = cleanup(s, st.ID, st.Slot)
			unlock()
		}
		lock.Close()
		err = errors.Join(err, lerr)
	}()

	c := &container{store: s, state: st, options: o, image: img}
	return c.run()
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// command combines the image's entrypoint and command with the options, by the
// rules of Docker: a new entrypoint drops the image's command.
func (o *Options) command(img *image.Image) []string {
	c := img.Config.Config
	args := o.Args
	if o.Entrypoint != "" {
		return append([]string{o.Entrypoint}, args...)
	}
	if len(args) == 0 {
		args = c.Cmd
	}
	return slices.Concat(c.Entrypoint, args)
}

// mergeEnv returns the variables of all lists. A later one wins.
func mergeEnv(lists ...[]string) []string {
	var env []string
	for _, e := range slices.Concat(lists...) {
		name, _, ok := strings.Cut(e, "=")
		if !ok || name == "" {
			continue
		}
		i := slices.IndexFunc(env, func(have string) bool { return strings.HasPrefix(have, name+"=") })
		if i >= 0 {
			env[i] = e
		} else {
			env = append(env, e)
		}
	}
	return env
}

type container struct {
	store   *image.Store
	state   *State
	options Options
	image   *image.Image

	cmd    *exec.Cmd
	sock   int // to the first process
	stderr bytes.Buffer
}

// idBase is the user id on the host that is root in the container.
func (c *container) idBase() int { return firstID + c.state.Slot<<16 }

func (c *container) run() (status int, err error) {
	// The kernel ends the container when the thread that started it does, not
	// when the process does. So this goroutine keeps its thread until the end.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var group *cgroup.Group
	if !c.store.Rootless {
		if group, err = cgroup.New(c.state.ID, c.options.Limits); err != nil {
			// It is only needed for limits. Cleaning up after a crash is
			// better with it, but works without.
			if c.options.Limits != (cgroup.Limits{}) {
				return 0, err
			}
			group = nil
		}
	} else if c.options.Limits != (cgroup.Limits{}) {
		return 0, errors.New("limits need root")
	}

	if err := c.start(group); err != nil {
		return 0, err
	}
	defer unix.Close(c.sock)
	defer c.kill()
	outside, err := c.prepare()
	if err != nil {
		c.kill() // so that all of stderr is there
		if msg := strings.TrimSpace(c.stderr.String()); msg != "" {
			err = fmt.Errorf("%w\n%s", err, msg)
		}
		return 0, err
	}
	status, err = c.supervise(outside)
	if err == nil && group != nil && status == 128+int(unix.SIGKILL) && group.OOMKilled() {
		err = &ExitError{status, "the container was out of memory"}
	}
	return status, err
}

// kill ends the container if it hasn't ended by itself.
func (c *container) kill() {
	if c.cmd.ProcessState == nil {
		c.cmd.Process.Kill()
		c.cmd.Wait()
	}
}

// ExitError is an error that comes with an exit status.
type ExitError struct {
	Status int
	msg    string
}

func (e *ExitError) Error() string { return e.msg }

// start starts the first process in its namespaces.
func (c *container) start(group *cgroup.Group) error {
	self, err := sealedSelf()
	if err != nil {
		return err
	}
	defer self.Close()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return os.NewSyscallError("socketpair", err)
	}
	theirs := os.NewFile(uintptr(pair[1]), "init")
	defer theirs.Close()

	attr := &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWNET |
			unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP,
		Credential: &syscall.Credential{},
		Pdeathsig:  unix.SIGKILL,
	}
	if c.store.Rootless {
		// Without help from root, a user can map only their own ids.
		attr.UidMappings = []syscall.SysProcIDMap{{HostID: os.Geteuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{HostID: os.Getegid(), Size: 1}}
		attr.Credential.NoSetGroups = true
	} else {
		ids := []syscall.SysProcIDMap{{HostID: c.idBase(), Size: maxID + 1}}
		attr.UidMappings, attr.GidMappings = ids, ids
		attr.GidMappingsEnableSetgroups = true
	}
	if group != nil {
		// The process starts inside its cgroup, so nothing it does is missed.
		dir, err := group.Open()
		if err != nil {
			return err
		}
		defer dir.Close()
		attr.UseCgroupFD = true
		attr.CgroupFD = int(dir.Fd())
	}
	c.cmd = &exec.Cmd{
		Path:        fdPath(self),
		Args:        []string{initName},
		Env:         []string{},
		Stderr:      &c.stderr,
		ExtraFiles:  []*os.File{theirs},
		SysProcAttr: attr,
	}
	if err := c.cmd.Start(); err != nil {
		unix.Close(pair[0])
		return fmt.Errorf("start the container: %w", err)
	}
	c.sock = pair[0]
	return nil
}

func fdPath(f *os.File) string { return "/proc/self/fd/" + strconv.Itoa(int(f.Fd())) }

// sealedSelf copies this executable into memory and makes the copy read-only
// for good. A process in the container can get hold of the program that
// started it, through /proc/<pid>/exe. If that were the file on disk, a
// rootless container, which has the same user id, could replace it and wait
// for the user to run it. This happened to runc (CVE-2019-5736).
func sealedSelf() (*os.File, error) {
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	defer exe.Close()
	fd, err := unix.MemfdCreate("cellblock", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_EXEC)
	if err == unix.EINVAL { // before Linux 6.3 all of them are executable
		fd, err = unix.MemfdCreate("cellblock", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	}
	if err != nil {
		return nil, os.NewSyscallError("memfd_create", err)
	}
	f := os.NewFile(uintptr(fd), "cellblock")
	if _, err = io.Copy(f, exe); err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS,
			unix.F_SEAL_SEAL|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_WRITE)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// prepare gives the first process what it can't get from inside, and returns
// the parent's ends of its stdin, stdout and stderr.
func (c *container) prepare() ([]*os.File, error) {
	o := &c.options
	config := c.image.Config.Config
	s := setup{
		Rootless:  c.store.Rootless,
		Writable:  filepath.Join(containersDir(c.store), c.state.ID, "rw"),
		Volumes:   o.Volumes,
		Args:      c.state.Command,
		Dir:       cmp.Or(o.Dir, config.WorkingDir, "/"),
		User:      cmp.Or(o.User, config.User),
		Hostname:  cmp.Or(o.Hostname, c.state.ID),
		Caps:      o.Caps,
		ReadOnly:  o.ReadOnly,
		Slot:      c.state.Slot,
		Connected: o.Network,
	}
	for _, id := range slices.Backward(c.state.Layers) {
		s.Layers = append(s.Layers, c.store.LayerDir(id))
	}
	s.Dir = filepath.Join("/", s.Dir)
	defaults := []string{"PATH=" + defaultPath, "HOSTNAME=" + s.Hostname}
	out, isFile := o.Stdout.(*os.File)
	if s.TTY = isFile && isTerminal(o.Stdin) && isTerminal(out); s.TTY {
		defaults = append(defaults, "TERM="+cmp.Or(os.Getenv("TERM"), "xterm"))
	}
	s.Env = mergeEnv(defaults, config.Env, o.Env)

	pid := c.cmd.Process.Pid
	if s.Connected {
		for _, a := range network.Nameservers() {
			s.Nameservers = append(s.Nameservers, a.String())
		}
		if err := network.Connect(c.state.Slot, pid); err != nil {
			return nil, err
		}
	}

	var mounts []int
	defer func() { closeAll(mounts) }()
	if !s.Rootless {
		// On disk the files of an image belong to users 0 to 65535. These
		// mounts add the container's range to them, and take it off again when
		// the container writes, so all containers can share the layers.
		userns, err := os.Open("/proc/" + strconv.Itoa(pid) + "/ns/user")
		if err != nil {
			return nil, err
		}
		defer userns.Close()
		for _, dir := range append(slices.Clone(s.Layers), s.Writable) {
			fd, err := copyMount(dir, 0, false, userns)
			if err != nil {
				return nil, err
			}
			mounts = append(mounts, fd)
		}
		for _, v := range s.Volumes {
			fd, err := v.mount(c.idBase())
			if err != nil {
				return nil, fmt.Errorf("volume %s: %w", v.Source, err)
			}
			mounts = append(mounts, fd)
		}
	}
	if len(mounts) > maxDescriptors {
		return nil, errors.New("too many layers and volumes")
	}
	if err := send(c.sock, s, mounts...); err != nil {
		return nil, err
	}
	var r reply
	fds, err := receive(c.sock, &r)
	if err != nil {
		return nil, fmt.Errorf("the container ended during its setup: %w", err)
	}
	var files []*os.File
	for _, fd := range fds {
		files = append(files, os.NewFile(uintptr(fd), "container"))
	}
	if r.Error != "" {
		return nil, &ExitError{r.Code, r.Error}
	}
	return files, nil
}

// supervise lets the command start, connects it to the outside and waits.
func (c *container) supervise(outside []*os.File) (int, error) {
	defer func() {
		for _, f := range outside {
			f.Close()
		}
	}()
	o := &c.options
	for _, p := range o.Ports {
		l, err := network.Publish(p, network.Addr(c.state.Slot))
		if err != nil {
			return 0, err
		}
		defer l.Close()
	}

	signals := make(chan os.Signal, 16)
	signal.Notify(signals, unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT, unix.SIGUSR1, unix.SIGUSR2, unix.SIGWINCH)
	defer signal.Stop(signals)

	var output sync.WaitGroup
	tty := len(outside) == 1
	if tty {
		master := outside[0]
		copySize(master, o.Stdin)
		restore, err := makeRaw(o.Stdin)
		if err != nil {
			return 0, err
		}
		defer restore()
		go io.Copy(master, o.Stdin)
		// When the last process is gone, reading fails with EIO.
		output.Go(func() { io.Copy(o.Stdout, master) })
	} else {
		go func() {
			if o.Stdin != nil {
				io.Copy(outside[0], o.Stdin)
			}
			outside[0].Close()
		}()
		output.Go(func() { io.Copy(o.Stdout, outside[1]) })
		output.Go(func() { io.Copy(o.Stderr, outside[2]) })
	}

	// The first process may have failed already and be gone. Its reason is still
	// in the socket then.
	if err := send(c.sock, struct{}{}); err != nil && !errors.Is(err, unix.EPIPE) {
		return 0, err
	}
	var failed reply
	if _, err := receive(c.sock, &failed); err != nil && err != io.EOF {
		return 0, err
	}

	done := make(chan error, 1)
	go func() { done <- c.cmd.Wait() }()
	var deadline <-chan time.Time
	for {
		select {
		case <-done:
			output.Wait()
			if failed.Error != "" {
				return 0, &ExitError{failed.Code, failed.Error}
			}
			ws := c.cmd.ProcessState.Sys().(syscall.WaitStatus)
			if ws.Signaled() {
				return 128 + int(ws.Signal()), nil
			}
			return ws.ExitStatus(), nil
		case <-deadline:
			c.cmd.Process.Kill()
		case sig := <-signals:
			switch sig {
			case unix.SIGWINCH:
				if tty {
					copySize(outside[0], o.Stdin)
				}
				continue
			case unix.SIGINT, unix.SIGTERM:
				// The kernel ignores a signal for the first process of a
				// container if the program has no handler for it. So give it
				// some time, but don't wait forever.
				if deadline != nil {
					c.cmd.Process.Kill()
					continue
				}
				deadline = time.After(stopTimeout)
			}
			c.cmd.Process.Signal(sig)
		}
	}
}

// stopTimeout is how long a container may take to end after the first SIGINT
// or SIGTERM. A second one kills it at once.
const stopTimeout = 10 * time.Second
