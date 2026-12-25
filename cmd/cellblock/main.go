// Command cellblock runs programs from container images in isolation.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/cgroup"
	"github.com/i-redspector/cellblock/internal/container"
	"github.com/i-redspector/cellblock/internal/image"
	"github.com/i-redspector/cellblock/internal/network"
)

const usage = `usage:
  cellblock run [flags] image [command...]
  cellblock pull image
  cellblock images
  cellblock rmi image
  cellblock ps

"cellblock run -h" lists the flags.
`

func main() {
	container.Reexec()
	status, err := command(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "cellblock:", err)
		var e *container.ExitError
		switch {
		case errors.As(err, &e):
			status = e.Status
		case status == 0:
			status = 125
		}
	}
	os.Exit(status)
}

func command(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2, nil
	}
	name, args := args[0], args[1:]
	switch name {
	case "run":
		return run(args)
	case "pull", "rmi":
		if len(args) != 1 {
			return 2, fmt.Errorf("%s takes one image", name)
		}
		ref, err := image.ParseRef(args[0])
		if err != nil {
			return 2, err
		}
		store, err := openStore()
		if err != nil {
			return 0, err
		}
		if name == "pull" {
			_, err = pull(store, ref)
			return 0, err
		}
		return 0, remove(store, ref)
	case "images", "ps":
		if len(args) != 0 {
			return 2, fmt.Errorf("%s takes no arguments", name)
		}
		store, err := openStore()
		if err != nil {
			return 0, err
		}
		if name == "images" {
			return 0, listImages(store)
		}
		return 0, listContainers(store)
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
		return 0, nil
	}
	return 2, fmt.Errorf("unknown command %q\n%s", name, usage)
}

// openStore opens /var/lib/cellblock, or a directory in the user's home if
// the user isn't root.
func openStore() (*image.Store, error) {
	rootless := os.Geteuid() != 0
	dir := os.Getenv("CELLBLOCK_DIR")
	switch {
	case dir != "":
	case !rootless:
		dir = "/var/lib/cellblock"
	default:
		if dir = os.Getenv("XDG_DATA_HOME"); dir == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			dir = filepath.Join(home, ".local/share")
		}
		dir = filepath.Join(dir, "cellblock")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	return image.OpenStore(dir, rootless)
}

func pull(s *image.Store, ref image.Ref) (*image.Image, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, unix.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "pulling %s\n", ref)
	img, err := s.Pull(ctx, ref, os.Stderr)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr, img.Digest)
	return img, nil
}

func remove(s *image.Store, ref image.Ref) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	running, err := container.Running(s)
	if err != nil {
		return err
	}
	var layers []string
	for _, c := range running {
		layers = append(layers, c.Layers...)
	}
	return s.Remove(ref, layers)
}

func listImages(s *image.Store) error {
	list, err := s.List()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "IMAGE\tDIGEST\tDOWNLOAD\tPULLED")
	for _, img := range list {
		fmt.Fprintf(w, "%s\t%.12s\t%.1f MB\t%s\n", img.Name, strings.TrimPrefix(img.Digest, "sha256:"),
			float64(img.Size)/1e6, img.Pulled.Local().Format(time.DateTime))
	}
	return w.Flush()
}

func listContainers(s *image.Store) error {
	unlock, err := s.Lock()
	if err != nil {
		return err
	}
	list, err := container.Running(s)
	unlock()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "ID\tIMAGE\tCOMMAND\tSTARTED")
	for _, c := range list {
		fmt.Fprintf(w, "%s\t%s\t%.40q\t%s\n", c.ID, c.Image, strings.Join(c.Command, " "), c.Started.Format(time.DateTime))
	}
	return w.Flush()
}

// listFlag collects the values of a flag that may be repeated.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, " ") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func run(args []string) (int, error) {
	rootless := os.Geteuid() != 0
	var o container.Options
	var env, volumes, ports, capAdd, capDrop listFlag
	f := flag.NewFlagSet("cellblock run", flag.ContinueOnError)
	f.Var(&env, "e", "set an environment variable, `NAME=value`, or pass on NAME")
	f.Var(&volumes, "v", "show a file or directory of the host, `source:target[:ro]`")
	f.Var(&ports, "p", "open a port, `[address:]port:containerPort`")
	f.StringVar(&o.Dir, "w", "", "working `directory`")
	f.StringVar(&o.User, "u", "", "`user[:group]`, by name or number")
	f.StringVar(&o.Entrypoint, "entrypoint", "", "replace the entrypoint of the image with this `program`")
	f.StringVar(&o.Hostname, "hostname", "", "host `name`")
	f.BoolVar(&o.Network, "net", !rootless, "connect to the network, needs root")
	f.BoolVar(&o.ReadOnly, "read-only", false, "make the root file system read-only")
	memory := f.String("memory", "", "limit for memory, for example 512m or 2g")
	f.Float64Var(&o.Limits.CPUs, "cpus", 0, "limit for processors, for example 1.5")
	f.Int64Var(&o.Limits.PIDs, "pids", 0, "limit for processes and threads (default 1024, if the system can)")
	f.Var(&capAdd, "cap-add", "add a `capability`, for example NET_RAW")
	f.Var(&capDrop, "cap-drop", "drop a `capability`, or ALL")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, nil
		}
		return 2, errors.New("see cellblock run -h")
	}
	if f.NArg() == 0 {
		return 2, errors.New("run needs an image")
	}
	ref, err := image.ParseRef(f.Arg(0))
	if err != nil {
		return 2, err
	}
	o.Args = f.Args()[1:]

	for _, e := range env {
		if name, _, ok := strings.Cut(e, "="); !ok {
			value, set := os.LookupEnv(name)
			if !set {
				continue
			}
			e = name + "=" + value
		}
		o.Env = append(o.Env, e)
	}
	for _, s := range volumes {
		v, err := container.ParseVolume(s)
		if err != nil {
			return 2, err
		}
		o.Volumes = append(o.Volumes, v)
	}
	for _, s := range ports {
		p, err := network.ParsePort(s)
		if err != nil {
			return 2, err
		}
		o.Ports = append(o.Ports, p)
	}
	if rootless && o.Network {
		return 2, errors.New("a network needs root")
	}
	if len(o.Ports) > 0 && !o.Network {
		return 2, errors.New("-p needs a network")
	}
	if o.Limits.Memory, err = parseSize(*memory); err != nil {
		return 2, err
	}
	if o.Limits.CPUs < 0 || o.Limits.PIDs < 0 {
		return 2, errors.New("a limit can't be negative")
	}
	if o.Limits.PIDs == 0 && !rootless && cgroup.Has("pids") {
		o.Limits.PIDs = 1024
	}
	o.Caps = container.DefaultCaps
	for _, s := range capDrop {
		c, err := container.ParseCap(s)
		if err != nil {
			return 2, err
		}
		o.Caps &^= c
	}
	for _, s := range capAdd {
		c, err := container.ParseCap(s)
		if err != nil {
			return 2, err
		}
		o.Caps |= c
	}

	store, err := openStore()
	if err != nil {
		return 0, err
	}
	if _, err := store.Get(ref); errors.Is(err, fs.ErrNotExist) {
		if _, err := pull(store, ref); err != nil {
			return 0, err
		}
	} else if err != nil {
		return 0, err
	}
	o.Stdin, o.Stdout, o.Stderr = os.Stdin, os.Stdout, os.Stderr
	return container.Run(store, ref, o)
}

// parseSize parses a number of bytes with an optional k, m or g.
func parseSize(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	shift := 0
	switch s[len(s)-1] | 0x20 {
	case 'k':
		shift = 10
	case 'm':
		shift = 20
	case 'g':
		shift = 30
	}
	digits := s
	if shift > 0 {
		digits = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n <= 0 || n > 1<<62>>shift {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return n << shift, nil
}
