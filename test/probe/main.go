// Command probe runs inside of a container for the tests. Each probe tries
// one thing and prints what came of it: "ok", the name of the errno, or a
// value.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var probes = map[string]func(args []string) error{
	"write":   write,
	"cat":     cat,
	"syscall": rawSyscall,
	"clone3":  clone3,
	"int80":   func([]string) error { int80(); return nil },
	"search":  search,
	"chroot":  chroot,
	"mknod": func(a []string) error {
		return unix.Mknod(a[0], unix.S_IFBLK|0o600, int(unix.Mkdev(254, 0)))
	},
	"chmod": func(a []string) error {
		mode, _ := strconv.ParseUint(a[1], 8, 32)
		return unix.Chmod(a[0], uint32(mode))
	},
	"chown": func(a []string) error {
		uid, _ := strconv.Atoi(a[1])
		return os.Chown(a[0], uid, uid)
	},
	"status":   status,
	"fds":      fds,
	"id":       id,
	"exit":     func(a []string) error { n, _ := strconv.Atoi(a[0]); os.Exit(n); return nil },
	"echo":     func(a []string) error { fmt.Println(strings.Join(a, " ")); return nil },
	"env":      func([]string) error { fmt.Println(strings.Join(os.Environ(), "\n")); return nil },
	"copy":     func([]string) error { _, err := io.Copy(os.Stdout, os.Stdin); return err },
	"stderr":   func([]string) error { return os.WriteFile("/dev/stderr", []byte("by name\n"), 0) },
	"killall":  func([]string) error { return unix.Kill(-1, unix.SIGKILL) },
	"sleep":    func([]string) error { fmt.Println("started"); time.Sleep(time.Minute); return nil },
	"orphan":   orphan,
	"stubborn": stubborn,
	"handler":  handler,
	"tty":      tty,
	"dial":     dial,
	"serve":    serve,
	"get":      get,
	"forks":    forks,
	"memory":   memory,
	"spin":     spin,
}

func main() {
	if len(os.Args) < 2 || probes[os.Args[1]] == nil {
		fmt.Println("no such probe")
		os.Exit(2)
	}
	switch err := probes[os.Args[1]](os.Args[2:]); err {
	case nil:
		fmt.Println("ok")
	default:
		fmt.Println(name(err))
		os.Exit(1)
	}
}

// name returns the name of the errno in err, or its text.
func name(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		return unix.ErrnoName(e)
	}
	return err.Error()
}

func write(a []string) error {
	f, err := os.OpenFile(a[0], os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(a[1])
	return err
}

func cat(a []string) error {
	b, err := os.ReadFile(a[0])
	os.Stdout.Write(b)
	return err
}

// buffer is some valid memory for system calls that want a pointer.
var buffer [4096]byte

// rawSyscall makes the system call with the given number and arguments. "ptr"
// stands for a pointer to zeros.
func rawSyscall(a []string) error {
	runtime.LockOSThread()
	var v [7]uintptr
	for i, s := range a {
		if s == "ptr" {
			v[i] = uintptr(unsafe.Pointer(&buffer))
			continue
		}
		n, err := strconv.ParseUint(s, 0, 64)
		if err != nil {
			return err
		}
		v[i] = uintptr(n)
	}
	if _, _, e := unix.RawSyscall6(v[0], v[1], v[2], v[3], v[4], v[5], v[6]); e != 0 {
		return e
	}
	return nil
}

func clone3([]string) error {
	args := [11]uint64{0: unix.CLONE_NEWUSER, 4: uint64(unix.SIGCHLD)}
	pid, _, e := unix.RawSyscall(unix.SYS_CLONE3, uintptr(unsafe.Pointer(&args)), unsafe.Sizeof(args), 0)
	if e != 0 {
		return e
	}
	if pid == 0 {
		unix.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
	}
	return nil
}

// search looks for a file with the given content in all places from where a
// process could see more than its own root directory.
func search(a []string) error {
	var starts []string
	for _, p := range []string{"/", "/proc/*/root", "/proc/*/cwd", "/proc/*/fd/*", "/proc/*/task/*/root"} {
		m, _ := filepath.Glob(p)
		starts = append(starts, m...)
	}
	for _, s := range starts {
		for _, up := range []string{"", strings.Repeat("/..", 20)} {
			b, err := os.ReadFile(s + up + a[0])
			if err == nil && strings.Contains(string(b), a[1]) {
				return fmt.Errorf("found it through %s%s", s, up)
			}
		}
	}
	return nil
}

// chroot is the classic way out of a chroot: keep a directory open outside of
// a new root, go back to it and climb up.
func chroot(a []string) error {
	if err := os.MkdirAll("/tmp/jail", 0o755); err != nil {
		return err
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	if err := unix.Chroot("/tmp/jail"); err != nil {
		return err
	}
	if err := unix.Fchdir(fd); err != nil {
		return err
	}
	for range 64 {
		unix.Chdir("..")
	}
	if err := unix.Chroot("."); err != nil {
		return err
	}
	return search(a)
}

func status(a []string) error {
	b, err := os.ReadFile("/proc/self/status")
	for line := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(line, ":")
		if slices.Contains(a, k) {
			fmt.Println(k, strings.TrimSpace(v))
		}
	}
	return err
}

// fds lists descriptors that were open at the start, beyond the first three.
// Close-on-exec tells them from those of the Go runtime.
func fds([]string) error {
	for fd := 3; fd < 1024; fd++ {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err == nil && flags&unix.FD_CLOEXEC == 0 {
			target, _ := os.Readlink(fmt.Sprint("/proc/self/fd/", fd))
			fmt.Println(fd, target)
		}
	}
	return nil
}

func id([]string) error {
	groups, err := os.Getgroups()
	dir, _ := os.Getwd()
	fmt.Println(os.Getuid(), os.Getgid(), groups, dir, os.Getenv("HOME"))
	return err
}

func stubborn([]string) error {
	signal.Ignore(unix.SIGTERM)
	fmt.Println("started")
	time.Sleep(time.Minute)
	return nil
}

// orphan turns off the signal that would end it with its parent.
func orphan([]string) error {
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, 0, 0, 0, 0); err != nil {
		return err
	}
	return stubborn(nil)
}

func handler([]string) error {
	c := make(chan os.Signal, 1)
	signal.Notify(c, unix.SIGTERM)
	fmt.Println("started")
	<-c
	os.Exit(7)
	return nil
}

func tty([]string) error {
	ws, err := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
	if err != nil {
		return err
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, unix.SIGINT, unix.SIGWINCH)
	fmt.Printf("%dx%d %s\n", ws.Col, ws.Row, os.Getenv("TERM"))
	for s := range c {
		if s == unix.SIGINT {
			return nil
		}
		ws, _ := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
		fmt.Printf("%dx%d\n", ws.Col, ws.Row)
	}
	return nil
}

func dial(a []string) error {
	c, err := net.DialTimeout("tcp", a[0], time.Second)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return errors.New("timeout")
		}
		return err
	}
	return c.Close()
}

// serve answers with the address of the client.
func serve(a []string) error {
	l, err := net.Listen("tcp", a[0])
	if err != nil {
		return err
	}
	fmt.Println("started")
	return http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprint(w, host)
	}))
}

func get(a []string) error {
	c := http.Client{Timeout: 3 * time.Second}
	r, err := c.Get(a[0])
	if err != nil {
		return err
	}
	b, err := io.ReadAll(r.Body)
	fmt.Println(string(b))
	return err
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// forks starts children until that fails and prints how many there were.
func forks([]string) error {
	n := 0
	for ; n < 2000; n++ {
		if err := exec.Command("/proc/self/exe", "sleep").Start(); err != nil {
			break
		}
	}
	fmt.Println(n)
	return nil
}

// memory uses the given number of MiB.
func memory(a []string) error {
	b := bytes.Repeat([]byte{1}, atoi(a[0])<<20)
	fmt.Println(len(b) >> 20)
	return nil
}

// spin keeps all processors busy for a while and prints how much processor
// time it got, in percent of the time that passed.
func spin([]string) error {
	for range runtime.NumCPU() {
		go func() {
			for {
			}
		}()
	}
	start := time.Now()
	time.Sleep(2 * time.Second)
	var u unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &u); err != nil {
		return err
	}
	fmt.Println(100 * (u.Utime.Nano() + u.Stime.Nano()) / int64(time.Since(start)))
	return nil
}
