package test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/regtest"
)

func ip(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v %s", strings.Join(args, " "), err, out)
	}
}

// containerAddr returns the address of a container, found through its parent.
func containerAddr(t *testing.T, c *exec.Cmd) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/fib_trie", child(t, c.Process.Pid)))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) == 2 && strings.HasPrefix(f[1], "10.213.") {
			if last, _ := strconv.Atoi(f[1][strings.LastIndexByte(f[1], '.')+1:]); last%2 == 1 {
				return f[1]
			}
		}
	}
	t.Fatalf("no address in %s", b)
	return ""
}

// linkLocal waits until an interface has a usable IPv6 address. That takes a
// moment, because the kernel first asks whether somebody else has it.
func linkLocal(t *testing.T, link string, enter ...string) string {
	t.Helper()
	args := append(enter, "ip", "-6", "-o", "addr", "show", "dev", link, "scope", "link")
	for range 50 {
		out, err := exec.Command(args[0], args[1:]...).Output()
		if err != nil {
			t.Fatal(link, err)
		}
		if f := strings.Fields(string(out)); len(f) > 3 && !strings.Contains(string(out), "tentative") {
			addr, _, _ := strings.Cut(f[3], "/")
			return addr
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s has no IPv6 address", link)
	return ""
}

// hostEnd finds the interface that leads to a container's address.
func hostEnd(t *testing.T, addr string) string {
	t.Helper()
	out, err := exec.Command("ip", "-o", "route", "get", addr).Output()
	f := strings.Fields(string(out))
	if err != nil || len(f) < 3 {
		t.Fatalf("route to %s: %q, %v", addr, out, err)
	}
	return f[2]
}

func TestNetwork(t *testing.T) {
	needRoot(t)
	// A second network namespace plays the internet. It has a server and
	// addresses that a container may reach and one that it may not.
	outside := exec.Command(filepath.Join(dir, "probe"), "serve", ":80")
	outside.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET, Pdeathsig: unix.SIGKILL}
	out, err := outside.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	defer outside.Wait()
	defer outside.Process.Kill()
	bufio.NewReader(out).ReadString('\n')
	pid := strconv.Itoa(outside.Process.Pid)
	in := func(args ...string) {
		t.Helper()
		cmd := append([]string{"-t", pid, "-n", "ip"}, args...)
		if out, err := exec.Command("nsenter", cmd...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v %s", strings.Join(args, " "), err, out)
		}
	}
	ip(t, "link", "add", "ext0", "type", "veth", "peer", "name", "eth0", "netns", pid)
	defer ip(t, "link", "del", "ext0")
	ip(t, "addr", "add", "192.0.2.1/24", "dev", "ext0")
	ip(t, "addr", "add", "169.254.169.1/24", "dev", "ext0")
	ip(t, "link", "set", "ext0", "up")
	in("addr", "add", "192.0.2.2/24", "dev", "eth0")
	in("addr", "add", "169.254.169.254/24", "dev", "eth0")
	in("link", "set", "eth0", "up")

	// Something that listens on all addresses of the host.
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.NotFoundHandler())
	_, hostPort, _ := net.SplitHostPort(l.Addr().String())
	if _, err := tryHTTP("http://192.0.2.1:" + hostPort); err != nil {
		t.Fatal("the test itself is broken:", err)
	}
	if _, err := tryHTTP("http://169.254.169.254"); err != nil {
		t.Fatal("the test itself is broken:", err)
	}

	port := freePort(t)
	server := background(t, "run", "-p", port+":8000", img, "serve", ":8000")
	addr := containerAddr(t, server)

	t.Run("container to internet", func(t *testing.T) {
		// The other side sees the address of the host.
		want(t, probe("get", "http://192.0.2.2"), "192.0.2.1\nok")
	})
	t.Run("published port", func(t *testing.T) {
		if got, err := tryHTTP("http://127.0.0.1:" + port); err != nil {
			t.Errorf("got %q, %v", got, err)
		}
		if _, err := tryHTTP("http://192.0.2.1:" + port); err == nil {
			t.Error("the port is open on all addresses, not only on 127.0.0.1")
		}
	})
	t.Run("container to host", func(t *testing.T) {
		gateway := addr[:strings.LastIndexByte(addr, '.')+1]
		last, _ := strconv.Atoi(addr[len(gateway):])
		for _, a := range []string{"192.0.2.1:", gateway + strconv.Itoa(last-1) + ":"} {
			want(t, probe("dial", a+hostPort), "timeout")
		}
	})
	t.Run("container to host over IPv6", func(t *testing.T) {
		// Both ends of each link have an address that they made themselves.
		if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
			t.Skip("no IPv6")
		}
		dial := func(pid, link string) string {
			target := "[" + linkLocal(t, link) + "%eth0]:" + hostPort
			out, _ := exec.Command("nsenter", "-t", pid, "-n", filepath.Join(dir, "probe"), "dial", target).Output()
			return strings.TrimSpace(string(out))
		}
		if got := dial(pid, "ext0"); got != "ok" {
			t.Fatal("the test itself is broken:", got)
		}
		c := child(t, server.Process.Pid)
		linkLocal(t, "eth0", "nsenter", "-t", strconv.Itoa(c), "-n")
		if got := dial(strconv.Itoa(c), hostEnd(t, addr)); got != "timeout" {
			t.Errorf("got %q, want a timeout", got)
		}
	})
	t.Run("container to container", func(t *testing.T) {
		want(t, probe("dial", addr+":8000"), "timeout")
	})
	t.Run("container to the cloud's metadata", func(t *testing.T) {
		want(t, probe("dial", "169.254.169.254:80"), "timeout")
	})
	t.Run("internet to container", func(t *testing.T) {
		in("route", "add", "10.213.0.0/19", "via", "192.0.2.1")
		out, _ := exec.Command("nsenter", "-t", pid, "-n", filepath.Join(dir, "probe"), "dial", addr+":8000").Output()
		if strings.TrimSpace(string(out)) != "timeout" {
			t.Errorf("got %q, want a timeout", out)
		}
	})
	t.Run("no network", func(t *testing.T) {
		want(t, probe("-net=false", "--", "dial", "192.0.2.2:80"), "ENETUNREACH")
	})
	t.Run("port in use", func(t *testing.T) {
		if r := probe("-p", hostPort+":80", "--", "id"); r.status != 125 || !strings.Contains(r.err, "in use") {
			t.Errorf("got %v", r)
		}
	})
}

func TestPidsLimit(t *testing.T) {
	needController(t, "pids")
	t.Parallel()
	r := probe("-pids", "40", "--", "forks")
	n, err := strconv.Atoi(strings.TrimSuffix(r.out, "\nok"))
	if err != nil || n < 1 || n > 40 {
		t.Errorf("started %d processes with a limit of 40 threads: %v", n, r)
	}
}

func TestMemoryLimit(t *testing.T) {
	needController(t, "memory")
	t.Parallel()
	want(t, probe("-memory", "128m", "--", "memory", "32"), "32\nok")
	r := probe("-memory", "64m", "--", "memory", "200")
	if r.status != 137 || !strings.Contains(r.err, "out of memory") {
		t.Errorf("200 MiB with a limit of 64: %v", r)
	}
}

func TestCPULimit(t *testing.T) {
	needController(t, "cpu")
	r := probe("-cpus", "0.25", "--", "spin")
	percent, err := strconv.Atoi(strings.TrimSuffix(r.out, "\nok"))
	// The kernel is not exact, least of all in a virtual machine. Without a
	// limit it would be 100 for each processor.
	if err != nil || percent < 10 || percent > 60 {
		t.Errorf("got %d %% of a processor, want about 25: %v", percent, r)
	}
}

func TestLimitThatCannotBeSet(t *testing.T) {
	needRoot(t)
	r := probe("-memory", "1", "--", "id")
	if r.status == 0 {
		t.Errorf("ran with a limit of one byte: %v", r)
	}
	for _, m := range []string{"x", "-1", "1t", "9999999999g", "0"} {
		if r := probe("-memory", m, "--", "id"); r.status != 2 {
			t.Errorf("memory %s: %v", m, r)
		}
	}
}

// If cellblock is killed, the container has to end too, and the next command
// cleans up.
func TestParentKilled(t *testing.T) {
	needRoot(t)
	for _, name := range []string{"sleep", "orphan"} {
		c := background(t, "run", img, name)
		pid := child(t, c.Process.Pid)
		if r := cell("ps"); strings.Count(r.out, name) != 1 {
			t.Errorf("ps: %v", r)
		}
		c.Process.Kill()
		c.Wait()
		if name == "sleep" {
			waitGone(t, pid)
		}
		if r := cell("ps"); r.status != 0 || strings.Contains(r.out, name) {
			t.Errorf("ps: %v", r)
		}
		waitGone(t, pid)
		checkClean(t)
	}
}

// checkClean looks for anything that containers have left behind.
func checkClean(t *testing.T) {
	t.Helper()
	for _, d := range []string{"containers", "tmp"} {
		if e, err := os.ReadDir(filepath.Join(os.Getenv("CELLBLOCK_DIR"), d)); err != nil || len(e) > 0 {
			t.Errorf("%s has %d entries, %v", d, len(e), err)
		}
	}
	links, _ := net.Interfaces()
	for _, l := range links {
		if strings.HasPrefix(l.Name, "cblk") {
			t.Errorf("interface %s is left", l.Name)
		}
	}
	groups, _ := filepath.Glob("/sys/fs/cgroup/cellblock/*/cgroup.procs")
	unified, _ := filepath.Glob("/sys/fs/cgroup/unified/cellblock/*/cgroup.procs")
	if g := append(groups, unified...); len(g) > 0 {
		t.Errorf("cgroups are left: %s", g)
	}
	mounts, _ := os.ReadFile("/proc/self/mountinfo")
	if strings.Contains(string(mounts), "overlay overlay") && strings.Contains(string(mounts), "upperdir=rw/upper") {
		t.Error("an overlay is still mounted on the host")
	}
}

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0)
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err = os.OpenFile(fmt.Sprint("/dev/pts/", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return master, slave
}

func TestTerminal(t *testing.T) {
	needRoot(t)
	t.Parallel()
	master, slave := openPTY(t)
	defer master.Close()
	defer slave.Close()
	unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 101, Row: 33})
	before, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "run", img, "tty")
	cmd.Env = append(os.Environ(), "TERM=test")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	r := bufio.NewReader(master)
	line := func(want string) {
		t.Helper()
		got := make(chan string, 1)
		go func() { s, _ := r.ReadString('\n'); got <- strings.TrimSpace(s) }()
		select {
		case s := <-got:
			if s != want {
				t.Fatalf("got %q, want %q", s, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no output, want %q", want)
		}
	}
	line("101x33 test")
	unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: 80, Row: 24})
	cmd.Process.Signal(unix.SIGWINCH)
	line("80x24")
	// Ctrl-C goes through as a key and becomes a signal in the container.
	io.WriteString(master, "\x03")
	line("^Cok")
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
	after, _ := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if *after != *before {
		t.Error("the terminal was not set back")
	}
}

// rootless runs cellblock as a user without rights, with a store of its own.
func rootless(t *testing.T, home string, args ...string) result {
	cmd := exec.Command(program, args...)
	if os.Getuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: other, Gid: other}}
	}
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + home, "PATH=/bin:/usr/bin"}
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); cmd.ProcessState == nil {
		t.Fatal(err)
	}
	// The first run also says that it pulls the image.
	return result{strings.TrimSpace(out.String()), strings.TrimSpace(errOut.String()), cmd.ProcessState.ExitCode()}
}

func TestRootless(t *testing.T) {
	t.Parallel()
	home, err := os.MkdirTemp(dir, "home-")
	if err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	if uid == 0 {
		uid = other
		os.Chown(home, other, other)
	}
	run := func(args ...string) result { return rootless(t, home, append([]string{"run"}, args...)...) }

	r := run(img, "id")
	if !strings.HasPrefix(r.out, "0 0 ") {
		t.Fatalf("id: %v", r)
	}
	r = run(img, "cat", "/proc/self/uid_map")
	if f := strings.Fields(r.out); len(f) < 3 || f[0] != "0" || f[1] != strconv.Itoa(uid) || f[2] != "1" {
		t.Errorf("uid_map: %v", r)
	}
	want(t, run(img, "status", "CapEff", "NoNewPrivs", "Seccomp"), "CapEff 00000000000405fb\nNoNewPrivs 1\nSeccomp 2\nok")
	want(t, run(img, "write", "/etc/marker", "x"), "ok")
	want(t, run(img, "cat", "/etc/marker"), "in the containerok")
	want(t, run(img, "dial", "192.0.2.2:80"), "ENETUNREACH")
	want(t, run(img, "mknod", "/tmp/disk"), "EPERM")

	name, content := secret(t)
	want(t, run(img, "search", name, content), "ok")
	want(t, run("-cap-add", "ALL", img, "chroot", name, content), "ok")
	want(t, run("-v", filepath.Dir(name)+":/data:ro", img, "cat", "/data/secret"), content+"ok")
	if uid == other { // otherwise the file belongs to the user
		want(t, run("-v", filepath.Dir(name)+":/data", img, "write", "/data/secret", "x"), "EACCES")
	}
	want(t, run("-v", home+":/data", img, "write", "/data/new", "x"), "ok")
	want(t, run("-v", home+":/data:ro", img, "write", "/data/new", "x"), "EROFS")
	if r := run("-memory", "10m", img, "id"); r.status != 125 {
		t.Errorf("limit without root: %v", r)
	}
	if r := run("-u", "web", img, "id"); r.status != 125 {
		t.Errorf("second user without root: %v", r)
	}

	// Layers with whiteouts, and directories that can't be entered.
	locked := regtest.Dir("locked")
	locked.Mode = 0o500
	i := push("rootless", nil, regtest.File("etc/.wh.marker", ""), locked, regtest.File("locked/x", "x"))
	want(t, run(i, "cat", "/etc/marker"), "ENOENT")
	want(t, run(i, "chmod", "/tmp", "0"), "ok")
	if r := rootless(t, home, "rmi", i); r.status != 0 {
		t.Errorf("rmi: %v", r)
	}
	for _, d := range []string{"containers", "tmp"} {
		if e, err := os.ReadDir(filepath.Join(home, ".local/share/cellblock", d)); err != nil || len(e) > 0 {
			t.Errorf("%s has %d entries, %v", d, len(e), err)
		}
	}
}
