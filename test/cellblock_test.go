// Package test starts real containers and tries to break out of them.
//
// Most of it needs root. The tests run in a network namespace of their own, so
// they don't touch the firewall of the machine.
package test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/cgroup"
	"github.com/i-redspector/cellblock/internal/regtest"
)

var (
	dir      string // for all files of the tests
	program  string // the cellblock binary
	registry *regtest.Registry
	img      string // name of the image with the probe
	probeBin []byte
)

// other is a user without any rights, for the rootless tests.
const other = 54321

func TestMain(m *testing.M) {
	const inner = "CELLBLOCK_TEST_INNER"
	if os.Getuid() == 0 && os.Getenv(inner) == "" {
		cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
		cmd.Env = append(os.Environ(), inner+"=1")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET, Pdeathsig: unix.SIGKILL}
		if err := cmd.Run(); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(testMain(m))
}

func testMain(m *testing.M) int {
	var err error
	must := func(what string) {
		if err != nil {
			fmt.Fprintln(os.Stderr, what, err)
			os.Exit(1)
		}
	}
	dir, err = os.MkdirTemp("", "cellblock-test-")
	must("temporary directory:")
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)

	program = filepath.Join(dir, "cellblock")
	build := exec.Command("go", "build", "-o", dir, "../cmd/cellblock", "./probe")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := build.CombinedOutput()
	must(string(out))
	probeBin, err = os.ReadFile(filepath.Join(dir, "probe"))
	must("probe:")
	os.Setenv("CELLBLOCK_DIR", filepath.Join(dir, "store"))
	if os.Getuid() == 0 {
		out, err = exec.Command("ip", "link", "set", "lo", "up").CombinedOutput()
		must(string(out))
	}

	registry = regtest.New(noT{})
	defer registry.Close()
	push("probe", nil)
	img = registry.Name("probe:1")
	return m.Run()
}

// noT lets the registry start outside of a test.
type noT struct{ testing.TB }

func (noT) Cleanup(func()) {}

// push makes an image of the probe with some extra files.
func push(repo string, config map[string]any, extra ...regtest.Entry) string {
	base := regtest.Tar(
		regtest.Dir("tmp"), regtest.File("bin/probe", string(probeBin)),
		regtest.File("etc/passwd", "root:x:0:0::/root:/bin/sh\nweb:x:33:34::/home/web:/bin/sh\n"),
		regtest.File("etc/group", "root:x:0:\nweb:x:34:\nlogs:x:35:web,other\n"),
		regtest.File("etc/marker", "in the container"),
	)
	layers := [][]byte{base}
	if len(extra) > 0 {
		layers = append(layers, regtest.Tar(extra...))
	}
	c := map[string]any{"Entrypoint": []string{"probe"}}
	for k, v := range config {
		c[k] = v
	}
	registry.Push(repo+":1", regtest.Image{Config: c, Layers: layers})
	return registry.Name(repo + ":1")
}

func needRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
}

// needController skips a test where the system still uses cgroup v1. On a CI
// server that must not happen unnoticed.
func needController(t *testing.T, name string) {
	needRoot(t)
	if !cgroup.Has(name) {
		if os.Getenv("CI") != "" {
			t.Fatalf("no %s controller in cgroup v2", name)
		}
		t.Skipf("no %s controller in cgroup v2", name)
	}
}

type result struct {
	out, err string
	status   int
}

func (r result) String() string {
	return fmt.Sprintf("status %d, stdout %q, stderr %q", r.status, r.out, r.err)
}

func finish(cmd *exec.Cmd, err error, out, errOut *bytes.Buffer) result {
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return result{err: err.Error(), status: -1}
	}
	return result{strings.TrimSpace(out.String()), strings.TrimSpace(errOut.String()), cmd.ProcessState.ExitCode()}
}

// cell runs cellblock and waits for it.
func cell(args ...string) result {
	cmd := exec.Command(program, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	return finish(cmd, cmd.Run(), &out, &errOut)
}

// probe runs a probe in a container of the standard image. The flags end with
// "--".
func probe(args ...string) result {
	i := slices.Index(args, "--")
	flags := append([]string{"run"}, args[:max(i, 0)]...)
	return cell(slices.Concat(flags, []string{img}, args[i+1:])...)
}

// want checks what a probe printed.
func want(t *testing.T, r result, out string) {
	t.Helper()
	if r.out != out {
		t.Errorf("got %v, want %q", r, out)
	}
}

// background starts a probe and waits until it says "started".
func background(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(program, args...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Signal(unix.SIGTERM)
			cmd.Process.Signal(unix.SIGTERM)
			cmd.Wait()
		}
	})
	r := bufio.NewReader(out)
	if l, err := r.ReadString('\n'); l != "started\n" {
		t.Fatalf("got %q, %v, want started, stderr %q", l, err, &errOut)
	}
	return cmd
}

func TestRun(t *testing.T) {
	needRoot(t)
	t.Parallel()
	want(t, probe("echo", "hello", "world"), "hello world\nok")
	if r := probe("exit", "42"); r.status != 42 {
		t.Errorf("exit 42: %v", r)
	}
	for range 30 { // the answer used to get lost once in a while
		if r := cell("run", "-net=false", "-entrypoint", "/missing", img); r.status != 127 {
			t.Errorf("missing command: %v, want status 127", r)
		}
	}
	if r := cell("run", "-entrypoint", "/etc/passwd", img); r.status != 126 {
		t.Errorf("command that isn't a program: %v, want status 126", r)
	}
	want(t, probe("killall"), "ESRCH") // there is nobody else

	cmd := exec.Command(program, "run", img, "copy")
	cmd.Stdin = strings.NewReader("some input")
	if out, err := cmd.Output(); string(out) != "some inputok\n" {
		t.Errorf("copy: %q, %v", out, err)
	}
}

func TestUserAndEnv(t *testing.T) {
	needRoot(t)
	t.Parallel()
	want(t, probe("id"), "0 0 [] / /root\nok")
	want(t, probe("-u", "web", "-w", "/new/dir", "--", "id"), "33 34 [35] /new/dir /home/web\nok")
	want(t, probe("-u", "7:logs", "--", "id"), "7 35 [] / /\nok")
	want(t, probe("-u", "33:0", "--", "id"), "33 0 [] / /home/web\nok")
	if r := probe("-u", "nobody", "--", "id"); r.status != 125 || !strings.Contains(r.err, "no user") {
		t.Errorf("unknown user: %v", r)
	}
	for _, u := range []string{"70000", "-1", "0:70000"} {
		if r := probe("-u="+u, "--", "id"); r.status != 125 || !strings.Contains(r.err, "out of range") {
			t.Errorf("user %s: %v", u, r)
		}
	}

	i := push("env", map[string]any{"Env": []string{"A=image", "B=image"}, "User": "web", "WorkingDir": "/tmp"})
	r := cell("run", "-e", "B=flag", "-hostname", "box", i, "env")
	for _, e := range []string{"A=image", "B=flag", "HOME=/home/web", "HOSTNAME=box"} {
		if !slices.Contains(strings.Split(r.out, "\n"), e) {
			t.Errorf("%s is missing in %v", e, r)
		}
	}
	if strings.Contains(r.out, "CELLBLOCK") {
		t.Errorf("the environment of the host is visible: %v", r)
	}
	want(t, cell("run", i, "id"), "33 34 [35] /tmp /home/web\nok")

	// The user can open stderr by name, as many images do for their logs.
	if r := cell("run", i, "stderr"); r.err != "by name" {
		t.Errorf("/dev/stderr: %v", r)
	}
}

// Everything that the privileges allow and forbid, seen from the inside.
func TestPrivileges(t *testing.T) {
	needRoot(t)
	t.Parallel()
	want(t, probe("status", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"),
		"CapInh 0000000000000000\nCapPrm 00000000000405fb\nCapEff 00000000000405fb\n"+
			"CapBnd 00000000000405fb\nCapAmb 0000000000000000\nNoNewPrivs 1\nSeccomp 2\nok")
	want(t, probe("-u", "web", "--", "status", "CapPrm", "CapEff"), "CapPrm 0000000000000000\nCapEff 0000000000000000\nok")
	want(t, probe("-cap-drop", "ALL", "-cap-add", "CHOWN", "--", "status", "CapEff", "CapBnd"),
		"CapEff 0000000000000001\nCapBnd 0000000000000001\nok")
	want(t, probe("fds"), "ok")

	// On the host, the container's root is a user without any rights.
	c := background(t, "run", img, "sleep")
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", child(t, c.Process.Pid)))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); f[0] == "Uid:" {
			if uid, _ := strconv.Atoi(f[1]); uid < 1<<30 {
				t.Errorf("root in the container is user %d on the host", uid)
			}
		}
	}
}

// child returns the process id of the only child of a process.
func child(t *testing.T, pid int) int {
	tasks, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", pid))
	for _, f := range tasks {
		if b, _ := os.ReadFile(f); len(b) > 0 {
			n, err := strconv.Atoi(strings.Fields(string(b))[0])
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("process %d has no child", pid)
	return 0
}

// System calls that must fail, and how. The arguments are such that without a
// filter most of them would fail in another way or succeed.
func TestSystemCalls(t *testing.T) {
	needRoot(t)
	t.Parallel()
	nr := func(n int) string { return strconv.Itoa(n) }
	hex := func(n uint64) string { return fmt.Sprintf("%#x", n) }
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"mount", []string{nr(unix.SYS_MOUNT), "ptr", "ptr", "ptr", "0", "0"}, "EPERM"},
		{"fsopen", []string{nr(unix.SYS_FSOPEN), "ptr"}, "EPERM"},
		{"umount", []string{nr(unix.SYS_UMOUNT2), "ptr"}, "EPERM"},
		{"unshare", []string{nr(unix.SYS_UNSHARE), hex(unix.CLONE_NEWUSER)}, "EPERM"},
		{"setns", []string{nr(unix.SYS_SETNS), "0"}, "EPERM"},
		{"bpf", []string{nr(unix.SYS_BPF), "0", "ptr", "64"}, "EPERM"},
		{"keyctl", []string{nr(unix.SYS_KEYCTL), "0", hex(1<<64 - 3)}, "EPERM"},
		{"io_uring", []string{nr(unix.SYS_IO_URING_SETUP), "1", "ptr"}, "EPERM"},
		{"userfaultfd", []string{nr(unix.SYS_USERFAULTFD), "1"}, "EPERM"},
		{"ptrace", []string{nr(unix.SYS_PTRACE), "0"}, "EPERM"},
		{"perf", []string{nr(unix.SYS_PERF_EVENT_OPEN), "ptr", "0", "0", "0", "0"}, "EPERM"},
		{"open by handle", []string{nr(unix.SYS_OPEN_BY_HANDLE_AT), "0", "ptr", "0"}, "EPERM"},
		{"load a module", []string{nr(unix.SYS_INIT_MODULE), "ptr", "0", "ptr"}, "EPERM"},
		{"TIOCSTI", []string{nr(unix.SYS_IOCTL), "0", hex(unix.TIOCSTI), "ptr"}, "EPERM"},
		{"TIOCSTI with a high bit", []string{nr(unix.SYS_IOCTL), "0", hex(unix.TIOCSTI | 1<<32), "ptr"}, "EPERM"},
		{"vsock", []string{nr(unix.SYS_SOCKET), nr(unix.AF_VSOCK), nr(unix.SOCK_STREAM)}, "EAFNOSUPPORT"},
		{"raw socket", []string{nr(unix.SYS_SOCKET), nr(unix.AF_INET), nr(unix.SOCK_RAW), "1"}, "EPERM"},
		{"unknown call", []string{"999"}, "ENOSYS"},
		{"getpid", []string{nr(unix.SYS_GETPID)}, "ok"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			want(t, probe(append([]string{"syscall"}, c.args...)...), c.want)
		})
	}
	want(t, probe("clone3"), "ENOSYS")
	if runtime.GOARCH == "amd64" {
		want(t, probe("syscall", hex(1<<30|unix.SYS_GETPID)), "ENOSYS")
		// Another architecture has other numbers, so the filter ends the process.
		if r := probe("int80"); r.status != 128+int(unix.SIGSYS) {
			t.Errorf("32 bit system call: %v, want status %d", r, 128+int(unix.SIGSYS))
		}
	}
	// With the capability it's allowed.
	want(t, probe("-cap-add", "NET_RAW", "--", "syscall", nr(unix.SYS_SOCKET), nr(unix.AF_INET), nr(unix.SOCK_RAW), "1"), "ok")
	want(t, probe("-cap-add", "SYS_PTRACE", "--", "syscall", nr(unix.SYS_PTRACE), "0"), "ok")
	// But not with this one, because the filter stays.
	want(t, probe("-cap-add", "SYS_ADMIN", "--", "syscall", nr(unix.SYS_MOUNT), "ptr", "ptr", "ptr", "0", "0"), "EPERM")
}

func TestKernelFiles(t *testing.T) {
	needRoot(t)
	t.Parallel()
	for _, f := range []string{"/proc/sys/kernel/core_pattern", "/proc/sys/kernel/hostname", "/proc/sys/net/ipv4/ip_forward",
		"/sys/power/state", "/sys/kernel/uevent_helper"} {
		if _, err := os.Stat(f); err != nil {
			continue
		}
		if r := probe("write", f, "x"); r.out != "EROFS" && r.out != "EACCES" {
			t.Errorf("write %s: %v", f, r)
		}
	}
	for _, f := range []string{"/proc/kcore", "/proc/keys", "/proc/kallsyms", "/proc/timer_list"} {
		if _, err := os.Stat(f); err == nil {
			want(t, probe("cat", f), "ok") // empty
		}
	}
	want(t, probe("mknod", "/tmp/disk"), "EPERM")
	want(t, probe("-cap-add", "MKNOD", "--", "mknod", "/tmp/disk"), "EPERM")
	want(t, probe("-read-only", "--", "write", "/x", "x"), "EROFS")
}

// secret puts a file on the host and returns its name and content. If it shows
// up in a container, the container is not closed.
func secret(t *testing.T) (name, content string) {
	d, err := os.MkdirTemp(dir, "secret-")
	if err != nil {
		t.Fatal(err)
	}
	// Permissions must not be what hides it.
	os.Chmod(d, 0o755)
	name = filepath.Join(d, "secret")
	content = "secret of " + t.Name()
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return name, content
}

func TestHostFilesAreGone(t *testing.T) {
	needRoot(t)
	t.Parallel()
	name, content := secret(t)
	want(t, probe("search", name, content), "ok")
	want(t, probe("chroot", name, content), "ok")
	// Not even their mounts are left.
	r := probe("cat", "/proc/self/mountinfo")
	for l := range strings.Lines(strings.TrimSuffix(r.out, "ok")) {
		f := strings.Fields(l)
		kind := f[slices.Index(f, "-")+1]
		if (f[4] == "/") != (kind == "overlay") || !slices.Contains([]string{"overlay", "proc", "sysfs", "tmpfs", "devpts", "mqueue", "devtmpfs"}, kind) {
			t.Errorf("unexpected mount %q", l)
		}
	}
	all := []string{"-cap-add", "ALL", "--"}
	want(t, probe(append(all, "search", name, content)...), "ok")
	want(t, probe(append(all, "chroot", name, content)...), "ok")

	// The working directory comes from the image and may be a trap.
	for fd := range 12 {
		for _, up := range []string{"", "/..", "/../../../.."} {
			i := push(fmt.Sprintf("dir%d-%d", fd, len(up)), map[string]any{"WorkingDir": fmt.Sprintf("/proc/self/fd/%d%s", fd, up)})
			if r := cell("run", i, "search", "."+name, content); r.status == 0 {
				want(t, r, "ok")
			} else if r.status != 125 {
				t.Errorf("descriptor %d: %v", fd, r)
			}
		}
	}
}

func TestVolumes(t *testing.T) {
	needRoot(t)
	t.Parallel()
	d := t.TempDir()
	os.Chown(d, 1234, 1235)
	os.WriteFile(d+"/root-only", []byte("private"), 0o600)
	os.WriteFile(d+"/readable", []byte("hello "), 0o644)
	vol := func(target string, args ...string) result {
		return probe(append([]string{"-v", d + ":" + target, "--"}, args...)...)
	}
	want(t, vol("/data", "cat", "/data/readable"), "hello ok")
	want(t, vol("/data", "cat", "/data/root-only"), "EACCES")
	want(t, vol("/data", "write", "/data/new", "x"), "ok")
	want(t, vol("/data:ro", "write", "/data/new", "x"), "EROFS")
	want(t, vol("/data", "chown", "/data/new", "5"), "EOVERFLOW")
	want(t, vol("/data", "chmod", "/data/readable", "777"), "EOVERFLOW")
	var st unix.Stat_t
	if err := unix.Stat(d+"/new", &st); err != nil || st.Uid != 1234 || st.Gid != 1235 {
		t.Errorf("a new file belongs to %d:%d, want 1234:1235, %v", st.Uid, st.Gid, err)
	}
	// A single file, over one that exists in the image.
	want(t, probe("-v", d+"/readable:/etc/marker:ro", "--", "cat", "/etc/marker"), "hello ok")
	want(t, probe("cat", "/etc/marker"), "in the containerok")
}

// An image can hold symlinks where cellblock mounts or writes something.
func TestSymlinksInImage(t *testing.T) {
	needRoot(t)
	t.Parallel()
	name, content := secret(t)
	hostDir := filepath.Dir(name)
	v := t.TempDir()
	os.WriteFile(v+"/file", []byte("volume"), 0o644)

	i := push("links", nil,
		regtest.Symlink("data", hostDir), regtest.Symlink("up", "../../../../.."+hostDir),
		regtest.Symlink("root-link", "../../.."),
		regtest.File(".wh.etc/hostname", ""), regtest.Symlink("etc/hostname", name), regtest.Symlink("etc/hosts", name))
	for _, link := range []string{"/data", "/up"} {
		// The target doesn't exist in the container.
		if r := cell("run", "-v", v+":"+link, i, "cat", link+"/file"); r.status != 125 {
			t.Errorf("volume at the dangling link %s: %v", link, r)
		}
	}
	want(t, cell("run", "-v", v+":/root-link/new", i, "cat", "/new/file"), "volumeok")
	want(t, cell("run", i, "id"), "0 0 [] / /root\nok")
	if b, err := os.ReadFile(name); string(b) != content {
		t.Errorf("the file on the host is %q now, %v", b, err)
	}
	if e, _ := os.ReadDir(hostDir); len(e) != 1 {
		t.Errorf("%d files next to the secret, want 1", len(e))
	}
	for _, d := range []string{"proc", "sys", "dev"} {
		i := push("link-"+d, nil, regtest.Symlink(d, "tmp"))
		if r := cell("run", i, "id"); r.status != 125 {
			t.Errorf("image with a symlink at /%s: %v, want it to be refused", d, r)
		}
	}
}

// What one container writes is not in the image, and not in the next one.
func TestLayers(t *testing.T) {
	needRoot(t)
	t.Parallel()
	i := push("layers", nil, regtest.File("etc/.wh.marker", ""), regtest.File("etc/new", "from the top layer"))
	want(t, cell("run", i, "cat", "/etc/marker"), "ENOENT")
	want(t, cell("run", i, "cat", "/etc/new"), "from the top layerok")
	want(t, probe("write", "/etc/marker", "changed"), "ok")
	want(t, probe("cat", "/etc/marker"), "in the containerok")
}

func TestSignals(t *testing.T) {
	needRoot(t)
	t.Parallel()
	c := background(t, "run", img, "handler")
	c.Process.Signal(unix.SIGTERM)
	c.Wait()
	if s := c.ProcessState.ExitCode(); s != 7 {
		t.Errorf("status %d after SIGTERM, want 7 from the handler", s)
	}

	// The first signal is ignored, the second one ends it.
	c = background(t, "run", img, "stubborn")
	c.Process.Signal(unix.SIGTERM)
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/task/%[1]d/children", c.Process.Pid)); err != nil {
		t.Error("the first signal has ended the container already")
	}
	c.Process.Signal(unix.SIGTERM)
	c.Wait()
	if s := c.ProcessState.ExitCode(); s != 128+int(unix.SIGKILL) {
		t.Errorf("status %d after the second SIGTERM, want 137", s)
	}
}

func waitGone(t *testing.T, pid int) {
	t.Helper()
	for range 100 {
		if unix.Kill(pid, 0) == unix.ESRCH {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("process %d is still there", pid)
}

// Containers that run at the same time have different user ids on the host.
func TestConcurrent(t *testing.T) {
	needRoot(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if r := probe("id"); r.status != 0 {
				t.Errorf("one of many: %v", r)
			}
		})
	}
	wg.Wait()
	checkClean(t)

	seen := make(map[string]bool)
	for range 8 {
		c := background(t, "run", img, "sleep")
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/uid_map", child(t, c.Process.Pid)))
		if err != nil || seen[string(b)] {
			t.Errorf("%q is not unique, %v", b, err)
		}
		seen[string(b)] = true
	}
}

// tryHTTP asks from the host.
func tryHTTP(url string) (string, error) {
	c := http.Client{Timeout: 3 * time.Second}
	r, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	return string(b), err
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}
