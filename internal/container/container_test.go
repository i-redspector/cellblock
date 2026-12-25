package container

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/image"
)

func TestCapNames(t *testing.T) {
	if n := len(capNames); n != unix.CAP_LAST_CAP+1 {
		t.Errorf("%d names for %d capabilities", n, unix.CAP_LAST_CAP+1)
	}
	for name, n := range map[string]int{
		"CHOWN": unix.CAP_CHOWN, "cap_net_raw": unix.CAP_NET_RAW, "SYS_ADMIN": unix.CAP_SYS_ADMIN,
		"MKNOD": unix.CAP_MKNOD, "SETFCAP": unix.CAP_SETFCAP, "BPF": unix.CAP_BPF,
	} {
		if c, err := ParseCap(name); err != nil || c != 1<<n {
			t.Errorf("ParseCap(%q) = %#x, %v", name, c, err)
		}
	}
	if _, err := ParseCap("ROOT"); err == nil {
		t.Error("ParseCap accepts ROOT")
	}
}

func TestCommand(t *testing.T) {
	img := new(image.Image)
	img.Config.Config.Entrypoint = []string{"/entry", "-x"}
	img.Config.Config.Cmd = []string{"default"}
	for _, c := range []struct {
		o    Options
		want string
	}{
		{Options{}, "/entry -x default"},
		{Options{Args: []string{"a", "b"}}, "/entry -x a b"},
		{Options{Entrypoint: "/other"}, "/other"},
		{Options{Entrypoint: "/other", Args: []string{"a"}}, "/other a"},
	} {
		if got := strings.Join(c.o.command(img), " "); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.o, got, c.want)
		}
	}
}

func TestMergeEnv(t *testing.T) {
	got := mergeEnv([]string{"A=1", "B=1"}, []string{"B=2", "C=", "bad", "=bad"}, []string{"A=x=y"})
	if want := []string{"A=x=y", "B=2", "C="}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestParseVolume(t *testing.T) {
	dir := t.TempDir()
	v, err := ParseVolume(dir + ":/data/../x:ro")
	if err != nil || v != (Volume{Source: dir, Target: "/x", ReadOnly: true, IsDir: true}) {
		t.Errorf("got %+v, %v", v, err)
	}
	for _, s := range []string{
		"", dir, dir + ":", dir + ":x", dir + ":/", dir + ":/x:rw2", dir + ":/proc", dir + ":/proc/sys", dir + ":/a/../sys/x",
		dir + ":/dev", dir + "/missing:/x", "/dev/null:/x",
	} {
		if v, err := ParseVolume(s); err == nil {
			t.Errorf("ParseVolume(%q) = %+v, want an error", s, v)
		}
	}
}

func TestMessage(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Larger than the buffer of the socket.
	long := strings.Repeat("x", 1<<20)
	go func() {
		send(pair[0], reply{Error: long}, int(w.Fd()))
		send(pair[0], reply{Code: 7})
		w.Close()
		unix.Close(pair[0])
	}()
	var got reply
	fds, err := receive(pair[1], &got)
	if err != nil || len(fds) != 1 || got.Error != long {
		t.Fatalf("got %d bytes and %d descriptors, %v", len(got.Error), len(fds), err)
	}
	unix.Write(fds[0], []byte("hi"))
	unix.Close(fds[0])
	if b, _ := io.ReadAll(r); string(b) != "hi" {
		t.Errorf("the descriptor is not the one that was sent, read %q", b)
	}
	got = reply{}
	if fds, err := receive(pair[1], &got); err != nil || len(fds) != 0 || got.Code != 7 {
		t.Errorf("second message: %+v, %v, %v", got, fds, err)
	}
	if _, err := receive(pair[1], &got); err != io.EOF {
		t.Errorf("after closing: %v, want EOF", err)
	}
}

func TestSealedSelf(t *testing.T) {
	f, err := sealedSelf()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte("evil"), 0); err != unix.EPERM && !os.IsPermission(err) {
		t.Errorf("write: %v, want EPERM", err)
	}
	if w, err := os.OpenFile(fdPath(f), os.O_WRONLY, 0); err == nil {
		if _, err := w.Write([]byte("evil")); err == nil {
			t.Error("the copy can be changed after opening it again")
		}
		w.Close()
	}
	if err := os.Truncate(fdPath(f), 0); err == nil {
		t.Error("the copy can be cut")
	}
}

func TestRemoveTree(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "top")
	for _, d := range []string{"", "a", "a/b"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "a/b/file"), nil, 0o600)
	os.Chmod(filepath.Join(dir, "a/b"), 0)
	os.Chmod(filepath.Join(dir, "a"), 0o500)
	if err := removeTree(dir); err != nil {
		t.Error(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Errorf("still there: %v", err)
	}
}
