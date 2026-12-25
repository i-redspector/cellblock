package image

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/i-redspector/cellblock/internal/regtest"
)

func TestParseRef(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	for in, want := range map[string]string{
		"alpine":                    "docker.io/library/alpine:latest",
		"alpine:3.20":               "docker.io/library/alpine:3.20",
		"some/app":                  "docker.io/some/app:latest",
		"docker.io/alpine":          "docker.io/library/alpine:latest",
		"ghcr.io/a/b/c:v1":          "ghcr.io/a/b/c:v1",
		"localhost/a":               "localhost/a:latest",
		"localhost:5000/a":          "localhost:5000/a:latest",
		"alpine@" + digest:          "docker.io/library/alpine@" + digest,
		"alpine:3.20@" + digest:     "docker.io/library/alpine@" + digest,
		"127.0.0.1:5000/a/b:tag_.-": "127.0.0.1:5000/a/b:tag_.-",
	} {
		r, err := ParseRef(in)
		if err != nil || r.String() != want {
			t.Errorf("ParseRef(%q) = %q, %v, want %q", in, r, err, want)
		}
	}
	for _, in := range []string{
		"", ":", "Alpine", "a//b", "a/", "/a", "../a", "a/../b", "a:", "a:b:c", "a@sha256:12", "a@md5:12",
		"a b", "a?b", "a%2fb", "ghcr.io/", "user@host.com/a", "ho_st.com/a", "a#b",
	} {
		if r, err := ParseRef(in); err == nil {
			t.Errorf("ParseRef(%q) = %q, want an error", in, r)
		}
	}
}

func newStore(t testing.TB) *Store {
	s, err := OpenStore(t.TempDir(), os.Getuid() != 0)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pull(t *testing.T, s *Store, name string) (*Image, error) {
	ref, err := ParseRef(name)
	if err != nil {
		t.Fatal(err)
	}
	return s.Pull(context.Background(), ref, io.Discard)
}

func layerCount(t *testing.T, s *Store) int {
	d, err := os.ReadDir(filepath.Join(s.Dir, "layers"))
	if err != nil {
		t.Fatal(err)
	}
	return len(d)
}

func TestPullAndRemove(t *testing.T) {
	reg := regtest.New(t)
	base := regtest.Tar(regtest.Dir("bin/"), regtest.File("bin/tool", "v1"))
	top := regtest.Tar(regtest.File("etc/conf", "x"))
	reg.Push("a:1", regtest.Image{Layers: [][]byte{base}})
	reg.Push("b:1", regtest.Image{Layers: [][]byte{base, top}, Config: map[string]any{"Cmd": []string{"/bin/tool"}}})
	s := newStore(t)
	old := filepath.Join(s.Dir, "tmp/pull-old")
	os.Mkdir(old, 0o700)
	os.Chtimes(old, time.Time{}, time.Now().Add(-48*time.Hour))

	b, err := pull(t, s, reg.Name("b:1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pull(t, s, reg.Name("a:1")); err != nil {
		t.Fatal(err)
	}
	if n := layerCount(t, s); n != 2 {
		t.Errorf("%d layers for two images that share one, want 2", n)
	}
	if got := b.Config.Config.Cmd; len(got) != 1 || got[0] != "/bin/tool" {
		t.Errorf("Cmd = %q", got)
	}
	if got, err := os.ReadFile(s.LayerDir(b.Config.RootFS.DiffIDs[0]) + "/bin/tool"); string(got) != "v1" {
		t.Errorf("tool = %q, %v", got, err)
	}

	// By digest the same image comes from the manifest directly.
	if _, err := pull(t, s, reg.Name("b@"+b.Digest)); err != nil {
		t.Error(err)
	}

	remove := func(name string, inUse ...string) {
		ref, _ := ParseRef(reg.Name(name))
		if err := s.Remove(ref, inUse); err != nil {
			t.Error(err)
		}
	}
	remove("b@" + b.Digest)
	remove("b:1", regtest.Digest(top))
	if n := layerCount(t, s); n != 2 {
		t.Errorf("%d layers while a container uses one of them, want 2", n)
	}
	remove("a:1")
	if n := layerCount(t, s); n != 0 {
		t.Errorf("%d layers left", n)
	}
	if d, _ := os.ReadDir(filepath.Join(s.Dir, "tmp")); len(d) != 0 {
		t.Errorf("tmp has %d entries left", len(d))
	}
}

// A registry, or somebody between it and us, sends something else than what
// the digests promise.
func TestPullWrongContent(t *testing.T) {
	good := regtest.Tar(regtest.File("a", "good"))
	evil := regtest.Gzip(regtest.Tar(regtest.File("a", "evil")))
	for name, tamper := range map[string]func(*regtest.Registry, []string){
		"layer":           func(r *regtest.Registry, layers []string) { r.PutAs(layers[0], evil) },
		"truncated layer": func(r *regtest.Registry, layers []string) { r.PutAs(layers[0], regtest.Gzip(good)[:20]) },
		"longer layer": func(r *regtest.Registry, layers []string) {
			r.PutAs(layers[0], append(regtest.Gzip(good), "tail"...))
		},
	} {
		t.Run(name, func(t *testing.T) {
			reg := regtest.New(t)
			tamper(reg, reg.Push("a:1", regtest.Image{Layers: [][]byte{good}}))
			s := newStore(t)
			if _, err := pull(t, s, reg.Name("a:1")); !errors.Is(err, errDigest) {
				t.Errorf("err = %v, want %v", err, errDigest)
			}
			if n := layerCount(t, s); n != 0 {
				t.Errorf("%d layers were kept", n)
			}
		})
	}
	t.Run("manifest", func(t *testing.T) {
		reg := regtest.New(t)
		reg.Push("a:1", regtest.Image{Layers: [][]byte{good}})
		s := newStore(t)
		img, err := pull(t, s, reg.Name("a:1"))
		if err != nil {
			t.Fatal(err)
		}
		reg.PutAs(img.Digest, []byte(`{}`))
		if _, err := pull(t, s, reg.Name("a@"+img.Digest)); err == nil || !strings.Contains(err.Error(), "has digest") {
			t.Errorf("err = %v", err)
		}
	})
}

// unpackTest unpacks a layer next to a file and a directory that it must not
// touch, and returns the directory of the layer.
func unpackTest(t testing.TB, archive []byte) (string, error) {
	top := t.TempDir()
	dir := filepath.Join(top, "layer")
	for _, err := range []error{
		os.Mkdir(dir, 0o755),
		os.Mkdir(filepath.Join(top, "outside"), 0o755),
		os.WriteFile(filepath.Join(top, "outside/file"), []byte("untouched"), 0o600),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	err := unpack(bytes.NewReader(archive), dir, os.Getuid() != 0)

	// "layer" and "outside/file", nothing more and with the old content.
	var names []string
	filepath.WalkDir(top, func(p string, d fs.DirEntry, _ error) error {
		if p == dir {
			return fs.SkipDir
		}
		names = append(names, strings.TrimPrefix(p, top))
		return nil
	})
	if got := strings.Join(names, " "); got != " /outside /outside/file" {
		t.Errorf("files outside of the layer: %s", got)
	}
	b, _ := os.ReadFile(filepath.Join(top, "outside/file"))
	if fi, _ := os.Stat(filepath.Join(top, "outside/file")); string(b) != "untouched" || fi.Mode() != 0o600 {
		t.Errorf("file outside of the layer is %q with mode %v", b, fi.Mode())
	}
	return dir, err
}

func TestUnpack(t *testing.T) {
	setuid := regtest.File("bin/su", "su")
	setuid.Mode, setuid.Uid, setuid.Gid = 0o4755, 0, 42
	closed := regtest.Dir("closed")
	closed.Mode = 0o555
	dir, err := unpackTest(t, regtest.Tar(
		regtest.Dir("./"), closed, regtest.File("closed/file", "in a read-only directory"),
		regtest.Symlink("sbin", "bin"), regtest.File("bin/a", "old"), setuid,
		regtest.File("sbin/b", "through a symlink"),
		regtest.Link("bin/c", "sbin/b"),
		regtest.Symlink("abs", "/bin"), regtest.File("abs/d", "through an absolute one"),
		regtest.File("bin/a", "new"),
		regtest.File("x/y", "a directory at first"), regtest.File("x", "a file later"),
		regtest.File(".wh.gone", ""), regtest.Dir("opaque"), regtest.File("opaque/.wh..wh..opq", ""),
	))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"bin/a": "new", "bin/b": "through a symlink", "bin/c": "through a symlink",
		"bin/d": "through an absolute one", "x": "a file later", "closed/file": "in a read-only directory",
	} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); string(b) != want {
			t.Errorf("%s = %q, %v, want %q", name, b, err, want)
		}
	}
	var st unix.Stat_t
	if err := unix.Lstat(dir+"/gone", &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != 0 {
		t.Errorf("whiteout: mode %o, device %d, %v", st.Mode, st.Rdev, err)
	}
	b := make([]byte, 8)
	if n, err := unix.Getxattr(dir+"/opaque", opaqueXattr, b); err != nil || string(b[:n]) != "y" {
		t.Errorf("opaque mark: %q, %v", b, err)
	}
	unix.Lstat(dir+"/bin/su", &st)
	if st.Mode&0o7777 != 0o4755 {
		t.Errorf("setuid file has mode %o", st.Mode)
	}
	if os.Getuid() == 0 && st.Gid != 42 {
		t.Errorf("group = %d, want 42", st.Gid)
	}
}

func TestUnpackStaysInside(t *testing.T) {
	out := "../outside"
	whiteout := func(name string) regtest.Entry { return regtest.File(name, "") }
	dirAgain := regtest.Dir("link")
	dirAgain.Mode = 0o777
	for name, archive := range map[string][]byte{
		"dotdot":                regtest.Tar(regtest.File(out+"/file", "evil")),
		"dotdot in the middle":  regtest.Tar(regtest.File("a/../../outside/file", "evil")),
		"through symlink":       regtest.Tar(regtest.Symlink("link", out), regtest.File("link/file", "evil")),
		"through two symlinks":  regtest.Tar(regtest.Symlink("a", ".."), regtest.Symlink("b", "a/outside"), regtest.File("b/file", "evil")),
		"onto symlink":          regtest.Tar(regtest.Symlink("link", out+"/file"), regtest.File("link", "evil")),
		"through /proc":         regtest.Tar(regtest.Symlink("link", "/proc/self/cwd"), regtest.File("link/evil", "evil")),
		"hard link":             regtest.Tar(regtest.Link("file", out+"/file"), regtest.File("file", "evil")),
		"hard link via symlink": regtest.Tar(regtest.Symlink("link", out), regtest.Link("file", "link/file")),
		"write to hard link of a symlink": regtest.Tar(regtest.Symlink("link", out+"/file"),
			regtest.Link("file", "link"), regtest.File("file", "evil")),
		"mode through symlink":     regtest.Tar(regtest.Dir("link"), regtest.Symlink("link", out), dirAgain),
		"whiteout through symlink": regtest.Tar(regtest.Symlink("link", out), whiteout("link/.wh.file")),
		"whiteout of dotdot":       regtest.Tar(regtest.Dir("a"), whiteout("a/.wh...")),
		"whiteout of dot":          regtest.Tar(regtest.Dir("a"), whiteout("a/.wh..")),
		"opaque through symlink":   regtest.Tar(regtest.Symlink("link", out), whiteout("link/.wh..wh..opq")),
	} {
		// Some of these unpack fine, just not where the archive wants it.
		// unpackTest checks what is outside.
		t.Run(name, func(t *testing.T) { unpackTest(t, archive) })
	}
}

func FuzzUnpack(f *testing.F) {
	// Each entry is three bytes: type, name and link name.
	names := []string{"a", "b", "a/b", "b/a", "..", "../outside", "../outside/file", "a/../../outside", "/a", ".", "a/b/c",
		"/proc/self/cwd", ".wh.a", "a/.wh.b", "a/.wh..", "a/.wh...", ".wh..wh..opq", "b/.wh..wh..opq", "../layer", "b/file"}
	types := []byte{tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeFifo, tar.TypeChar}
	f.Add([]byte{2, 0, 5, 0, 19, 0})
	f.Add([]byte{2, 0, 4, 2, 1, 7, 0, 19, 0, 3, 2, 19})
	f.Fuzz(func(t *testing.T, in []byte) {
		var entries []regtest.Entry
		for ; len(in) >= 3 && len(entries) < 12; in = in[3:] {
			typ := types[int(in[0])%len(types)]
			e := regtest.Entry{Header: tar.Header{Typeflag: typ, Name: names[int(in[1])%len(names)], Mode: int64(in[0]) << 2}}
			switch typ {
			case tar.TypeReg:
				e.Body = "evil"
			case tar.TypeSymlink, tar.TypeLink:
				e.Linkname = names[int(in[2])%len(names)]
			}
			entries = append(entries, e)
		}
		unpackTest(t, regtest.Tar(entries...))
	})
}
