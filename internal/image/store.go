package image

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Image is a pulled image.
type Image struct {
	Name   string // the reference it was pulled as
	Digest string // of the manifest
	Pulled time.Time
	Size   int64 // compressed
	Config Config
}

// Store keeps images on disk:
//
//	lock          held while images or containers are added or removed
//	images/       one JSON file for each name
//	layers/       unpacked layers, named by the digest of their tar archive
//	containers/   belongs to package container
//	tmp/          downloads and half unpacked layers
type Store struct {
	Dir      string
	Rootless bool
}

// OpenStore opens the store in dir and creates it if needed.
func OpenStore(dir string, rootless bool) (*Store, error) {
	// Layers hold setuid programs, which other users must not reach.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{"images", "layers", "containers", "tmp"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	return &Store{Dir: dir, Rootless: rootless}, nil
}

// Lock takes the lock of the store and returns a function that releases it.
func (s *Store) Lock() (unlock func(), err error) {
	f, err := os.OpenFile(filepath.Join(s.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	return func() { f.Close() }, nil
}

// LayerDir returns the directory of an unpacked layer.
func (s *Store) LayerDir(diffID string) string {
	return filepath.Join(s.Dir, "layers", strings.TrimPrefix(diffID, "sha256:"))
}

func (s *Store) imageFile(name string) string {
	return filepath.Join(s.Dir, "images", url.QueryEscape(name)+".json")
}

// Get returns a pulled image, or an error that is fs.ErrNotExist.
func (s *Store) Get(ref Ref) (*Image, error) {
	b, err := os.ReadFile(s.imageFile(ref.String()))
	if err != nil {
		return nil, err
	}
	img := new(Image)
	return img, json.Unmarshal(b, img)
}

// List returns all images, sorted by name.
func (s *Store) List() ([]*Image, error) {
	files, err := os.ReadDir(filepath.Join(s.Dir, "images"))
	if err != nil {
		return nil, err
	}
	var list []*Image
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(s.Dir, "images", f.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		img := new(Image)
		if err := json.Unmarshal(b, img); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name(), err)
		}
		list = append(list, img)
	}
	return list, nil
}

// Remove deletes an image and the layers that nothing else uses. The caller
// holds the lock and passes the layers of running containers.
func (s *Store) Remove(ref Ref, inUse []string) error {
	if err := os.Remove(s.imageFile(ref.String())); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("no image %s", ref)
		}
		return err
	}
	images, err := s.List()
	if err != nil {
		return err
	}
	keep := make(map[string]bool)
	for _, id := range inUse {
		keep[s.LayerDir(id)] = true
	}
	for _, img := range images {
		for _, id := range img.Config.RootFS.DiffIDs {
			keep[s.LayerDir(id)] = true
		}
	}
	dirs, err := os.ReadDir(filepath.Join(s.Dir, "layers"))
	if err != nil {
		return err
	}
	for _, d := range dirs {
		if dir := s.LayerDir(d.Name()); !keep[dir] {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
		}
	}
	return nil
}

// Pull downloads an image, unpacks the layers that are missing and records it
// under its name. Progress goes to log.
func (s *Store) Pull(ctx context.Context, ref Ref, log io.Writer) (*Image, error) {
	reg := newRegistry(ref)
	digest, m, config, err := reg.resolve(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range config.RootFS.DiffIDs {
		if !digestRE.MatchString(id) {
			return nil, fmt.Errorf("%s: bad diff id %q", ref, id)
		}
	}
	img := &Image{Name: ref.String(), Digest: digest, Pulled: time.Now().UTC(), Config: config}

	// Unpacked layers wait in tmp until the lock is held. Without that,
	// a "rmi" at the same time could delete them as unused.
	tmp, err := os.MkdirTemp(filepath.Join(s.Dir, "tmp"), "pull-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ready := make(map[string]string)
	for i, d := range m.Layers {
		id := config.RootFS.DiffIDs[i]
		img.Size += d.Size
		if ready[id] != "" {
			continue
		}
		if _, err := os.Stat(s.LayerDir(id)); err == nil {
			continue
		}
		fmt.Fprintf(log, "layer %d of %d, %.1f MB\n", i+1, len(m.Layers), float64(d.Size)/1e6)
		dir := filepath.Join(tmp, fmt.Sprint(i))
		if err := s.fetchLayer(ctx, reg, d, id, dir); err != nil {
			return nil, err
		}
		ready[id] = dir
	}

	unlock, err := s.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	s.removeOldTmp()
	for id, dir := range ready {
		err := os.Rename(dir, s.LayerDir(id))
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	for _, id := range config.RootFS.DiffIDs {
		if _, err := os.Stat(s.LayerDir(id)); err != nil {
			return nil, fmt.Errorf("%s: a layer was removed during the pull, try again", ref)
		}
	}
	b, err := json.MarshalIndent(img, "", "\t")
	if err != nil {
		return nil, err
	}
	file := filepath.Join(tmp, "image.json")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return nil, err
	}
	return img, os.Rename(file, s.imageFile(img.Name))
}

// removeOldTmp deletes what a pull has left behind if it was killed.
func (s *Store) removeOldTmp() {
	dir := filepath.Join(s.Dir, "tmp")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > 24*time.Hour {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// fetchLayer downloads a layer completely and checks it before the first byte
// is parsed as gzip or tar.
func (s *Store) fetchLayer(ctx context.Context, reg *registry, d descriptor, diffID, dir string) error {
	f, err := os.CreateTemp(filepath.Dir(dir), "blob-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := reg.blob(ctx, d, f); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var r io.Reader = f
	switch {
	case strings.HasSuffix(d.MediaType, "gzip"):
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		r = z
	case !strings.HasSuffix(d.MediaType, ".tar"):
		return fmt.Errorf("layer type %s is not supported", d.MediaType)
	}
	h := sha256.New()
	r = io.TeeReader(r, h)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	if err := unpack(r, dir, s.Rootless); err != nil {
		return fmt.Errorf("layer %s: %w", d.Digest, err)
	}
	// The digest covers the padding after the last entry too.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != diffID {
		return fmt.Errorf("layer %s: unpacked %w", d.Digest, errDigest)
	}
	return nil
}

// Layers returns the diff ids from the lowest layer up, each one once. If a
// layer repeats, only its topmost place counts.
func (c *Config) Layers() []string {
	var ids []string
	for i, id := range c.RootFS.DiffIDs {
		if !slices.Contains(c.RootFS.DiffIDs[i+1:], id) {
			ids = append(ids, id)
		}
	}
	return ids
}
