// Package regtest is a container registry for tests. It serves images that
// are made on the spot, and asks for a token like a real one.
package regtest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Registry is a running server.
type Registry struct {
	*httptest.Server

	mu    sync.Mutex
	blobs map[string][]byte // also manifests, by digest
	tags  map[string]string // "repo:tag" to digest
	gz    map[string][]byte // compressed layers, by the digest of the tar archive
}

const token = "let-me-in"

// New starts a registry that stops with the test.
func New(t testing.TB) *Registry {
	r := &Registry{blobs: make(map[string][]byte), tags: make(map[string]string), gz: make(map[string][]byte)}
	r.Server = httptest.NewServer(r)
	t.Cleanup(r.Close)
	return r
}

// Name returns the name to pull an image by.
func (r *Registry) Name(repoTag string) string {
	return strings.TrimPrefix(r.URL, "http://") + "/" + repoTag
}

func (r *Registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/token" {
		fmt.Fprintf(w, `{"token":%q}`, token)
		return
	}
	if req.Header.Get("Authorization") != "Bearer "+token {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="test"`, r.URL))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(req.URL.Path, "/v2/")
	r.mu.Lock()
	defer r.mu.Unlock()
	repo, name, isManifest := strings.Cut(path, "/manifests/")
	if !isManifest {
		_, name, _ = strings.Cut(path, "/blobs/")
	} else if digest, ok := r.tags[repo+":"+name]; ok {
		name = digest
	}
	b, ok := r.blobs[name]
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Write(b)
}

// Digest returns the digest of b in the form that registries use.
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Put stores a blob and returns its digest.
func (r *Registry) Put(b []byte) string {
	d := Digest(b)
	r.PutAs(d, b)
	return d
}

// PutAs stores a blob under a digest that may be wrong.
func (r *Registry) PutAs(digest string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blobs[digest] = b
}

// Tag points a name like "repo:tag" to a manifest.
func (r *Registry) Tag(repoTag, digest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tags[repoTag] = digest
}

// Desc is a descriptor.
type Desc struct {
	MediaType string            `json:"mediaType"`
	Digest    string            `json:"digest"`
	Size      int               `json:"size"`
	Platform  map[string]string `json:"platform,omitempty"`
}

// Image says what is in an image. Config has the keys of the image spec, such
// as "Entrypoint". Each layer is an uncompressed tar archive.
type Image struct {
	Config map[string]any
	Layers [][]byte
}

// Push stores an image behind an index and returns the digests of its layers
// as they are transferred.
func (r *Registry) Push(repoTag string, img Image) []string {
	const oci = "application/vnd.oci.image."
	var layers []Desc
	var diffIDs, digests []string
	for _, l := range img.Layers {
		id := Digest(l)
		r.mu.Lock()
		z, ok := r.gz[id]
		if !ok {
			z = Gzip(l)
			r.gz[id] = z
		}
		r.mu.Unlock()
		layers = append(layers, Desc{MediaType: oci + "layer.v1.tar+gzip", Digest: r.Put(z), Size: len(z)})
		digests = append(digests, Digest(z))
		diffIDs = append(diffIDs, id)
	}
	config := mustJSON(map[string]any{
		"os": "linux", "architecture": runtime.GOARCH,
		"config": img.Config,
		"rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs},
	})
	manifest := mustJSON(map[string]any{
		"schemaVersion": 2, "mediaType": oci + "manifest.v1+json",
		"config": Desc{MediaType: oci + "config.v1+json", Digest: r.Put(config), Size: len(config)},
		"layers": layers,
	})
	platform := func(arch string) map[string]string { return map[string]string{"os": "linux", "architecture": arch} }
	index := mustJSON(map[string]any{
		"schemaVersion": 2, "mediaType": oci + "index.v1+json",
		"manifests": []Desc{
			{MediaType: oci + "manifest.v1+json", Digest: Digest(nil), Size: 0, Platform: platform("s390x")},
			{MediaType: oci + "manifest.v1+json", Digest: r.Put(manifest), Size: len(manifest), Platform: platform(runtime.GOARCH)},
		},
	})
	r.Tag(repoTag, r.Put(index))
	return digests
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Gzip compresses b.
func Gzip(b []byte) []byte {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write(b)
	z.Close()
	return buf.Bytes()
}

// Entry is a tar entry with its content.
type Entry struct {
	tar.Header
	Body string
}

// Tar makes an archive.
func Tar(entries ...Entry) []byte {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		e.Size = int64(len(e.Body))
		if e.Mode == 0 {
			e.Mode = 0o755
		}
		if err := w.WriteHeader(&e.Header); err != nil {
			panic(err)
		}
		w.Write([]byte(e.Body))
	}
	w.Close()
	return buf.Bytes()
}

// File, Dir, Symlink and Link are the common entries.
func File(name, body string) Entry {
	return Entry{tar.Header{Typeflag: tar.TypeReg, Name: name}, body}
}

func Dir(name string) Entry {
	return Entry{tar.Header{Typeflag: tar.TypeDir, Name: name}, ""}
}

func Symlink(name, target string) Entry {
	return Entry{tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target}, ""}
}

func Link(name, target string) Entry {
	return Entry{tar.Header{Typeflag: tar.TypeLink, Name: name, Linkname: target}, ""}
}
