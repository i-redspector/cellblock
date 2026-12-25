package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Media types of the OCI image spec and the older ones of Docker.
const (
	typeOCIIndex       = "application/vnd.oci.image.index.v1+json"
	typeOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	typeDockerIndex    = "application/vnd.docker.distribution.manifest.list.v2+json"
	typeDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
)

// maxJSON limits manifests, configs and tokens. Registries themselves refuse
// manifests above 4 MiB.
const maxJSON = 4 << 20

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

type manifest struct {
	MediaType string       `json:"mediaType"`
	Manifests []descriptor `json:"manifests"` // set in an index
	Config    descriptor   `json:"config"`
	Layers    []descriptor `json:"layers"`
}

// Config is the part of an image's config that running it needs.
type Config struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		User       string   `json:"User"`
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
	} `json:"config"`
	RootFS struct {
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// registry talks to one repository.
type registry struct {
	http  *http.Client
	ref   Ref
	token string
}

func newRegistry(ref Ref) *registry {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = 30 * time.Second
	return &registry{http: &http.Client{Transport: t}, ref: ref}
}

// get requests a path below the repository. If the registry asks for a token,
// it fetches one and tries again. A blob is usually a redirect to another
// host; net/http does not send the token there.
func (r *registry) get(ctx context.Context, path string, accept ...string) (*http.Response, error) {
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, "GET", r.ref.baseURL()+"/v2/"+r.ref.Repo+path, nil)
		if err != nil {
			return nil, err
		}
		if len(accept) > 0 {
			req.Header.Set("Accept", strings.Join(accept, ", "))
		}
		if r.token != "" {
			req.Header.Set("Authorization", "Bearer "+r.token)
		}
		resp, err := r.http.Do(req)
		if err != nil {
			return nil, err
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			return resp, nil
		case resp.StatusCode == http.StatusUnauthorized && try == 0:
			resp.Body.Close()
			if err := r.login(ctx, resp.Header.Get("WWW-Authenticate")); err != nil {
				return nil, err
			}
		case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusNotFound:
			resp.Body.Close()
			return nil, fmt.Errorf("%s: not found, or private", r.ref)
		default:
			resp.Body.Close()
			return nil, fmt.Errorf("%s: registry says %s", r.ref, resp.Status)
		}
	}
}

var challengeRE = regexp.MustCompile(`([a-z]+)="([^"]*)"`)

// login gets an anonymous token from the server named in the challenge.
func (r *registry) login(ctx context.Context, challenge string) error {
	scheme, params, _ := strings.Cut(challenge, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return fmt.Errorf("%s: needs a login, which is not supported", r.ref)
	}
	q := url.Values{"scope": {"repository:" + r.ref.Repo + ":pull"}}
	var realm string
	for _, m := range challengeRE.FindAllStringSubmatch(params, -1) {
		switch m[1] {
		case "realm":
			realm = m[2]
		case "service":
			q.Set("service", m[2])
		}
	}
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !strings.HasPrefix(r.ref.baseURL(), "http://")) {
		return fmt.Errorf("%s: bad token server %q", r.ref, realm)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: token server says %s", r.ref, resp.Status)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSON)).Decode(&t); err != nil {
		return fmt.Errorf("%s: token: %w", r.ref, err)
	}
	if r.token = t.Token; r.token == "" {
		r.token = t.AccessToken
	}
	if r.token == "" {
		return fmt.Errorf("%s: token server sent no token", r.ref)
	}
	return nil
}

// getJSON reads a small document. If digest is set, the content must match it.
// It returns the digest of what it read.
func (r *registry) getJSON(ctx context.Context, v any, path, digest string, accept ...string) (string, error) {
	resp, err := r.get(ctx, path, accept...)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxJSON+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxJSON {
		return "", fmt.Errorf("%s: %s is too large", r.ref, path)
	}
	sum := sha256.Sum256(b)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if digest != "" && got != digest {
		return "", fmt.Errorf("%s: %s has digest %s", r.ref, path, got)
	}
	return got, json.Unmarshal(b, v)
}

// resolve finds the manifest and config for this machine's architecture.
func (r *registry) resolve(ctx context.Context) (digest string, m manifest, c Config, err error) {
	name := r.ref.Tag
	if r.ref.Digest != "" {
		name = r.ref.Digest
	}
	accept := []string{typeOCIIndex, typeOCIManifest, typeDockerIndex, typeDockerManifest}
	digest, err = r.getJSON(ctx, &m, "/manifests/"+name, r.ref.Digest, accept...)
	if err != nil {
		return
	}
	if len(m.Manifests) > 0 {
		var found string
		for _, d := range m.Manifests {
			if d.Platform != nil && d.Platform.OS == "linux" && d.Platform.Architecture == runtime.GOARCH {
				found = d.Digest
				break
			}
		}
		if !digestRE.MatchString(found) {
			err = fmt.Errorf("%s: no image for linux/%s", r.ref, runtime.GOARCH)
			return
		}
		m = manifest{}
		if digest, err = r.getJSON(ctx, &m, "/manifests/"+found, found, accept...); err != nil {
			return
		}
	}
	if !digestRE.MatchString(m.Config.Digest) {
		err = fmt.Errorf("%s: not an image manifest", r.ref)
		return
	}
	if _, err = r.getJSON(ctx, &c, "/blobs/"+m.Config.Digest, m.Config.Digest); err != nil {
		return
	}
	switch {
	case c.OS != "linux" || c.Architecture != runtime.GOARCH:
		err = fmt.Errorf("%s: image is for %s/%s", r.ref, c.OS, c.Architecture)
	case len(m.Layers) == 0 || len(m.Layers) != len(c.RootFS.DiffIDs):
		err = fmt.Errorf("%s: %d layers but %d diff ids", r.ref, len(m.Layers), len(c.RootFS.DiffIDs))
	}
	return
}

var errDigest = errors.New("content does not match its digest")

// blob copies a blob to w. The caller must not use what was written unless
// blob returns nil.
func (r *registry) blob(ctx context.Context, d descriptor, w io.Writer) error {
	if !digestRE.MatchString(d.Digest) {
		return fmt.Errorf("%s: bad digest %q", r.ref, d.Digest)
	}
	resp, err := r.get(ctx, "/blobs/"+d.Digest)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, d.Size+1))
	if err != nil {
		return err
	}
	if n != d.Size || "sha256:"+hex.EncodeToString(h.Sum(nil)) != d.Digest {
		return fmt.Errorf("%s: layer %s: %w", r.ref, d.Digest, errDigest)
	}
	return nil
}
