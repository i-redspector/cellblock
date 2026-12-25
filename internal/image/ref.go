// Package image pulls container images from a registry and keeps them on disk.
package image

import (
	"fmt"
	"regexp"
	"strings"
)

// Ref names an image in a registry. Exactly one of Tag and Digest is set.
type Ref struct {
	Host   string // as the user knows it, for example docker.io
	Repo   string
	Tag    string
	Digest string
}

var (
	repoRE   = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	hostRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?$`)
)

// ParseRef parses a name such as "alpine", "ghcr.io/owner/app:1.2" or
// "alpine@sha256:...". The first part is a host if it has a dot or a port or
// is "localhost"; otherwise the image is on Docker Hub.
func ParseRef(s string) (Ref, error) {
	bad := func() (Ref, error) { return Ref{}, fmt.Errorf("invalid image name %q", s) }
	r := Ref{Host: "docker.io"}
	rest := s
	if name, digest, ok := strings.Cut(rest, "@"); ok {
		if !digestRE.MatchString(digest) {
			return bad()
		}
		rest, r.Digest = name, digest
	}
	if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, '/') {
		if !tagRE.MatchString(rest[i+1:]) {
			return bad()
		}
		if r.Digest == "" {
			r.Tag = rest[i+1:]
		}
		rest = rest[:i]
	} else if r.Digest == "" {
		r.Tag = "latest"
	}
	if host, repo, ok := strings.Cut(rest, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		if !hostRE.MatchString(host) {
			return bad()
		}
		r.Host, rest = host, repo
	}
	if r.Host == "docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	if len(rest) > 255 || !repoRE.MatchString(rest) {
		return bad()
	}
	r.Repo = rest
	return r, nil
}

func (r Ref) String() string {
	if r.Digest != "" {
		return r.Host + "/" + r.Repo + "@" + r.Digest
	}
	return r.Host + "/" + r.Repo + ":" + r.Tag
}

// baseURL is where the registry's API lives. Only a registry on this machine
// may be spoken to without TLS.
func (r Ref) baseURL() string {
	name, _, _ := strings.Cut(r.Host, ":")
	switch {
	case r.Host == "docker.io":
		return "https://registry-1.docker.io"
	case name == "localhost" || name == "127.0.0.1":
		return "http://" + r.Host
	}
	return "https://" + r.Host
}
