// Package eol reads a container image reference and says which runtime or data service it
// carries and which release cycle of it, so the scan can tell when that cycle stops getting
// security fixes.
//
// It never guesses. An image whose version cannot be read from its tag is reported as unknown,
// never as supported, and an image that matches no catalogued product is not a finding at all:
// a team's own image carries its runtime in a Dockerfile this tool cannot see.
//
// Nothing here touches the network. The lifecycle catalog is embedded in the binary and passed in.
package eol

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
)

// Image is a parsed image reference.
type Image struct {
	// Repository is the path without the registry host, lowercased, with Docker Hub's implicit
	// "library/" restored for an official image ("postgres" becomes "library/postgres").
	Repository string
	// Tag is empty when the reference has none.
	Tag string
	// Digest is true when the reference is pinned by @sha256:..., which says nothing about the
	// version on its own.
	Digest bool
}

// dockerHubHosts are the names Docker Hub answers to. A one-segment repository there is an
// official image, which Docker itself resolves under library/.
var dockerHubHosts = map[string]bool{
	"docker.io": true, "index.docker.io": true, "registry-1.docker.io": true,
}

// ParseImage splits an image reference into repository and tag, dropping the registry host and
// any digest.
//
// The first path segment is a registry host when it looks like one: it contains a dot or a port,
// or it is localhost. That is Docker's own rule, and it is what tells "bitnami/postgresql" (a
// Docker Hub namespace) from "ghcr.io/cloudnative-pg/postgresql" (a host).
func ParseImage(ref string) Image {
	ref = strings.TrimSpace(ref)
	var img Image
	if at := strings.Index(ref, "@"); at >= 0 {
		img.Digest = true
		ref = ref[:at]
	}
	// A colon after the last slash is a tag; one before it is a registry port.
	if colon := strings.LastIndex(ref, ":"); colon >= 0 && colon > strings.LastIndex(ref, "/") {
		img.Tag = ref[colon+1:]
		ref = ref[:colon]
	}

	segments := strings.Split(strings.ToLower(ref), "/")
	host := ""
	if len(segments) > 1 && (strings.ContainsAny(segments[0], ".:") || segments[0] == "localhost") {
		host, segments = segments[0], segments[1:]
	}
	if len(segments) == 1 && (host == "" || dockerHubHosts[host]) {
		segments = []string{"library", segments[0]}
	}
	img.Repository = strings.Join(segments, "/")
	return img
}

// lastSegments returns the repository's last path segment and its last two segments joined.
func (i Image) lastSegments() (one, two string) {
	segments := strings.Split(i.Repository, "/")
	one = segments[len(segments)-1]
	two = one
	if len(segments) > 1 {
		two = segments[len(segments)-2] + "/" + one
	}
	return one, two
}

// Status is what matching an image could establish.
type Status int

const (
	// NoProduct means the image is not a catalogued runtime or data service. Not a finding.
	NoProduct Status = iota
	// Unknown means the product is known but its release cycle could not be read: the tag is
	// latest, absent, not a version, or a version the catalog has no cycle for.
	Unknown
	// Matched means product and cycle are both known.
	Matched
)

// Match is the answer for one image.
type Match struct {
	Status  Status
	Image   Image
	Product catalog.LifecycleProduct
	// Cycle and Version are set when Status is Matched. Version is what the tag said ("14.11"),
	// Cycle the release line it belongs to ("14").
	Cycle   catalog.LifecycleCycle
	Version string
	// Reason says, for Unknown, why the version could not be told, in words a reader can act on.
	Reason string
}

// leadingVersion reads a version at the very start of a tag: "14.11-alpine" gives "14.11",
// "8u392-b08-jre" gives "8". A leading "v" is allowed. Anything else means the tag does not
// start with a version, which is not something to guess around.
var leadingVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)`)

// MatchImage finds the product and release cycle an image reference carries.
//
// Two-segment patterns ("bitnami/postgresql") are tried before one-segment ones ("postgres") so
// that the more specific name wins if two products ever claim overlapping images.
func MatchImage(ref string, products []catalog.LifecycleProduct) Match {
	img := ParseImage(ref)
	product, ok := productFor(img, products)
	if !ok {
		return Match{Status: NoProduct, Image: img}
	}
	m := Match{Status: Unknown, Image: img, Product: product}

	switch {
	case img.Tag == "" && img.Digest:
		m.Reason = "the image is pinned by digest with no tag, so its version is not in the reference"
		return m
	case img.Tag == "" || strings.EqualFold(img.Tag, "latest"):
		m.Reason = `the image uses the "latest" tag, which does not name a version`
		return m
	}
	found := leadingVersion.FindStringSubmatch(img.Tag)
	if found == nil {
		m.Reason = fmt.Sprintf("the tag %q does not start with a version", img.Tag)
		return m
	}
	version := found[1]
	cycle, ok := cycleFor(version, product.Cycles)
	if !ok {
		m.Reason = fmt.Sprintf("version %s matches no %s release cycle in the catalog", version, product.Name)
		return m
	}
	m.Status, m.Cycle, m.Version = Matched, cycle, version
	return m
}

func productFor(img Image, products []catalog.LifecycleProduct) (catalog.LifecycleProduct, bool) {
	one, two := img.lastSegments()
	for _, wantTwo := range []bool{true, false} {
		for _, p := range products {
			for _, pattern := range p.ImagePatterns {
				pattern = strings.ToLower(strings.Trim(strings.TrimSpace(pattern), "/"))
				if pattern == "" || strings.Contains(pattern, "/") != wantTwo {
					continue
				}
				if (wantTwo && pattern == two) || (!wantTwo && pattern == one) {
					return p, true
				}
			}
		}
	}
	return catalog.LifecycleProduct{}, false
}

// cycleFor picks the release cycle a version belongs to, longest cycle first, on a dot boundary:
// "3.12" belongs to "3.12", never to "3.1", and "14.11" to "14". A version shorter than every
// cycle ("python:3", "redis:7") matches none, because a floating tag names no single cycle.
func cycleFor(version string, cycles []catalog.LifecycleCycle) (catalog.LifecycleCycle, bool) {
	ordered := make([]catalog.LifecycleCycle, len(cycles))
	copy(ordered, cycles)
	sort.SliceStable(ordered, func(i, j int) bool { return len(ordered[i].Cycle) > len(ordered[j].Cycle) })
	for _, c := range ordered {
		if c.Cycle == "" {
			continue
		}
		if version == c.Cycle || strings.HasPrefix(version, c.Cycle+".") {
			return c, true
		}
	}
	return catalog.LifecycleCycle{}, false
}
