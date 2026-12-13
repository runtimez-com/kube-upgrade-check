package eol

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
)

func TestParseImage(t *testing.T) {
	cases := []struct {
		ref    string
		repo   string
		tag    string
		digest bool
	}{
		{"postgres:14", "library/postgres", "14", false},
		{"postgres", "library/postgres", "", false},
		{"docker.io/postgres:14", "library/postgres", "14", false},
		{"index.docker.io/library/postgres:14", "library/postgres", "14", false},
		{"bitnami/postgresql:15.6.0", "bitnami/postgresql", "15.6.0", false},
		{"ghcr.io/cloudnative-pg/postgresql:16.2", "cloudnative-pg/postgresql", "16.2", false},
		{"localhost:5000/postgres:14", "postgres", "14", false},
		{"registry.example.com:443/team/api:3f9a2c1", "team/api", "3f9a2c1", false},
		{"postgres@sha256:0123abcd", "library/postgres", "", true},
		{"postgres:16.2@sha256:0123abcd", "library/postgres", "16.2", true},
		{"Registry.Example.com/Team/API:v1", "team/api", "v1", false},
	}
	for _, tc := range cases {
		got := ParseImage(tc.ref)
		if got.Repository != tc.repo || got.Tag != tc.tag || got.Digest != tc.digest {
			t.Errorf("ParseImage(%q) = %+v, want repo %q tag %q digest %v", tc.ref, got, tc.repo, tc.tag, tc.digest)
		}
	}
}

// Real-world references, matched against the shipped catalog so the patterns that ship are the
// patterns under test. Expectations are product id and cycle only; the dates move with every
// catalog refresh, the cycles do not.
func TestMatchImage(t *testing.T) {
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	const (
		none    = ""  // product: matches nothing
		unknown = "?" // cycle: product known, version could not be told
	)
	cases := []struct {
		ref     string
		product string
		cycle   string
	}{
		// Docker Hub short names and library/ prefixes.
		{"postgres:14.11-alpine", "postgresql", "14"},
		{"postgres:14", "postgresql", "14"},
		{"postgres:9.6.24", "postgresql", "9.6"},
		{"docker.io/library/postgres:16.2", "postgresql", "16"},
		{"library/node:18.19.0", "nodejs", "18"},
		{"node:22-bookworm-slim", "nodejs", "22"},
		{"node:20-alpine", "nodejs", "20"},
		{"redis:6.2.14", "redis", "6.2"},
		{"redis:7.2-alpine", "redis", "7.2"},
		{"python:3.12-slim", "python", "3.12"},
		{"python:3.9.18-slim-bullseye", "python", "3.9"},
		{"python:3.10", "python", "3.10"}, // not 3.1: cycles match on a dot boundary
		{"golang:1.22-alpine", "go", "1.22"},
		{"ruby:3.3-slim", "ruby", "3.3"},
		{"php:8.1-fpm-alpine", "php", "8.1"},
		{"mysql:8.0.36", "mysql", "8.0"},
		{"mysql:5.7", "mysql", "5.7"},
		{"mariadb:10.11", "mariadb", "10.11"},
		{"mongo:6.0.14", "mongodb", "6.0"},
		{"rabbitmq:3.12-management", "rabbitmq", "3.12"},
		{"memcached:1.6.23-alpine", "memcached", "1.6"},
		{"cassandra:4.1", "cassandra", "4.1"},
		// Java distributions, including the 8uNNN tag form.
		{"eclipse-temurin:17-jre-alpine", "eclipse-temurin", "17"},
		{"eclipse-temurin:21.0.2_13-jdk", "eclipse-temurin", "21"},
		{"eclipse-temurin:8u392-b08-jre", "eclipse-temurin", "8"},
		{"amazoncorretto:17-al2023", "amazon-corretto", "17"},
		{"amazoncorretto:8u402-al2", "amazon-corretto", "8"},
		{"openjdk:11.0.16-jre-slim", "openjdk", "11"},
		// Bitnami and vendor namespaces.
		{"bitnami/postgresql:15.6.0-debian-12-r5", "postgresql", "15"},
		{"docker.io/bitnami/redis:7.2.4-debian-12-r9", "redis", "7.2"},
		{"bitnami/kafka:3.6.1", "kafka", "3.6"},
		{"bitnami/mongodb:6.0.13", "mongodb", "6.0"},
		{"postgis/postgis:15-3.4", "postgresql", "15"},
		{"apache/kafka:3.7.0", "kafka", "3.7"},
		{"valkey/valkey:8.0.1", "valkey", "8.0"},
		{"mongodb/mongodb-community-server:7.0.5-ubi8", "mongodb", "7.0"},
		{"opensearchproject/opensearch:2.11.1", "opensearch", "2"},
		{"clickhouse/clickhouse-server:25.3.2.39-alpine", "clickhouse", "25.3"},
		// Registry hosts: ECR, GCR, GHCR, MCR, Elastic, a pull-through mirror, a port.
		{"123456789012.dkr.ecr.us-east-1.amazonaws.com/bitnami/postgresql:13.14.0", "postgresql", "13"},
		{"123456789012.dkr.ecr.us-east-1.amazonaws.com/docker-hub/library/redis:6.0.20", "redis", "6.0"},
		{"public.ecr.aws/docker/library/node:22.4.1-slim", "nodejs", "22"},
		{"public.ecr.aws/amazoncorretto/amazoncorretto:21", "amazon-corretto", "21"},
		{"mirror.gcr.io/library/python:3.11-slim", "python", "3.11"},
		{"ghcr.io/cloudnative-pg/postgresql:16.2", "postgresql", "16"},
		{"mcr.microsoft.com/dotnet/aspnet:8.0", "dotnet", "8"},
		{"mcr.microsoft.com/dotnet/runtime:6.0.27-bookworm-slim", "dotnet", "6"},
		{"docker.elastic.co/elasticsearch/elasticsearch:7.17.18", "elasticsearch", "7"},
		{"localhost:5000/postgres:14", "postgresql", "14"},
		// Digests: dropped when a tag is present, unknown when it is the only pin.
		{"postgres:16.2@sha256:4aea012537edfad80f98d870a36e6b90b4c09b27be7f4b4759d72db863baeebb", "postgresql", "16"},
		{"postgres@sha256:4aea012537edfad80f98d870a36e6b90b4c09b27be7f4b4759d72db863baeebb", "postgresql", unknown},
		// Versions that cannot be told: latest, no tag, not a version, a floating major.
		{"postgres:latest", "postgresql", unknown},
		{"redis", "redis", unknown},
		{"postgres:alpine", "postgresql", unknown},
		{"node:lts-alpine", "nodejs", unknown},
		{"python:3", "python", unknown},
		{"redis:7", "redis", unknown},
		// Same last segment, different software: never a Node.js or Kafka image.
		{"quay.io/calico/node:v3.27.0", none, ""},
		{"kindest/node:v1.29.2", none, ""},
		{"quay.io/strimzi/kafka:0.40.0-kafka-3.7.0", none, ""},
		{"confluentinc/cp-kafka:7.5.0", none, ""},
		{"oliver006/redis_exporter:v1.58.0", none, ""},
		// Team-built images.
		{"registry.example.com/team/api:3f9a2c1", none, ""},
		{"123456789012.dkr.ecr.eu-west-1.amazonaws.com/payments/worker:v1.4.2", none, ""},
		{"gcr.io/my-project/frontend@sha256:4aea012537edfad80f98d870a36e6b90b4c09b27be7f4b4759d72db863baeebb", none, ""},
		{"ghcr.io/acme/billing:main", none, ""},
		{"registry.k8s.io/coredns/coredns:v1.11.1", none, ""},
	}
	if len(cases) < 40 {
		t.Fatalf("only %d cases; the matcher needs at least 40 real-world references", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.ref, func(t *testing.T) {
			m := MatchImage(tc.ref, cat.Lifecycles)
			switch {
			case tc.product == none:
				if m.Status != NoProduct {
					t.Errorf("matched %s %s, want no product", m.Product.ID, m.Cycle.Cycle)
				}
			case tc.cycle == unknown:
				if m.Status != Unknown || m.Product.ID != tc.product {
					t.Errorf("got status %d product %q cycle %q, want %s with an unknown version",
						m.Status, m.Product.ID, m.Cycle.Cycle, tc.product)
				}
				if m.Reason == "" {
					t.Error("an unknown version must say why")
				}
			default:
				if m.Status != Matched || m.Product.ID != tc.product || m.Cycle.Cycle != tc.cycle {
					t.Errorf("got status %d product %q cycle %q (%s), want %s %s",
						m.Status, m.Product.ID, m.Cycle.Cycle, m.Reason, tc.product, tc.cycle)
				}
			}
		})
	}
}

// The reasons are what the report prints, so each kind of "could not tell" must read differently.
func TestUnknownReasons(t *testing.T) {
	products := []catalog.LifecycleProduct{{
		ID: "postgresql", Name: "PostgreSQL", ImagePatterns: []string{"postgres"},
		Cycles: []catalog.LifecycleCycle{{Cycle: "14", EOL: "2026-11-12"}},
	}}
	cases := map[string]string{
		"postgres:latest":    `"latest"`,
		"postgres":           `"latest"`,
		"postgres@sha256:ab": "digest",
		"postgres:alpine":    "does not start with a version",
		"postgres:8.4":       "matches no PostgreSQL release cycle",
	}
	for ref, want := range cases {
		if m := MatchImage(ref, products); m.Status != Unknown || !strings.Contains(m.Reason, want) {
			t.Errorf("MatchImage(%q) = status %d reason %q, want unknown mentioning %q", ref, m.Status, m.Reason, want)
		}
	}
}

// Lifecycle data ships in the binary; a scan never fetches it. Neither this package nor the
// evaluator that turns its matches into findings may reach the network even by accident, so
// neither may import anything that could.
func TestNoNetworkImports(t *testing.T) {
	var files []string
	for _, dir := range []string{".", "../eval/endoflife"} {
		found, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, found...)
	}
	if len(files) < 2 {
		t.Fatalf("found only %v; the check would pass vacuously", files)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path == "net" || strings.HasPrefix(path, "net/") || strings.Contains(path, "client-go") ||
				strings.HasSuffix(path, "/internal/cluster") {
				t.Errorf("%s imports %s; end-of-life matching must stay offline", name, path)
			}
		}
	}
}
