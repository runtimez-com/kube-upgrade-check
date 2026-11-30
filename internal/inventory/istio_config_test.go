package inventory

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestProjectIstioMeshCarriesTokensCountsAndBooleansOnly(t *testing.T) {
	mesh := `
enableTracing: false
accessLogEncoding: JSON
tlsDefaults: {minProtocolVersion: TLSV1_3, ecdhCurves: [P-256]}
discoverySelectors:
- matchLabels: {team: secret-team-a}
- matchLabels: {team: secret-team-b}
defaultServiceExportTo: [".", "secret-ns-1"]
defaultVirtualServiceExportTo: ["*"]
extensionProviders:
- {name: sd, stackdriver: {}}
- {name: otel, opentelemetry: {service: otel.secret-ns.svc, port: 4317}}
defaultConfig:
  tracing: {openCensusAgent: {address: "secret-host:55678"}, sampling: 1}
  proxyMetadata: {ISTIO_META_DNS_AUTO_ALLOCATE: "false"}
`
	p := projectIstioMesh(mesh)
	want := map[string]any{
		"enableTracing": false, "accessLogEncoding": "JSON", "tlsMinProtocolVersion": "TLSV1_3",
		"discoverySelectorCount": 2, "exportToDefaultsChanged": []any{"defaultServiceExportTo"},
		"dnsAutoAllocateMetadataSet": true, "legacyTracingType": "openCensusAgent",
		"providerKinds": []any{"openCensusAgent", "opentelemetry", "stackdriver"},
	}
	for k, v := range want {
		if !reflect.DeepEqual(p[k], v) {
			t.Errorf("%s: got %#v, want %#v", k, p[k], v)
		}
	}
	if s := fmt.Sprint(p); strings.Contains(s, "secret") || strings.Contains(s, "P-256") {
		t.Errorf("a value leaked: %s", s)
	}
}

func TestProjectIstioMeshDefaultsAndUnknownTokens(t *testing.T) {
	p := projectIstioMesh("rootNamespace: istio-system\n")
	for k, v := range map[string]any{"enableTracing": true, "accessLogEncoding": "unset", "tlsMinProtocolVersion": "unset",
		"discoverySelectorCount": 0, "exportToDefaultsChanged": []any{}, "dnsAutoAllocateMetadataSet": false, "providerKinds": []any{}} {
		if !reflect.DeepEqual(p[k], v) {
			t.Errorf("%s: got %#v, want %#v", k, p[k], v)
		}
	}
	odd := projectIstioMesh("accessLogEncoding: 1\ntlsDefaults: {minProtocolVersion: tlsv1_2}\n")
	if odd["accessLogEncoding"] != "other" || odd["tlsMinProtocolVersion"] != "other" {
		t.Errorf("unknown enum values: %#v", odd)
	}
	if projectIstioMesh("- a list\n")["parseError"] != true || projectIstioMesh(": : :")["parseError"] != true {
		t.Error("a document that is not a mapping is a parse error")
	}
}

// The same table as the agent's mesh_exportToDefaults test (istio#60701).
func TestProjectIstioMeshExportToDefaults(t *testing.T) {
	for list, changed := range map[string]bool{`["*"]`: false, `["."]`: false, `[]`: false, `["*", "ns-a"]`: false, `["~"]`: false,
		`[".", "ns-a"]`: true, `[".", "*"]`: true, `[".", "~"]`: true, `["ns-a"]`: true, `["ns-a", "~"]`: true} {
		got := projectIstioMesh("defaultServiceExportTo: " + list + "\n")["exportToDefaultsChanged"]
		want := []any{}
		if changed {
			want = []any{"defaultServiceExportTo"}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %#v, want %#v", list, got, want)
		}
	}
}

// 24 levels of two aliases: yaml.v3 refuses the document (excessive aliasing) instead of expanding it.
func TestProjectIstioMeshAliasBombIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("a0: &a0 [x]\n")
	for i := 1; i <= 24; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [*a%d, *a%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("accessLogEncoding: *a24\n")
	done := make(chan map[string]any, 1)
	go func() { done <- projectIstioMesh(b.String()) }()
	select {
	case p := <-done:
		if len(fmt.Sprint(p)) > 2000 {
			t.Errorf("projection grew to %d bytes", len(fmt.Sprint(p)))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("alias expansion did not finish in 5s")
	}
}

func TestProjectIstioCni(t *testing.T) {
	got := projectIstioCni(map[string]any{"NATIVE_NFTABLES": "false", "AMBIENT_ENABLED": "yes",
		"EXCLUDE_NAMESPACES": "kube-system, rtz-a,Bad_NS,kube-system,", "CNI_NET_DIR": "/etc/cni/secret-path"})
	want := map[string]any{"nativeNftables": "false", "ambientEnabled": "other", "excludeNamespaces": []any{"kube-system", "rtz-a"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v, want %#v", got, want)
	}
	if got := projectIstioCni(map[string]any{}); got["nativeNftables"] != "unset" || got["ambientEnabled"] != "unset" {
		t.Errorf("absent switches: %#v", got)
	}
}

func TestProjectIstioEnvAndCpuLimitOnContainers(t *testing.T) {
	containers := projectContainers([]any{
		map[string]any{"name": "discovery", "image": "docker.io/istio/pilot:1.26.0",
			"resources": map[string]any{"limits": map[string]any{"cpu": "500m", "memory": "2Gi"}},
			"env": []any{
				map[string]any{"name": "JWT_POLICY", "value": "first-party-jwt"},
				map[string]any{"name": "PILOT_AUTO_SEND_UNHEALTHY_ENDPOINTS", "value": "maybe"},
				map[string]any{"name": "PILOT_SEND_UNHEALTHY_ENDPOINTS", "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": "x"}}},
				map[string]any{"name": "PILOT_JWT_PUB_KEY", "value": "secret-jwt-key-material"},
			}},
		map[string]any{"name": "proxy", "image": "docker.io/istio/proxyv2:1.26.0"},
		map[string]any{"name": "registry-host", "image": "pilot:5000/app:1"},
	}, false)
	c0 := containers[0].(map[string]any)
	wantEnv := map[string]any{"JWT_POLICY": "first-party-jwt", "PILOT_AUTO_SEND_UNHEALTHY_ENDPOINTS": "other", "PILOT_SEND_UNHEALTHY_ENDPOINTS": "fromRef",
		"EXCLUDE_UNSAFE_503_FROM_DEFAULT_RETRY": "unset", "PILOT_ENABLE_ALPHA_GATEWAY_API": "unset", "ENABLE_ENHANCED_DESTINATIONRULE_MERGE": "unset",
		"PILOT_UNIFIED_SIDECAR_SCOPE": "unset", "PILOT_SIDECAR_PICK_BEST_SERVICE_NAMESPACE": "unset"}
	if !reflect.DeepEqual(c0["istioEnv"], wantEnv) {
		t.Errorf("istioEnv: got %#v", c0["istioEnv"])
	}
	if !reflect.DeepEqual(c0["resources"], map[string]any{"limits": map[string]any{"cpu": "500m"}}) {
		t.Errorf("resources: got %#v", c0["resources"])
	}
	if s := fmt.Sprint(containers); strings.Contains(s, "secret-jwt") || strings.Contains(s, "maybe") || strings.Contains(s, "2Gi") {
		t.Errorf("a value leaked: %s", s)
	}
	for _, i := range []int{1, 2} {
		if _, ok := containers[i].(map[string]any)["istioEnv"]; ok {
			t.Errorf("container %d is not an Istio control-plane image", i)
		}
	}
}
