package inventory

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestProjectVirtualServiceCarriesHostsGatewaysAndRetriesPresence(t *testing.T) {
	obj := map[string]any{"spec": map[string]any{"hosts": []any{"reviews", 3}, "gateways": []any{"mesh", "ingress"},
		"http": []any{map[string]any{"retries": map[string]any{"attempts": int64(3), "retryOn": "secret-retry-on"}}, map[string]any{}}}}
	p := projectVirtualService(obj, map[string]any{})
	if !reflect.DeepEqual(p["hosts"], []any{"reviews"}) || !reflect.DeepEqual(p["gateways"], []any{"mesh", "ingress"}) {
		t.Errorf("hosts/gateways: %#v %#v", p["hosts"], p["gateways"])
	}
	if !reflect.DeepEqual(p["http"], []any{map[string]any{"retries": map[string]any{}}, map[string]any{}}) {
		t.Errorf("http: %#v", p["http"])
	}
	if strings.Contains(fmt.Sprint(p), "secret") {
		t.Errorf("leaked: %v", p)
	}
	if _, ok := projectVirtualService(map[string]any{"spec": map[string]any{}}, map[string]any{})["gateways"]; ok {
		t.Error("no gateways: the key stays absent (mesh)")
	}
}

func TestProjectPeerAuthenticationModesAndSelector(t *testing.T) {
	obj := map[string]any{"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "x"}},
		"mtls": map[string]any{"mode": "PERMISSIVE"}, "portLevelMtls": map[string]any{"8080": map[string]any{"mode": "STRICT"}}}}
	want := map[string]any{"selector": map[string]any{"app": "x"}, "mtls": map[string]any{"mode": "PERMISSIVE"},
		"portLevelMtls": map[string]any{"8080": map[string]any{"mode": "STRICT"}}}
	if got := projectPeerAuthentication(obj, map[string]any{}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %#v", got)
	}
	if got := projectPeerAuthentication(map[string]any{"spec": map[string]any{}}, map[string]any{}); !reflect.DeepEqual(got, map[string]any{"selector": map[string]any{}}) {
		t.Errorf("namespace-wide, no mode: %#v", got)
	}
}

func TestProjectServiceEntryAndMeshCarryPhase4Keys(t *testing.T) {
	se := projectServiceEntry(map[string]any{"spec": map[string]any{"hosts": []any{"a.example.com"}}}, map[string]any{})
	if !reflect.DeepEqual(se["hosts"], []any{"a.example.com"}) {
		t.Errorf("SE hosts: %#v", se["hosts"])
	}
	if got := projectIstioMesh("rootNamespace: mesh-root\n")["rootNamespace"]; got != "mesh-root" {
		t.Errorf("rootNamespace: %#v", got)
	}
	if _, ok := projectIstioMesh("rootNamespace: Not_A_Name\n")["rootNamespace"]; ok {
		t.Error("a non-DNS-1123 rootNamespace must not be kept")
	}
}
