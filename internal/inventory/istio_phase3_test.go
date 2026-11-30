package inventory

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func prefixMatch(p string) map[string]any { return map[string]any{"uri": map[string]any{"prefix": p}} }

func TestProjectVirtualServiceCountsEmptyPrefixes(t *testing.T) {
	obj := map[string]any{"spec": map[string]any{"http": []any{
		map[string]any{"match": []any{prefixMatch(""), prefixMatch("/api"), map[string]any{"uri": map[string]any{"exact": ""}}}},
		map[string]any{"match": []any{map[string]any{"uri": map[string]any{"prefix": ""},
			"headers": map[string]any{"x-token": map[string]any{"exact": "secret-hdr"}}}}},
	}}}
	p := projectVirtualService(obj, map[string]any{})
	if p["emptyPrefixMatchCount"] != 2 {
		t.Fatalf("got %#v", p["emptyPrefixMatchCount"])
	}
	if strings.Contains(fmt.Sprint(p), "secret") {
		t.Fatalf("leaked: %v", p)
	}
	if got := projectVirtualService(map[string]any{"spec": map[string]any{}}, map[string]any{})["emptyPrefixMatchCount"]; got != 0 {
		t.Fatalf("no http: got %#v", got)
	}
}

func TestProjectDestinationRuleCarriesSubsetNamesAndRetryBudgetCount(t *testing.T) {
	obj := map[string]any{"spec": map[string]any{"host": "reviews",
		"trafficPolicy": map[string]any{"retryBudget": map[string]any{}},
		"subsets": []any{
			map[string]any{"name": "v1", "labels": map[string]any{"version": "secret-label"}},
			map[string]any{"name": "v1", "trafficPolicy": map[string]any{"retryBudget": map[string]any{"minRetryConcurrency": int64(3)}}},
			map[string]any{"name": "v2", "trafficPolicy": map[string]any{"retryBudget": map[string]any{"percent": 25.0}}},
		}}}
	p := projectDestinationRule(obj, map[string]any{})
	if p["retryBudgetDefaultPercentCount"] != 2 {
		t.Errorf("retryBudget: got %#v", p["retryBudgetDefaultPercentCount"])
	}
	want := []any{map[string]any{"name": "v1"}, map[string]any{"name": "v1"}, map[string]any{"name": "v2"}}
	if !reflect.DeepEqual(p["subsets"], want) {
		t.Errorf("subsets: got %#v", p["subsets"])
	}
	if strings.Contains(fmt.Sprint(p), "secret") {
		t.Errorf("leaked: %v", p)
	}
}

func efPatch(applyTo string, match map[string]any, value map[string]any) map[string]any {
	p := map[string]any{"applyTo": applyTo, "patch": map[string]any{"operation": "INSERT_BEFORE", "value": value}}
	if match != nil {
		p["match"] = match
	}
	return p
}

func TestProjectEnvoyFilterCountsIstioAuthnAndShadowMode(t *testing.T) {
	lua := efPatch("HTTP_FILTER", nil, map[string]any{"name": "envoy.filters.http.lua",
		"typed_config": map[string]any{"inline_code": `h:streamInfo():dynamicMetadata():get("istio_authn") -- secret-lua`}})
	rbac := efPatch("HTTP_FILTER", nil, map[string]any{"name": "envoy.filters.http.rbac",
		"typed_config": map[string]any{"metadata": map[string]any{"filter": "istio_authn"}}})
	rl := efPatch("HTTP_FILTER", nil, map[string]any{"name": envoyLocalRateLimit, "typed_config": map[string]any{
		"descriptors": []any{map[string]any{"shadow_mode": true}, map[string]any{"shadowMode": "true"}, map[string]any{"shadow_mode": false}}}})
	byMatch := efPatch("HTTP_FILTER", map[string]any{"listener": map[string]any{"filterChain": map[string]any{"filter": map[string]any{
		"name": "envoy.filters.network.http_connection_manager", "subFilter": map[string]any{"name": envoyLocalRateLimit}}}}},
		map[string]any{"typed_config": map[string]any{"descriptors": []any{map[string]any{"shadow_mode": true}}}})
	other := efPatch("HTTP_FILTER", nil, map[string]any{"name": "envoy.filters.http.ext_authz", "typed_config": map[string]any{"shadow_mode": true}})
	p := projectEnvoyFilter(map[string]any{"spec": map[string]any{"configPatches": []any{lua, rbac, rl, byMatch, other}}}, map[string]any{})
	if p["istioAuthnRefCount"] != 2 || p["localRateLimitShadowModeCount"] != 3 {
		t.Fatalf("got authn %#v shadow %#v", p["istioAuthnRefCount"], p["localRateLimitShadowModeCount"])
	}
	if strings.Contains(fmt.Sprint(p), "secret") {
		t.Fatalf("leaked: %v", p)
	}
	empty := projectEnvoyFilter(map[string]any{"spec": map[string]any{}}, map[string]any{})
	if empty["istioAuthnRefCount"] != 0 || empty["localRateLimitShadowModeCount"] != 0 {
		t.Fatalf("no patches: %#v", empty)
	}
}

func TestBoundedCountIsBoundedAndNeverAFalseZero(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		big := []any{}
		for i := 0; i < maxIstioWalkNodes+10; i++ {
			big = append(big, "filler")
		}
		if got := countIstioAuthnRefs(append(big, "istio_authn")); got != -1 {
			t.Errorf("hit after the budget: got %d, want -1", got)
		}
		if got := countIstioAuthnRefs(append([]any{"istio_authn"}, big...)); got != 1 {
			t.Errorf("hit before the budget: got %d, want 1", got)
		}
		var deep any = "istio_authn"
		for i := 0; i < maxIstioWalkDepth+5; i++ {
			deep = map[string]any{"k": deep}
		}
		if got := countIstioAuthnRefs(deep); got != -1 {
			t.Errorf("too deep: got %d, want -1", got)
		}
		p := projectEnvoyFilter(map[string]any{"spec": map[string]any{"configPatches": []any{
			efPatch("HTTP_FILTER", nil, map[string]any{"name": "f", "typed_config": map[string]any{"l": append(big, "istio_authn")}})}}}, map[string]any{})
		if _, ok := p["istioAuthnRefCount"]; ok {
			t.Errorf("an out-of-budget walk must ship no key: %#v", p["istioAuthnRefCount"])
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("walk not bounded")
	}
}

func TestProjectServiceEntryCarriesResolutionAndPorts(t *testing.T) {
	obj := map[string]any{"spec": map[string]any{"resolution": "NONE", "hosts": []any{"a"},
		"ports": []any{map[string]any{"name": "http", "number": int64(80), "protocol": "HTTP", "targetPort": int64(8080)}}}}
	p := projectServiceEntry(obj, map[string]any{})
	if p["resolution"] != "NONE" {
		t.Errorf("resolution: %#v", p["resolution"])
	}
	want := []any{map[string]any{"name": "http", "number": int64(80), "protocol": "HTTP", "targetPort": int64(8080)}}
	if !reflect.DeepEqual(p["ports"], want) {
		t.Errorf("ports: %#v", p["ports"])
	}
	if got := projectServiceEntry(map[string]any{"spec": map[string]any{}}, map[string]any{}); !reflect.DeepEqual(got["ports"], []any{}) {
		t.Errorf("no ports: %#v", got["ports"])
	}
}

func TestIstioEnvCarriesThe503RetrySwitch(t *testing.T) {
	got := projectIstioEnv([]any{map[string]any{"name": "EXCLUDE_UNSAFE_503_FROM_DEFAULT_RETRY", "value": "false"}})
	if got["EXCLUDE_UNSAFE_503_FROM_DEFAULT_RETRY"] != "false" {
		t.Fatalf("got %#v", got)
	}
	if projectIstioEnv(nil)["EXCLUDE_UNSAFE_503_FROM_DEFAULT_RETRY"] != "unset" {
		t.Fatal("absent must read unset")
	}
}

func TestProjectWasmPluginSchemeAndAuthnOnly(t *testing.T) {
	p := projectWasmPlugin(map[string]any{"spec": map[string]any{"url": "oci://secret-registry:5000/a:1",
		"imagePullSecret": "secret-pull", "pluginConfig": map[string]any{"key": "istio_authn", "token": "secret-tok"}}}, nil)
	if !reflect.DeepEqual(p, map[string]any{"urlScheme": "oci", "istioAuthnRefCount": 1}) {
		t.Fatalf("got %#v", p)
	}
	for url, want := range map[any]string{"r.example/a:1": "none", "HTTPS://r/a": "https", "file:///a": "file", "s3://b": "other", nil: "unset"} {
		if got := wasmURLScheme(url); got != want {
			t.Errorf("%v: got %s want %s", url, got, want)
		}
	}
}

func TestProjectIstioOperatorProfileAndValueKeysOnly(t *testing.T) {
	values := map[string]any{"cni": map[string]any{"privileged": true},
		"pilot":  map[string]any{"configNamespace": "secret-ns", "env": map[string]any{"X": "secret-env"}},
		"global": map[string]any{"multiCluster": map[string]any{"enabled": false, "clusterName": "secret-cluster"}}}
	p := projectIstioOperator(map[string]any{"spec": map[string]any{"profile": "ambient", "hub": "secret.registry", "values": values}}, nil)
	want := map[string]any{"profile": "ambient", "valueKeysSet": []any{"values.cni.privileged", "values.pilot.configNamespace",
		"values.global.multiCluster.enabled"}}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got %#v", p)
	}
	for profile, want := range map[any]string{"/home/me/custom.yaml": "custom", "acme-prod": "custom", "external": "external"} {
		if got := projectIstioOperator(map[string]any{"spec": map[string]any{"profile": profile}}, nil)["profile"]; got != want {
			t.Errorf("%v: got %v want %s", profile, got, want)
		}
	}
	if got := projectIstioOperator(map[string]any{"spec": map[string]any{}}, nil)["profile"]; got != "unset" {
		t.Errorf("absent: %v", got)
	}
}

func TestProjectInferencePoolBothGroups(t *testing.T) {
	v1 := projectInferencePool(map[string]any{"apiVersion": "inference.networking.k8s.io/v1", "spec": map[string]any{
		"endpointPickerRef": map[string]any{"name": "secret-epp", "port": map[string]any{"number": int64(9002)}}}}, nil)
	if !reflect.DeepEqual(v1, map[string]any{"apiGroup": "inference.networking.k8s.io", "ref": "endpointPickerRef", "kind": "unset",
		"portSet": true, "portNumberSet": false}) {
		t.Errorf("v1: %#v", v1)
	}
	alpha := projectInferencePool(map[string]any{"apiVersion": "inference.networking.x-k8s.io/v1alpha2", "spec": map[string]any{
		"extensionRef": map[string]any{"name": "epp", "kind": "Pod", "portNumber": int64(9002)}}}, nil)
	if alpha["apiGroup"] != "inference.networking.x-k8s.io" || alpha["ref"] != "extensionRef" || alpha["kind"] != "other" || alpha["portNumberSet"] != true {
		t.Errorf("alpha: %#v", alpha)
	}
	if none := projectInferencePool(map[string]any{"apiVersion": "example.com/v1", "spec": map[string]any{}}, nil); none["apiGroup"] != "other" || none["ref"] != "none" {
		t.Errorf("other: %#v", none)
	}
}
