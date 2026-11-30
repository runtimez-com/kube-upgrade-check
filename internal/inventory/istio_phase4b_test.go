package inventory

import (
	"reflect"
	"strings"
	"testing"
)

func TestProjectGatewayAPIGatewayAndListenerSet_neverSecretsAddressesOrAnnotations(t *testing.T) {
	gw := map[string]any{
		"metadata": map[string]any{"namespace": "infra", "name": "public", "annotations": map[string]any{
			"gateway.istio.io/service-account": "shop-gw-sa", "istio.io/for-service-account": "Bad Value", "example.com/token": "s3cr3t"}},
		"spec": map[string]any{
			"gatewayClassName": "istio",
			"addresses":        []any{map[string]any{"type": "Hostname", "value": "lb.internal"}, map[string]any{"value": "10.9.8.7"}},
			"allowedListeners": map[string]any{"namespaces": map[string]any{"from": "Same"}},
			"listeners": []any{
				map[string]any{"name": "https", "port": int64(443), "protocol": "HTTPS", "hostname": "shop.example.com",
					"tls": map[string]any{"certificateRefs": []any{map[string]any{"name": "cert-secret"}, map[string]any{"name": "x-secret", "namespace": "certs"}}}},
				map[string]any{"name": "http", "port": int64(80), "protocol": "HTTP",
					"allowedRoutes": map[string]any{"namespaces": map[string]any{"from": "All"}, "kinds": []any{map[string]any{"kind": "HTTPRoute"}}}},
			},
		},
	}
	got := projectGatewayAPIGateway(gw, nil)
	want := map[string]any{"projection": 1, "gatewayClassName": "istio", "addressTypes": []any{"Hostname", "IPAddress"},
		"serviceAccountAnnotation": "shop-gw-sa", "forServiceAccountAnnotation": "other", "allowedListenersFrom": "Same",
		"listeners": []any{
			map[string]any{"name": "https", "port": int64(443), "protocol": "HTTPS", "hostname": "shop.example.com", "allowedFrom": "Same",
				"tlsMode": "Terminate", "certificateRefCount": 2, "crossNamespaceCertificateRefCount": 1},
			map[string]any{"name": "http", "port": int64(80), "protocol": "HTTP", "allowedFrom": "All", "kinds": []any{"HTTPRoute"}},
		}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("gateway:\n got %#v\nwant %#v", got, want)
	}
	for _, leak := range []string{"cert-secret", "x-secret", "certs", "lb.internal", "10.9.8.7", "s3cr3t", "Bad Value"} {
		if strings.Contains(strings.ReplaceAll(stringify(got), "crossNamespaceCertificateRefCount", ""), leak) {
			t.Errorf("leaked %q", leak)
		}
	}
	ls := projectListenerSet(map[string]any{"spec": map[string]any{
		"parentRef": map[string]any{"name": "public", "namespace": "infra", "sectionName": "x"},
		"listeners": []any{map[string]any{"name": "extra", "protocol": "HTTPS", "tls": map[string]any{"certificateRefs": []any{map[string]any{"name": "api-secret"}}}}},
	}}, nil)
	wantLS := map[string]any{"projection": 1, "parentRef": map[string]any{"name": "public", "namespace": "infra"},
		"listeners": []any{map[string]any{"name": "extra", "protocol": "HTTPS"}}}
	if !reflect.DeepEqual(ls, wantLS) {
		t.Fatalf("listenerset: %#v", ls)
	}
}

func stringify(m map[string]any) string {
	var b strings.Builder
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				b.WriteString(k + "=")
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case string:
			b.WriteString(x + ";")
		}
	}
	walk(m)
	return b.String()
}

func TestProjectDestinationRuleExportToAndPodServiceAccount(t *testing.T) {
	dr := projectDestinationRule(map[string]any{"spec": map[string]any{"host": "reviews", "exportTo": []any{".", "shop"},
		"workloadSelector": map[string]any{"matchLabels": map[string]any{"app": "reviews"}}}}, nil)
	if !reflect.DeepEqual(dr["exportTo"], []any{".", "shop"}) || !reflect.DeepEqual(dr["workloadSelectorLabels"], map[string]any{"app": "reviews"}) ||
		dr["workloadSelectorSet"] != true {
		t.Errorf("dr: %#v", dr)
	}
	if none := projectDestinationRule(map[string]any{"spec": map[string]any{"host": "reviews"}}, nil); !reflect.DeepEqual(none["exportTo"], []any{}) {
		t.Errorf("unset exportTo must be []: %#v", none["exportTo"])
	}
	pod := projectWorkload(map[string]any{"kind": "Pod", "spec": map[string]any{"serviceAccountName": "gw-sa", "containers": []any{}}}, map[string]any{})
	if pod["serviceAccountName"] != "gw-sa" {
		t.Errorf("pod: %#v", pod)
	}
}
