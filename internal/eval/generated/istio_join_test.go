package generated

import (
	"strings"
	"testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/eval/addons"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

func joinOf(byKind map[string][]row) joinedRows {
	return func(j joinRef) []row {
		rows, ok := byKind[j.kind]
		if !ok {
			return nil
		}
		if j.nameRegex == "" {
			return rows
		}
		out := []row{}
		for _, r := range rows {
			if (j.nameRegex == "^istio-cni-config$" && r.name == "istio-cni-config") || (j.nameRegex == "^istio$" && r.name == "istio") {
				out = append(out, r)
			}
		}
		return out
	}
}

func obj(ns, name string, labels map[string]string, spec map[string]any) row {
	ref := name
	if ns != "" {
		ref = ns + "/" + name
	}
	if labels == nil {
		labels = map[string]string{}
	}
	return row{ref: ref, namespace: ns, name: name, labels: labels, spec: spec}
}

func judged(t *testing.T, label string, got []string, wantHit bool) {
	t.Helper()
	if got == nil {
		t.Errorf("%s: unjudged, want judged", label)
		return
	}
	if (len(got) > 0) != wantHit {
		t.Errorf("%s: got %#v, want hit=%v", label, got, wantHit)
	}
}

func istioParent(listeners ...any) map[string]any {
	return map[string]any{"parentsRead": true, "parents": []any{map[string]any{"namespace": "gw", "name": "g", "resolved": true,
		"controllerName": "istio.io/gateway-controller", "listeners": listeners}}, "statusParents": []any{}}
}

func TestIstioRouteChecks(t *testing.T) {
	tls := map[string]any{"name": "tls", "port": int64(443), "protocol": "TLS", "hostname": "*.example.com"}
	broad := istioParent(tls)
	broad["hostnames"] = []any{"*.com"}
	judged(t, "broad", istioTLSRouteNarrowerListener(obj("app", "r", nil, broad), nil), true)
	exact := istioParent(tls)
	exact["hostnames"] = []any{"*.example.com"}
	judged(t, "exact", istioTLSRouteNarrowerListener(obj("app", "r", nil, exact), nil), false)
	judged(t, "tls listener", istioTLSRouteTLSListener(obj("app", "r", nil, exact), nil), true)
	// the CLI's own route projection carries no resolved parents: the route rules decline, never clear
	if got := istioTLSRouteNarrowerListener(obj("app", "r", nil, map[string]any{"statusParents": []any{}}), nil); got != nil {
		t.Errorf("no parents projected: %#v, want unjudged", got)
	}
	if got := istioHTTPRouteCors(obj("app", "r", nil, map[string]any{"statusParents": []any{}}), nil); got != nil {
		t.Errorf("no rules projected: %#v, want unjudged", got)
	}
	cors := istioParent()
	cors["rules"] = []any{map[string]any{"filters": []any{map[string]any{"type": "CORS"}}}}
	judged(t, "cors", istioHTTPRouteCors(obj("app", "r", nil, cors), nil), true)
	if !broaderThan("*.com", "foo.example.com") || broaderThan("*.example.com", "*.example.com") || broaderThan("api.example.com", "*.example.com") {
		t.Error("broaderThan")
	}
}

func TestIstioWorkloadEntryAndCni(t *testing.T) {
	we := obj("vm", "auto", nil, map[string]any{})
	we.annKeys = []string{"istio.io/autoRegistrationGroup"}
	judged(t, "auto", istioAutoRegisteredNoTunnel(we, nil), true)
	we.labels = map[string]string{"networking.istio.io/tunnel": "http"}
	judged(t, "tunnel", istioAutoRegisteredNoTunnel(we, nil), false)

	amb := map[string]string{"istio.io/dataplane-mode": "ambient"}
	cm := obj("istio-system", "istio-cni-config", nil, map[string]any{"istioCni": map[string]any{"excludeNamespaces": []any{"amb-x"}}})
	j := joinOf(map[string][]row{"ConfigMap": {cm}})
	judged(t, "excluded ambient", istioCniExcludedAmbientNamespace(obj("", "amb-x", amb, nil), j), true)
	judged(t, "ambient not excluded", istioCniExcludedAmbientNamespace(obj("", "amb", amb, nil), j), false)
	old := joinOf(map[string][]row{"ConfigMap": {obj("istio-system", "istio-cni-config", nil, map[string]any{})}})
	if got := istioCniExcludedAmbientNamespace(obj("", "amb-x", amb, nil), old); got != nil {
		t.Errorf("no istioCni: %#v", got)
	}
	if got := istioCniExcludedAmbientNamespace(obj("", "amb-x", amb, nil), joinOf(map[string][]row{})); got != nil {
		t.Errorf("ConfigMaps unread: %#v, want unjudged", got)
	}
}

func vsRow(ns, name, created string, spec map[string]any) row {
	r := obj(ns, name, nil, spec)
	r.createdAt = created
	return r
}

func TestIstioWaypointChecks(t *testing.T) {
	nss := []row{obj("", "amb", map[string]string{"istio.io/use-waypoint": "wp"}, nil)}
	vss := []row{
		obj("amb", "set", nil, map[string]any{"hosts": []any{"retries-set"}, "http": []any{map[string]any{"retries": map[string]any{}}}}),
		obj("amb", "p1", nil, map[string]any{"hosts": []any{"partial.amb.svc.cluster.local"}, "http": []any{map[string]any{"retries": map[string]any{}}, map[string]any{}}}),
		obj("amb", "p2", nil, map[string]any{"hosts": []any{"partial"}, "http": []any{map[string]any{"retries": map[string]any{}}}}),
		obj("amb", "ingress", nil, map[string]any{"hosts": []any{"no-vs"}, "gateways": []any{"ingress"}, "http": []any{map[string]any{"retries": map[string]any{}}}}),
	}
	j := joinOf(map[string][]row{"Namespace": nss, "VirtualService": vss})
	judged(t, "no mesh VS", istioWaypointServiceDefaultRetries(obj("amb", "no-vs", nil, nil), j), true)
	judged(t, "retries set", istioWaypointServiceDefaultRetries(obj("amb", "retries-set", nil, nil), j), false)
	judged(t, "partial", istioWaypointServiceDefaultRetries(obj("amb", "partial", nil, nil), j), true)
	judged(t, "opted out", istioWaypointServiceDefaultRetries(obj("amb", "x", map[string]string{"istio.io/use-waypoint": "none"}, nil), j), false)
	judged(t, "two VS", istioWaypointServiceSeveralVS(obj("amb", "partial", nil, nil), j), true)
	judged(t, "one VS", istioWaypointServiceSeveralVS(obj("amb", "retries-set", nil, nil), j), false)
	if got := istioWaypointServiceDefaultRetries(obj("amb", "no-vs", nil, nil), joinOf(map[string][]row{"Namespace": nss})); got != nil {
		t.Errorf("VirtualServices unread: %#v", got)
	}
}

func TestIstioHostChecks(t *testing.T) {
	ses := []row{
		obj("a", "shared", nil, map[string]any{"hosts": []any{"api.example.com"}}),
		obj("b", "shared", nil, map[string]any{"hosts": []any{"api.example.com"}}),
		obj("prod", "own", nil, map[string]any{"hosts": []any{"ratings.prod.svc.cluster.local"}}),
		obj("shop", "redeclare", nil, map[string]any{"hosts": []any{"ratings.prod.svc.cluster.local"}}),
		obj("shop", "ghost", nil, map[string]any{"hosts": []any{"ghost.prod.svc"}}),
	}
	svcs := []row{obj("prod", "ratings", nil, nil)}
	j := joinOf(map[string][]row{"ServiceEntry": ses, "Service": svcs, "Sidecar": {}})
	judged(t, "redeclare", istioServiceEntryRedeclaresService(ses[3], j), true)
	judged(t, "ghost", istioServiceEntryRedeclaresService(ses[4], j), false)
	judged(t, "1.30 a/shared", istioHostInSeveralNamespaces(ses[0], j), true)
	judged(t, "1.30 prod/own shares with shop's SE", istioHostInSeveralNamespaces(ses[2], j), true)
	judged(t, "1.24 no Sidecar", istioDuplicateHostWithSidecar(ses[2], j), false)
	withSidecar := joinOf(map[string][]row{"ServiceEntry": {ses[2]}, "Service": svcs, "Sidecar": {obj("shop", "default", nil, nil)}})
	judged(t, "1.24 same-namespace Service with a Sidecar", istioDuplicateHostWithSidecar(ses[2], withSidecar), true)
	judged(t, "1.30 same-namespace Service only", istioHostInSeveralNamespaces(ses[2], withSidecar), false)
	if got := istioServiceEntryRedeclaresService(ses[3], joinOf(map[string][]row{})); got != nil {
		t.Errorf("Services unread: %#v", got)
	}
}

func TestIstioWildcardPrecedence(t *testing.T) {
	old := vsRow("web", "wild-old", "2026-01-01T00:00:00Z", map[string]any{"hosts": []any{"*.example.com"}})
	newer := vsRow("web", "api-new", "2026-02-01T00:00:00Z", map[string]any{"hosts": []any{"api.example.com"}})
	gw := vsRow("web", "wild-gw", "2026-01-01T00:00:00Z", map[string]any{"hosts": []any{"*.example.com"}, "gateways": []any{"ingress"}})
	wildNew := vsRow("web", "wild-new", "2026-03-01T00:00:00Z", map[string]any{"hosts": []any{"*.example.com"}})
	j := joinOf(map[string][]row{"VirtualService": {old, newer, gw, wildNew}})
	got := istioOlderWildcardVirtualService(old, j)
	judged(t, "older wildcard", got, true)
	if len(got) > 0 && !strings.Contains(got[0], "web/api-new wins for api.example.com") {
		t.Errorf("evidence: %v", got)
	}
	judged(t, "different gateway", istioOlderWildcardVirtualService(gw, j), false)
	judged(t, "newer wildcard", istioOlderWildcardVirtualService(wildNew, j), false)
	noTime := joinOf(map[string][]row{"VirtualService": {obj("web", "wild", nil, map[string]any{"hosts": []any{"*.example.com"}}), newer}})
	if got := istioOlderWildcardVirtualService(obj("web", "wild", nil, map[string]any{"hosts": []any{"*.example.com"}}), noTime); got != nil {
		t.Errorf("no creation time: %#v, want unjudged", got)
	}
}

func pa(ns, name string, sel map[string]any, mode string, ports map[string]any) row {
	spec := map[string]any{"selector": sel}
	if mode != "" {
		spec["mtls"] = map[string]any{"mode": mode}
	}
	if ports != nil {
		spec["portLevelMtls"] = ports
	}
	return obj(ns, name, nil, spec)
}

func TestIstioPortLevelStrict(t *testing.T) {
	strictPort := map[string]any{"8080": map[string]any{"mode": "STRICT"}}
	root := pa("istio-system", "default", map[string]any{}, "STRICT", nil)
	subject := pa("app", "p", map[string]any{"app": "x"}, "PERMISSIVE", strictPort)
	unset := pa("app", "u", map[string]any{"app": "y"}, "", strictPort)
	j := joinOf(map[string][]row{"PeerAuthentication": {root, subject, unset}, "ConfigMap": {}})
	judged(t, "permissive + STRICT port under mesh STRICT", istioPortStrictUnderMeshStrict(subject, j), true)
	judged(t, "mode unset: unchanged", istioPortStrictUnderMeshStrict(unset, j), false)
	nsWide := joinOf(map[string][]row{"PeerAuthentication": {root, subject, pa("app", "ns", map[string]any{}, "PERMISSIVE", nil)}, "ConfigMap": {}})
	judged(t, "namespace-wide mode decides", istioPortStrictUnderMeshStrict(subject, nsWide), false)
	moved := joinOf(map[string][]row{"PeerAuthentication": {root, subject},
		"ConfigMap": {obj("istio-system", "istio", nil, map[string]any{"istioMesh": map[string]any{"rootNamespace": "mesh-root"}})}})
	judged(t, "root namespace from meshConfig", istioPortStrictUnderMeshStrict(subject, moved), false)
}

func TestObjectChecksAreRegisteredAndTheirJoinsWanted(t *testing.T) {
	for id := range objectChecks {
		if !catalog.CodedCheckIDs[id] {
			t.Errorf("%s missing from catalog.CodedCheckIDs", id)
		}
		if _, dup := codedChecks[id]; dup {
			t.Errorf("%s is in both registries", id)
		}
	}
	r := sourced("istio", "waypoint-inbound-default-retries", "1.30", catalog.Detection{Kind: catalog.DetectCodedCheck,
		ObjectKind: "Service", Target: "istio-waypoint-service-default-retries"})
	hops := Hops{"istio": addons.Hop{AddonID: "istio", InstalledVersion: "1.29.9", RequiredVersion: "1.30", Reason: addons.HopK8sSupport}}
	w := Wants(cat(r), "1.35", "1.36", hops)
	for _, kind := range []string{"Service", "Namespace", "VirtualService"} {
		if _, ok := w[kind]; !ok {
			t.Errorf("Wants must request joined kind %s: %v", kind, w)
		}
	}
	in := inv()
	in.CRs["Namespace"] = []inventory.CustomResource{{Kind: "Namespace", Name: "amb", Labels: map[string]string{"istio.io/use-waypoint": "wp"}}}
	in.CRs["Service"] = []inventory.CustomResource{{Kind: "Service", Namespace: "amb", Name: "no-vs"}, {Kind: "Service", Namespace: "amb", Name: "set"}}
	in.CRs["VirtualService"] = []inventory.CustomResource{{Kind: "VirtualService", Namespace: "amb", Name: "vs",
		Spec: map[string]any{"hosts": []any{"set"}, "http": []any{map[string]any{"retries": map[string]any{}}}}}}
	findings, _ := Analyze(in, nil, "1.35", "1.36", cat(r), hops)
	f := byRule(findings, "rtz-istio-1.30-waypoint-inbound-default-retries")
	if f == nil || len(f.AffectedResources) != 1 || f.AffectedResources[0] != "amb/no-vs" {
		t.Fatalf("want amb/no-vs named: %+v", f)
	}
	delete(in.CRs, "VirtualService")
	findings, _ = Analyze(in, nil, "1.35", "1.36", cat(r), hops)
	if f := byRule(findings, "rtz-istio-1.30-waypoint-inbound-default-retries"); f != nil && len(f.AffectedResources) > 0 {
		t.Fatalf("VirtualServices not collected must decline, never name: %+v", f)
	}
}
