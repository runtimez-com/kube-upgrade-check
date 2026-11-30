package generated

import (
	"regexp"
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
		out := []row{}
		for _, r := range rows {
			if (j.nameRegex == "" || regexp.MustCompile(j.nameRegex).MatchString(r.name)) && (j.namespace == "" || r.namespace == j.namespace) {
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
	return map[string]any{"parentsRead": true, "parents": []any{map[string]any{"namespace": "app", "name": "g", "resolved": true,
		"controllerName": "istio.io/gateway-controller", "listeners": listeners}}, "statusParents": []any{}}
}

func TestIstioRouteChecks(t *testing.T) {
	tls := map[string]any{"name": "tls", "port": int64(443), "protocol": "TLS", "hostname": "*.example.com", "allowedFrom": "All"}
	route := func(hosts ...any) row {
		s := istioParent(tls)
		s["hostnames"] = hosts
		return obj("app", "r", nil, s)
	}
	judged(t, "broad", istioTLSRouteNarrowerListener(route("*.com"), nil), true)
	judged(t, "no hostnames is *", istioTLSRouteNarrowerListener(route(), nil), true)
	judged(t, "exact", istioTLSRouteNarrowerListener(route("*.example.com"), nil), false)
	judged(t, "tls listener", istioTLSRouteTLSListener(route("*.example.com"), nil), true)
	same := map[string]any{"name": "tls", "port": int64(443), "protocol": "TLS", "hostname": "*.example.com", "allowedFrom": "Same"}
	s := istioParent(same)
	s["parents"].([]any)[0].(map[string]any)["namespace"] = "gw"
	s["hostnames"] = []any{"*.com"}
	judged(t, "listener admits only its own namespace", istioTLSRouteNarrowerListener(obj("app", "r", nil, s), nil), false)
	statusOnly := map[string]any{"parentsRead": true, "parents": []any{map[string]any{"namespace": "infra", "name": "g"}},
		"hostnames": []any{"*.com"}, "statusParents": []any{map[string]any{"controllerName": "istio.io/gateway-controller"}}}
	if got := istioTLSRouteNarrowerListener(obj("app", "r", nil, statusOnly), nil); got != nil {
		t.Errorf("status without the Gateway's listeners: %#v, want unjudged", got)
	}
	// the CLI's own route projection carries no resolved parents: the route rules decline, never clear
	if got := istioTLSRouteNarrowerListener(obj("app", "r", nil, map[string]any{"hostnames": []any{}, "statusParents": []any{}}), nil); got != nil {
		t.Errorf("no parents projected: %#v, want unjudged", got)
	}
	if got := istioHTTPRouteCors(obj("app", "r", nil, map[string]any{"statusParents": []any{}}), nil); got != nil {
		t.Errorf("no rules projected: %#v, want unjudged", got)
	}
	cors := istioParent()
	cors["rules"] = []any{map[string]any{"filters": []any{map[string]any{"type": "CORS"}}}}
	judged(t, "cors", istioHTTPRouteCors(obj("app", "r", nil, cors), nil), true)
	gamma := map[string]any{"parentsRead": true, "parentRefs": []any{map[string]any{"kind": "Service", "name": "api"}},
		"rules": cors["rules"], "statusParents": []any{}}
	if got := istioHTTPRouteCors(obj("app", "r", nil, gamma), nil); got != nil {
		t.Errorf("unreported mesh route: %#v, want unjudged", got)
	}
}

func TestIstioWorkloadEntryAndCni(t *testing.T) {
	we := obj("vm", "auto", nil, map[string]any{})
	we.annKeys = []string{"istio.io/autoRegistrationGroup"}
	judged(t, "auto", istioAutoRegisteredNoTunnel(we, nil), true)
	we.labels = map[string]string{"networking.istio.io/tunnel": "http"}
	judged(t, "tunnel", istioAutoRegisteredNoTunnel(we, nil), false)

	amb := map[string]string{"istio.io/dataplane-mode": "ambient"}
	cm := obj("istio-system", "istio-cni-config", nil, map[string]any{"istioCni": map[string]any{"excludeNamespaces": []any{"amb-x", "pods-x"}}})
	pod := obj("pods-x", "web-0", amb, nil)
	j := joinOf(map[string][]row{"ConfigMap": {cm}, "Pod": {pod}})
	judged(t, "excluded ambient", istioCniExcludedAmbientNamespace(obj("", "amb-x", amb, nil), j), true)
	judged(t, "excluded with ambient pods", istioCniExcludedAmbientNamespace(obj("", "pods-x", nil, nil), j), true)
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

func vsSpec(hosts []any, gateways []any, http bool) map[string]any {
	s := map[string]any{"hosts": hosts}
	if gateways != nil {
		s["gateways"] = gateways
	}
	if http {
		s["http"] = []any{map[string]any{}}
	}
	return s
}

func TestIstioWaypointChecks(t *testing.T) {
	nss := []row{obj("", "amb", map[string]string{"istio.io/use-waypoint": "wp", "istio.io/use-waypoint-namespace": "wpns"}, nil)}
	vss := []row{
		obj("amb", "a", nil, vsSpec([]any{"routed"}, nil, true)),
		obj("wpns", "b", nil, vsSpec([]any{"routed.amb.svc.cluster.local"}, nil, true)),
		obj("other", "far", nil, vsSpec([]any{"far.amb.svc.cluster.local"}, nil, true)),
		obj("amb", "tcp", nil, vsSpec([]any{"tcp"}, nil, false)),
		obj("amb", "ingress", nil, vsSpec([]any{"ingress-only"}, []any{"rtz-ingress"}, true)),
		obj("amb", "wild", nil, vsSpec([]any{"*.amb.svc.cluster.local"}, []any{"mesh"}, true)),
	}
	j := joinOf(map[string][]row{"Namespace": nss, "VirtualService": vss, "HTTPRoute": {
		obj("amb", "to-gamma", nil, map[string]any{"parentRefs": []any{map[string]any{"kind": "Service", "name": "gamma"}}})}})
	noWild := joinOf(map[string][]row{"Namespace": nss, "VirtualService": vss[:5], "HTTPRoute": {
		obj("amb", "to-gamma", nil, map[string]any{"parentRefs": []any{map[string]any{"kind": "Service", "name": "gamma"}}})}})
	judged(t, "routed by a VirtualService", istioWaypointServiceDefaultRetries(obj("amb", "routed", nil, nil), noWild), false)
	judged(t, "VirtualService in a third namespace", istioWaypointServiceDefaultRetries(obj("amb", "far", nil, nil), noWild), true)
	judged(t, "tcp-only VirtualService", istioWaypointServiceDefaultRetries(obj("amb", "tcp", nil, nil), noWild), true)
	judged(t, "gateway-only VirtualService", istioWaypointServiceDefaultRetries(obj("amb", "ingress-only", nil, nil), noWild), true)
	judged(t, "HTTPRoute parent", istioWaypointServiceDefaultRetries(obj("amb", "gamma", nil, nil), noWild), false)
	consumer := joinOf(map[string][]row{"Namespace": nss, "VirtualService": vss[:5], "HTTPRoute": {
		obj("consumer", "override", nil, map[string]any{"parentRefs": []any{map[string]any{"kind": "Service", "name": "gamma", "namespace": "amb"}}})}})
	judged(t, "HTTPRoute in a consumer namespace never reaches the waypoint", istioWaypointServiceDefaultRetries(obj("amb", "gamma", nil, nil), consumer), true)
	judged(t, "wildcard VirtualService routes it", istioWaypointServiceDefaultRetries(obj("amb", "far", nil, nil), j), false)
	judged(t, "opted out", istioWaypointServiceDefaultRetries(obj("amb", "x", map[string]string{"istio.io/use-waypoint": "none"}, nil), j), false)
	judged(t, "two VS (Service + waypoint namespace)", istioWaypointServiceSeveralVS(obj("amb", "routed", nil, nil), noWild), true)
	judged(t, "one VS", istioWaypointServiceSeveralVS(obj("amb", "far", nil, nil), noWild), false)
	if got := istioWaypointServiceSeveralVS(obj("amb", "routed", nil, nil), joinOf(map[string][]row{"Namespace": nss})); got != nil {
		t.Errorf("VirtualServices unread: %#v", got)
	}
}

func seRow(ns, name, created string, hosts ...any) row {
	r := obj(ns, name, nil, map[string]any{"hosts": hosts})
	r.createdAt = created
	return r
}

func TestIstioHostChecks(t *testing.T) {
	ses := []row{
		seRow("a", "shared", "2026-02-01T00:00:00Z", "api.example.com"),
		seRow("b", "shared", "2026-01-01T00:00:00Z", "api.example.com"),
		seRow("c", "same-pick", "2026-01-01T00:00:00Z", "x.example.com"),
		seRow("d", "same-pick", "2026-02-01T00:00:00Z", "x.example.com"),
		seRow("aaa", "override", "2026-01-01T00:00:00Z", "web.zoo.svc.cluster.local"),
		seRow("prod", "same-ns", "2026-01-01T00:00:00Z", "ratings.prod.svc.cluster.local"),
		seRow("shop", "ghost", "", "ghost.prod.svc.cluster.local"),
		seRow("shop", "bare", "", "ratings.prod.svc"),
	}
	svcs := []row{obj("zoo", "web", nil, nil), obj("prod", "ratings", nil, nil)}
	j := joinOf(map[string][]row{"ServiceEntry": ses, "Service": svcs})
	judged(t, "redeclare", istioServiceEntryRedeclaresService(ses[4], j), true)
	judged(t, "ghost", istioServiceEntryRedeclaresService(ses[6], j), false)
	judged(t, "bare .svc is not a Service hostname", istioServiceEntryRedeclaresService(ses[7], j), false)
	judged(t, "1.30 oldest b over alphabetical a", istioHostInSeveralNamespaces(ses[0], j), true)
	judged(t, "1.30 same pick", istioHostInSeveralNamespaces(ses[2], j), false)
	judged(t, "1.30 Service zoo over alphabetical aaa", istioHostInSeveralNamespaces(ses[4], j), true)
	judged(t, "1.24 shared elsewhere", istioDuplicateHostAcrossNamespaces(ses[2], j), true)
	judged(t, "1.24 same-namespace Service only", istioDuplicateHostAcrossNamespaces(ses[5], j), false)
	if got := istioServiceEntryRedeclaresService(ses[4], joinOf(map[string][]row{})); got != nil {
		t.Errorf("Services unread: %#v", got)
	}
}

func TestIstioWildcardPrecedence(t *testing.T) {
	old := vsRow("web", "wild-old", "2026-01-01T00:00:00Z", map[string]any{"hosts": []any{"*.example.com"}})
	newer := vsRow("web", "api-new", "2026-02-01T00:00:00Z", map[string]any{"hosts": []any{"api.example.com"}})
	notRegistry := vsRow("web", "blog", "2026-02-01T00:00:00Z", map[string]any{"hosts": []any{"blog.example.com"}})
	svcWild := vsRow("web", "svc-wild", "2026-01-01T00:00:00Z", map[string]any{"hosts": []any{"*.web.svc.cluster.local"}})
	short := vsRow("web", "cart", "2026-02-01T00:00:00Z", map[string]any{"hosts": []any{"cart"}})
	gw := vsRow("web", "wild-gw", "2026-01-01T00:00:00Z", map[string]any{"hosts": []any{"*.example.com"}, "gateways": []any{"ingress"}})
	j := joinOf(map[string][]row{"VirtualService": {old, newer, notRegistry, svcWild, short, gw},
		"Service": {obj("web", "cart", nil, nil)}, "ServiceEntry": {seRow("web", "api", "", "api.example.com")}})
	got := istioOlderWildcardVirtualService(old, j)
	judged(t, "older wildcard", got, true)
	if len(got) != 1 || !strings.Contains(got[0], "web/api-new wins for api.example.com") {
		t.Errorf("evidence (a non-registry host must not count): %v", got)
	}
	judged(t, "short name resolves", istioOlderWildcardVirtualService(svcWild, j), true)
	judged(t, "gateway-bound", istioOlderWildcardVirtualService(gw, j), false)
	noTime := joinOf(map[string][]row{"VirtualService": {obj("web", "wild", nil, map[string]any{"hosts": []any{"*.example.com"}}), newer},
		"Service": {}, "ServiceEntry": {seRow("web", "api", "", "api.example.com")}})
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
	broken := joinOf(map[string][]row{"PeerAuthentication": {root, subject},
		"ConfigMap": {obj("istio-system", "istio", nil, map[string]any{"istioMesh": map[string]any{"parseError": true}})}})
	if got := istioPortStrictUnderMeshStrict(subject, broken); got != nil {
		t.Errorf("mesh parse error: %#v, want unjudged", got)
	}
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
