package generated

import (
	"strings"
	"testing"
)

func gwRow(ns, name, controller, class string, extra map[string]any, listeners ...any) row {
	spec := map[string]any{"projection": int64(1), "gatewayClassName": class, "addressTypes": []any{}, "listeners": listeners}
	if controller != "" {
		spec["controllerName"] = controller
	}
	for k, v := range extra {
		spec[k] = v
	}
	return obj(ns, name, nil, spec)
}

func istiodRow(env map[string]any) row {
	c := map[string]any{"name": "discovery"}
	if env != nil {
		c["istioEnv"] = env
	}
	return obj("istio-system", "istiod", nil, map[string]any{"containers": []any{c}})
}

func TestIstioWaypointAttachment(t *testing.T) {
	hbone := map[string]any{"name": "mesh", "port": int64(15008), "protocol": "HBONE"}
	amb := gwRow("amb", "waypoint", meshController, "istio-waypoint", nil, hbone)
	shared := gwRow("infra", "shared", meshController, "istio-waypoint", nil, hbone)
	shared.labels = map[string]string{"istio.io/waypoint-for": "workload"}
	podOnly := gwRow("infra", "pod-only", meshController, "istio-waypoint", nil, hbone)
	workloadSvc := gwRow("infra", "workload-svc", meshController, "istio-waypoint", nil, hbone)
	workloadSvc.labels = map[string]string{"istio.io/waypoint-for": "workload"}
	legacy := gwRow("legacy", "legacy-wp", meshController, "istio-waypoint", map[string]any{"forServiceAccountAnnotation": "reviews"}, hbone)
	other := gwRow("other", "waypoint", meshController, "istio-waypoint", nil, hbone)
	ingress := gwRow("infra", "ingress", istioGatewayCtrl, "istio", nil)
	j := joinOf(map[string][]row{
		"Namespace":     {obj("", "amb", map[string]string{"istio.io/use-waypoint": "waypoint"}, nil)},
		"Service":       {obj("infra", "api", map[string]string{"istio.io/use-waypoint": "workload-svc"}, nil)},
		"ServiceEntry":  {},
		"WorkloadEntry": {},
		"Pod": {obj("app", "web-0", map[string]string{"istio.io/use-waypoint": "shared", "istio.io/use-waypoint-namespace": "infra"}, nil),
			obj("infra", "web-1", map[string]string{"istio.io/use-waypoint": "pod-only"}, nil)},
	})
	judged(t, "namespace label", istioWaypointWithoutUseWaypointLabel(amb, j), false)
	judged(t, "cross-namespace pod on a workload waypoint", istioWaypointWithoutUseWaypointLabel(shared, j), false)
	judged(t, "pod label on a service waypoint", istioWaypointWithoutUseWaypointLabel(podOnly, j), true)
	judged(t, "service label on a workload waypoint", istioWaypointWithoutUseWaypointLabel(workloadSvc, j), true)
	typo := gwRow("infra", "typo", meshController, "istio-waypoint", nil, hbone)
	typo.labels = map[string]string{"istio.io/waypoint-for": "Workload"}
	judged(t, "unrecognised waypoint-for", istioWaypointWithoutUseWaypointLabel(typo, j), true)
	off := gwRow("infra", "off", meshController, "istio-waypoint", nil, hbone)
	off.labels = map[string]string{"istio.io/waypoint-for": "none"}
	judged(t, "waypoint-for none", istioWaypointWithoutUseWaypointLabel(off, j), false)
	seOnly := joinOf(map[string][]row{"Namespace": {}, "Service": {}, "WorkloadEntry": {}, "Pod": {},
		"ServiceEntry": {obj("infra", "ext", map[string]string{"istio.io/use-waypoint": "workload-svc"}, nil)}})
	judged(t, "ServiceEntry label on a workload waypoint", istioWaypointWithoutUseWaypointLabel(workloadSvc, seOnly), true)
	judged(t, "same name, other namespace", istioWaypointWithoutUseWaypointLabel(other, j), true)
	judged(t, "not a waypoint", istioWaypointWithoutUseWaypointLabel(ingress, j), false)
	got := istioWaypointWithoutUseWaypointLabel(legacy, j)
	if len(got) != 1 || !strings.Contains(got[0], "istio.io/for-service-account=reviews") {
		t.Errorf("legacy: %#v", got)
	}
	if got := istioWaypointWithoutUseWaypointLabel(obj("legacy", "x", nil, map[string]any{}), j); got != nil {
		t.Errorf("an older agent's row must decline: %#v", got)
	}
	if got := istioWaypointWithoutUseWaypointLabel(workloadSvc, joinOf(map[string][]row{"Namespace": {}, "Service": {}, "ServiceEntry": {}, "WorkloadEntry": {}})); got != nil {
		t.Errorf("Pods unread must decline for a workload waypoint: %#v", got)
	}
}

func TestIstioGatewayPodsServiceAccount(t *testing.T) {
	certs := map[string]any{"name": "https", "port": int64(443), "protocol": "HTTPS", "certificateRefCount": int64(1)}
	plain := map[string]any{"name": "http", "port": int64(80), "protocol": "HTTP"}
	pod := func(ns, gw, sa string) row {
		return obj(ns, gw+"-pod", map[string]string{"gateway.networking.k8s.io/gateway-name": gw}, map[string]any{"serviceAccountName": sa})
	}
	j := joinOf(map[string][]row{"Pod": {pod("infra", "public", "custom-sa"), pod("infra", "ok", "ok-istio"), pod("infra", "annotated", "shared-sa"),
		pod("infra", "manual", "x"), pod("infra", "nocert", "x"), pod("elsewhere", "ok", "wrong")}})
	got := istioGatewayPodsUnexpectedSA(gwRow("infra", "public", istioGatewayCtrl, "istio", nil, certs), j)
	if len(got) != 1 || !strings.Contains(got[0], "custom-sa") || !strings.Contains(got[0], "only to public-istio") {
		t.Errorf("public: %#v", got)
	}
	judged(t, "expected account", istioGatewayPodsUnexpectedSA(gwRow("infra", "ok", istioGatewayCtrl, "istio", nil, certs), j), false)
	judged(t, "annotated account", istioGatewayPodsUnexpectedSA(gwRow("infra", "annotated", istioGatewayCtrl, "istio",
		map[string]any{"serviceAccountAnnotation": "shared-sa"}, certs), j), false)
	judged(t, "manual hostname gateway", istioGatewayPodsUnexpectedSA(gwRow("infra", "manual", istioGatewayCtrl, "istio",
		map[string]any{"addressTypes": []any{"Hostname"}}, certs), j), false)
	judged(t, "no certificates", istioGatewayPodsUnexpectedSA(gwRow("infra", "nocert", istioGatewayCtrl, "istio", nil, plain), j), false)
	judged(t, "two addresses is manual", istioGatewayPodsUnexpectedSA(gwRow("infra", "public", istioGatewayCtrl, "istio",
		map[string]any{"addressTypes": []any{"IPAddress", "IPAddress"}}, certs), j), false)
	judged(t, "one IPAddress is managed", istioGatewayPodsUnexpectedSA(gwRow("infra", "public", istioGatewayCtrl, "istio",
		map[string]any{"addressTypes": []any{"IPAddress"}}, certs), j), true)
	if got := istioGatewayPodsUnexpectedSA(gwRow("infra", "scaled", istioGatewayCtrl, "istio", nil, certs), j); got != nil {
		t.Errorf("no running pod must decline: %#v", got)
	}
}

func lsRow(ns, name, created, parentNs, parentName string, listeners ...any) row {
	r := obj(ns, name, nil, map[string]any{"projection": int64(1),
		"parentRef": map[string]any{"name": parentName, "namespace": parentNs}, "listeners": listeners})
	r.createdAt = created
	return r
}

func TestIstioListenerSetConflicts(t *testing.T) {
	l := func(name string, port int64, proto, host string) map[string]any {
		m := map[string]any{"name": name, "protocol": proto}
		if port != 0 {
			m["port"] = port
		}
		if host != "" {
			m["hostname"] = host
		}
		return m
	}
	parentListeners := []any{l("http", 80, "HTTP", ""), l("https", 443, "HTTPS", "a.example.com")}
	gws := []row{
		gwRow("infra", "public", istioGatewayCtrl, "istio", map[string]any{"allowedListenersFrom": "All"}, parentListeners...),
		gwRow("infra", "closed", istioGatewayCtrl, "istio", map[string]any{"allowedListenersFrom": "unset"}, parentListeners...),
	}
	old := lsRow("app", "old", "2026-01-01T00:00:00Z", "infra", "public", l("x", 443, "HTTPS", "b.example.com"), l("y", 0, "HTTP", "shop.example.com"))
	newer := lsRow("app", "new", "2026-02-01T00:00:00Z", "infra", "public", l("z", 443, "HTTPS", "b.example.com"), l("w", 80, "TCP", ""))
	closed := lsRow("app", "closed", "2026-02-01T00:00:00Z", "infra", "closed", l("z", 443, "HTTPS", "b.example.com"))
	j := joinOf(map[string][]row{"GatewayAPIGateway": gws, "ListenerSet": {old, newer, closed}})
	judged(t, "older set", istioListenerSetConflict(old, j), false)
	judged(t, "parent does not admit", istioListenerSetConflict(closed, j), false)
	got := istioListenerSetConflict(newer, j)
	if len(got) != 2 || !strings.Contains(strings.Join(got, "|"), "ListenerSet app/old listener x (HostnameConflict)") ||
		!strings.Contains(strings.Join(got, "|"), "Gateway infra/public listener http (ProtocolConflict)") {
		t.Errorf("new: %#v", got)
	}
	sel := []row{gwRow("infra", "public", istioGatewayCtrl, "istio", map[string]any{"allowedListenersFrom": "Selector"}, parentListeners...)}
	if got := istioListenerSetConflict(newer, joinOf(map[string][]row{"GatewayAPIGateway": sel, "ListenerSet": {newer}})); got != nil {
		t.Errorf("a namespace selector must decline: %#v", got)
	}
}

func drRow(ns, name, created, host string, exportTo []any, selector map[string]any) row {
	spec := map[string]any{"host": host, "exportTo": exportTo}
	if selector != nil {
		spec["workloadSelectorSet"] = true
		spec["workloadSelectorLabels"] = selector
	}
	r := obj(ns, name, nil, spec)
	r.createdAt = created
	return r
}

func TestIstioDestinationRuleExportToMerge(t *testing.T) {
	drs := []row{
		drRow("shop", "dr-a", "2026-01-01T00:00:00Z", "reviews", []any{}, nil),
		drRow("shop", "dr-b", "2026-02-01T00:00:00Z", "reviews.shop.svc.cluster.local", []any{"."}, nil),
		drRow("shop", "dr-c", "2026-01-01T00:00:00Z", "ratings", []any{"*"}, nil),
		drRow("shop", "dr-d", "2026-02-01T00:00:00Z", "ratings", []any{"*", "shop"}, nil),
		drRow("shop", "dr-e", "2026-01-01T00:00:00Z", "details", []any{"."}, map[string]any{"app": "details"}),
		drRow("shop", "dr-f", "2026-02-01T00:00:00Z", "details", []any{"."}, map[string]any{"app": "other"}),
		drRow("other", "dr-g", "2026-01-01T00:00:00Z", "reviews.shop.svc.cluster.local", []any{"*"}, nil),
	}
	j := joinOf(map[string][]row{"DestinationRule": drs})
	for i, want := range []bool{true, true, false, false, false, false, false} {
		judged(t, drs[i].ref, istioDestinationRuleExportToNoMerge(drs[i], j), want)
	}
	optOut := joinOf(map[string][]row{"DestinationRule": drs, "Deployment": {istiodRow(map[string]any{"ENABLE_ENHANCED_DESTINATIONRULE_MERGE": "false"})}})
	judged(t, "opted out", istioDestinationRuleExportToNoMerge(drs[0], optOut), false)
	unset := joinOf(map[string][]row{"DestinationRule": drs, "Deployment": {istiodRow(map[string]any{"ENABLE_ENHANCED_DESTINATIONRULE_MERGE": "unset"})}})
	judged(t, "default", istioDestinationRuleExportToNoMerge(drs[0], unset), true)
	if got := istioDestinationRuleExportToNoMerge(obj("shop", "x", nil, map[string]any{"host": "reviews"}), j); got != nil {
		t.Errorf("an older agent's row must decline: %#v", got)
	}
}

func TestIstioOptOutSwitches(t *testing.T) {
	ses := []row{seRow("a", "se-a", "2026-02-01T00:00:00Z", "api.example.com"), seRow("b", "se-b", "2026-01-01T00:00:00Z", "api.example.com")}
	with := func(env map[string]any) joinedRows {
		return joinOf(map[string][]row{"ServiceEntry": ses, "Service": {}, "Deployment": {istiodRow(env)}})
	}
	judged(t, "1.24 default", istioDuplicateHostAcrossNamespaces(ses[0], with(map[string]any{"PILOT_UNIFIED_SIDECAR_SCOPE": "unset"})), true)
	judged(t, "1.24 opted out", istioDuplicateHostAcrossNamespaces(ses[0], with(map[string]any{"PILOT_UNIFIED_SIDECAR_SCOPE": "0"})), false)
	judged(t, "1.30 opted out", istioHostInSeveralNamespaces(ses[0], with(map[string]any{"PILOT_SIDECAR_PICK_BEST_SERVICE_NAMESPACE": "False"})), false)
	judged(t, "1.30 older agent", istioHostInSeveralNamespaces(ses[0], with(nil)), true)
	tls := map[string]any{"name": "tls", "port": int64(443), "protocol": "TLS", "hostname": "*.example.com", "allowedFrom": "All"}
	route := obj("app", "r", nil, istioParent(tls))
	alpha := joinOf(map[string][]row{"Deployment": {istiodRow(map[string]any{"PILOT_ENABLE_ALPHA_GATEWAY_API": "true"})}})
	judged(t, "1.30 alpha flag already on", istioTLSRouteTLSListener(route, alpha), false)
	twoRevisions := joinOf(map[string][]row{"Deployment": {istiodRow(map[string]any{"PILOT_ENABLE_ALPHA_GATEWAY_API": "true"}),
		obj("istio-system", "istiod-canary", nil, map[string]any{"containers": []any{map[string]any{"istioEnv": map[string]any{"PILOT_ENABLE_ALPHA_GATEWAY_API": "unset"}}}})}})
	judged(t, "one revision without the flag", istioTLSRouteTLSListener(route, twoRevisions), true)
}
