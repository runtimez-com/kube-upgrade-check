package inventory

import (
	"context"
	"regexp"

	"k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/runtimez-com/kube-upgrade-check/internal/cluster"
)

// Istio rules phase 4b, the agent's 0.4.181 additions: Gateway API Gateways under their own kind name (the Istio
// rules read "Gateway" as networking.istio.io's), ListenerSets, DestinationRule exportTo and selector labels. Names,
// enums and counts only — never a Secret name, an address or an annotation other than the two gated ones.

// GatewayAPIGatewayKind is the kind a gateway.networking.k8s.io Gateway is recorded under.
const GatewayAPIGatewayKind = "GatewayAPIGateway"

const gatewayAPIGroup = "gateway.networking.k8s.io"

// aliasedKinds are kinds recorded under a name other than the one the API server serves them as.
var aliasedKinds = map[string]schema.GroupResource{
	GatewayAPIGatewayKind: {Group: gatewayAPIGroup, Resource: "gateways"},
}

// k8sName is a Kubernetes object name (DNS-1123 subdomain): the only shape a gated annotation is recorded in.
var k8sName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)

const maxGatewayListeners = 64
const maxGatewayList = 32

// aliasGVR resolves an aliased kind to the group-version the API server serves it at; ok is false when none is.
func aliasGVR(c *cluster.Client, kind string) (schema.GroupVersionResource, bool) {
	gr, ok := aliasedKinds[kind]
	if !ok || c.Discovery == nil {
		return schema.GroupVersionResource{}, false
	}
	for _, version := range []string{"v1", "v1beta1"} {
		gvr := gr.WithVersion(version)
		list, err := c.Discovery.ServerResourcesForGroupVersion(gvr.GroupVersion().String())
		if err != nil || list == nil {
			continue
		}
		for _, r := range list.APIResources {
			if r.Name == gr.Resource {
				return gvr, true
			}
		}
	}
	return schema.GroupVersionResource{}, false
}

// fillGatewayControllers sets each Gateway's controllerName from its GatewayClass, as the agent does. A failed class
// list leaves the Gateways unread: a waypoint or Istio gateway cannot be told without its controller.
func fillGatewayControllers(ctx context.Context, c *cluster.Client, inv *Inventory) {
	rows, ok := inv.CRs[GatewayAPIGatewayKind]
	if !ok || len(rows) == 0 {
		return
	}
	gvr, served := gatewayClassGVR(c)
	if !served {
		return
	}
	controllers := map[string]string{}
	err := eachPage(ctx, func(opts v1.ListOptions) (string, error) {
		list, err := c.Dynamic.Resource(gvr).List(ctx, opts)
		if err != nil {
			return "", err
		}
		for _, item := range list.Items {
			if ctrl, ok := mapAt(item.Object, "spec")["controllerName"].(string); ok {
				controllers[item.GetName()] = ctrl
			}
		}
		return list.GetContinue(), nil
	})
	if err != nil {
		delete(inv.CRs, GatewayAPIGatewayKind)
		inv.CRUnread[GatewayAPIGatewayKind] = "the GatewayClasses could not be read: " + explain(err)
		return
	}
	for i := range rows {
		if rows[i].Spec == nil {
			continue
		}
		if ctrl, ok := controllers[asString(rows[i].Spec["gatewayClassName"])]; ok {
			rows[i].Spec["controllerName"] = ctrl
		}
	}
}

func gatewayClassGVR(c *cluster.Client) (schema.GroupVersionResource, bool) {
	if c.Discovery == nil {
		return schema.GroupVersionResource{}, false
	}
	for _, version := range []string{"v1", "v1beta1"} {
		gvr := schema.GroupVersionResource{Group: gatewayAPIGroup, Version: version, Resource: "gatewayclasses"}
		list, err := c.Discovery.ServerResourcesForGroupVersion(gvr.GroupVersion().String())
		if err != nil || list == nil {
			continue
		}
		for _, r := range list.APIResources {
			if r.Name == "gatewayclasses" {
				return gvr, true
			}
		}
	}
	return schema.GroupVersionResource{}, false
}

func asString(v any) string { s, _ := v.(string); return s }

// gatedName is an annotation value when it is an object name, "other" for another shape, "" when unset.
func gatedName(obj map[string]any, key string) string {
	v, ok := mapAt(obj, "metadata", "annotations")[key].(string)
	if !ok {
		return ""
	}
	if k8sName.MatchString(v) {
		return v
	}
	return "other"
}

// gatewayListener is a listener's {name, port, protocol, hostname} as both kinds record it.
func gatewayListener(l map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"name", "protocol", "hostname"} {
		if s, ok := l[k].(string); ok {
			out[k] = s
		}
	}
	if isNumber(l["port"]) {
		out["port"] = l["port"]
	}
	return out
}

// projectGatewayAPIGateway mirrors the agent's GatewayAPIGateway row (controllerName is filled after the list).
func projectGatewayAPIGateway(obj map[string]any, _ map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	ns := asString(mapAt(obj, "metadata")["namespace"])
	out := map[string]any{"projection": 1}
	if c, ok := spec["gatewayClassName"].(string); ok {
		out["gatewayClassName"] = c
	}
	types := []any{}
	addrs := listAt(spec, "addresses")
	if len(addrs) > maxGatewayList {
		out["addressesTruncated"] = true
		addrs = addrs[:maxGatewayList]
	}
	for _, a := range addrs {
		if am, ok := a.(map[string]any); ok {
			if t, ok := am["type"].(string); ok {
				types = append(types, t)
			} else {
				types = append(types, "IPAddress")
			}
		}
	}
	out["addressTypes"] = types
	if v := gatedName(obj, "gateway.istio.io/service-account"); v != "" {
		out["serviceAccountAnnotation"] = v
	}
	if v := gatedName(obj, "istio.io/for-service-account"); v != "" {
		out["forServiceAccountAnnotation"] = v
	}
	from := "unset"
	if f, ok := mapAt(spec, "allowedListeners", "namespaces")["from"].(string); ok {
		switch f {
		case "All", "Same", "Selector", "None":
			from = f
		default:
			from = "other"
		}
	}
	out["allowedListenersFrom"] = from
	raw := listAt(spec, "listeners")
	if len(raw) > maxGatewayListeners {
		out["listenersTruncated"] = true
		raw = raw[:maxGatewayListeners]
	}
	listeners := []any{}
	for _, l := range raw {
		lm, ok := l.(map[string]any)
		if !ok {
			continue
		}
		listener := gatewayListener(lm)
		allowed := "Same"
		if f, ok := mapAt(lm, "allowedRoutes", "namespaces")["from"].(string); ok {
			allowed = f
		}
		listener["allowedFrom"] = allowed
		if kinds := listAt(mapAt(lm, "allowedRoutes"), "kinds"); len(kinds) > 0 {
			names := []any{}
			for i, k := range kinds {
				if i >= maxGatewayList {
					break
				}
				if kind, ok := asMap(k)["kind"].(string); ok {
					names = append(names, kind)
				}
			}
			listener["kinds"] = names
		}
		if tls := mapAt(lm, "tls"); tls != nil {
			mode := "Terminate"
			if m, ok := tls["mode"].(string); ok {
				mode = m
			}
			listener["tlsMode"] = mode
			refs, cross := 0, 0
			for _, c := range listAt(tls, "certificateRefs") {
				cm, ok := c.(map[string]any)
				if !ok {
					continue
				}
				refs++
				if n, ok := cm["namespace"].(string); ok && n != "" && n != ns {
					cross++
				}
			}
			listener["certificateRefCount"] = refs
			listener["crossNamespaceCertificateRefCount"] = cross
		}
		listeners = append(listeners, listener)
	}
	out["listeners"] = listeners
	return out
}

// projectListenerSet mirrors the agent's ListenerSet row: parentRef and listener shape only.
func projectListenerSet(obj map[string]any, _ map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	out := map[string]any{"projection": 1}
	if pr := mapAt(spec, "parentRef"); pr != nil {
		ref := map[string]any{}
		for _, k := range []string{"group", "kind", "namespace", "name"} {
			if s, ok := pr[k].(string); ok {
				ref[k] = s
			}
		}
		out["parentRef"] = ref
	}
	raw := listAt(spec, "listeners")
	if len(raw) > maxGatewayListeners {
		out["listenersTruncated"] = true
		raw = raw[:maxGatewayListeners]
	}
	listeners := []any{}
	for _, l := range raw {
		if lm, ok := l.(map[string]any); ok {
			listeners = append(listeners, gatewayListener(lm))
		}
	}
	out["listeners"] = listeners
	return out
}

// destinationRuleExportTo adds the agent's exportTo[] (≤32, [] when unset) and the selector's matchLabels.
func destinationRuleExportTo(spec map[string]any, out map[string]any) {
	exportTo := []any{}
	raw := listAt(spec, "exportTo")
	for i, e := range raw {
		if i >= maxGatewayList {
			out["exportToTruncated"] = true
			break
		}
		if s, ok := e.(string); ok {
			exportTo = append(exportTo, s)
		}
	}
	out["exportTo"] = exportTo
	if ws, ok := spec["workloadSelector"].(map[string]any); ok {
		out["workloadSelectorSet"] = true
		labels := map[string]any{}
		for k, v := range mapAt(ws, "matchLabels") {
			if s, ok := v.(string); ok {
				labels[k] = s
			}
		}
		out["workloadSelectorLabels"] = labels
	}
}
