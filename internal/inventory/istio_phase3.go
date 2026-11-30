package inventory

import (
	"strings"
)

// Istio rules phase 3: counts read out of VirtualService / DestinationRule / EnvoyFilter config, and the
// WasmPlugin / IstioOperator / InferencePool kinds. Mirrors the Runtimez agent's projection (0.4.180): counts,
// tokens and key names only — a route, a patch value, a plugin config or a Helm value never leaves.

const (
	maxIstioWalkNodes   = 20000
	maxIstioWalkDepth   = 32
	istioAuthn          = "istio_authn"
	envoyLocalRateLimit = "envoy.filters.http.local_ratelimit"
)

// boundedCount counts the nodes of a user-supplied config tree that hit accepts: every map entry as (key, value),
// every list element or the root as (nil, value). A walk cut short by the node or depth budget returns what it
// counted, or -1 when that is 0, so "too big to read" never reads as "none".
func boundedCount(root any, hit func(key, value any) bool) int {
	budget := maxIstioWalkNodes
	var walk func(key, value any, depth int) int
	walk = func(key, value any, depth int) int {
		if budget < 0 {
			return 0
		}
		budget--
		if budget < 0 || depth > maxIstioWalkDepth {
			budget = -1
			return 0
		}
		n := 0
		if hit(key, value) {
			n = 1
		}
		switch v := value.(type) {
		case map[string]any:
			for _, k := range sortedMapKeys(v) {
				n += walk(k, v[k], depth+1)
				if budget < 0 {
					break
				}
			}
		case []any:
			for _, o := range v {
				n += walk(nil, o, depth+1)
				if budget < 0 {
					break
				}
			}
		}
		return n
	}
	n := walk(nil, root, 0)
	if n == 0 && budget < 0 {
		return -1
	}
	return n
}

// countIstioAuthnRefs counts map keys and strings naming the istio_authn dynamic-metadata key (renamed in 1.21).
func countIstioAuthnRefs(root any) int {
	return boundedCount(root, func(k, v any) bool {
		ks, _ := k.(string)
		vs, _ := v.(string)
		return strings.Contains(ks, istioAuthn) || strings.Contains(vs, istioAuthn)
	})
}

func isShadowModeOn(k, v any) bool {
	return (k == "shadow_mode" || k == "shadowMode") && (v == true || v == "true")
}

// isLocalRateLimitPatch: the patch's value names Envoy's local_ratelimit filter, its typed_config is a
// LocalRateLimit, or its match names the filter.
func isLocalRateLimitPatch(patch map[string]any, value any) bool {
	if v, ok := value.(map[string]any); ok {
		if v["name"] == envoyLocalRateLimit {
			return true
		}
		if t, ok := mapAt(v, "typed_config")["@type"].(string); ok && strings.Contains(t, "local_ratelimit") {
			return true
		}
	}
	match := mapAt(patch, "match")
	return match != nil && boundedCount(match, func(k, v any) bool { return k == "name" && v == envoyLocalRateLimit }) > 0
}

func putCount(out map[string]any, key string, n int) {
	if n >= 0 {
		out[key] = n
	}
}

// envoyFilterCounts adds the agent's two patch-value counts, over every patch.
func envoyFilterCounts(spec map[string]any, out map[string]any) {
	var values, rateLimit []any
	for _, p := range listAt(spec, "configPatches") {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		patch := mapAt(pm, "patch")
		if patch == nil {
			continue
		}
		values = append(values, patch["value"])
		if isLocalRateLimitPatch(pm, patch["value"]) {
			rateLimit = append(rateLimit, patch["value"])
		}
	}
	putCount(out, "istioAuthnRefCount", countIstioAuthnRefs(values))
	putCount(out, "localRateLimitShadowModeCount", boundedCount(rateLimit, isShadowModeOn))
}

// projectVirtualService keeps the raw keys the rules read and adds emptyPrefixMatchCount: the
// http[].match[].uri.prefix values that are the empty string.
func projectVirtualService(obj map[string]any, base map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	out := copyMap(base)
	n := 0
	for _, e := range listAt(spec, "http") {
		em, _ := e.(map[string]any)
		for _, m := range listAt(em, "match") {
			mm, _ := m.(map[string]any)
			if p, ok := mapAt(mm, "uri")["prefix"].(string); ok && p == "" {
				n++
			}
		}
	}
	out["emptyPrefixMatchCount"] = n
	// Istio rules phase 4a (the agent's hosts / gateways / http[] since projection 1): host and gateway names, and per
	// http route only whether it sets retries — capped at the agent's 50 entries.
	out["hosts"] = stringList(spec["hosts"])
	if gws := stringList(spec["gateways"]); len(gws) > 0 {
		out["gateways"] = gws
	}
	http := []any{}
	for _, e := range listAt(spec, "http") {
		if len(http) >= 50 {
			break
		}
		em, _ := e.(map[string]any)
		entry := map[string]any{}
		if _, ok := em["retries"].(map[string]any); ok {
			entry["retries"] = map[string]any{} // set; its values never leave
		}
		http = append(http, entry)
	}
	out["http"] = http
	return out
}

// stringList keeps the string entries of a list.
func stringList(v any) []any {
	out := []any{}
	l, _ := v.([]any)
	for _, e := range l {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// projectPeerAuthentication is the agent's PeerAuthentication projection: selector labels, mtls.mode and the per-port
// modes. Istio rules phase 4a reads them for the ambient port-level STRICT fix.
func projectPeerAuthentication(obj map[string]any, base map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	out := copyMap(base)
	sel := map[string]any{}
	if s, ok := spec["selector"].(map[string]any); ok {
		if ml, ok := s["matchLabels"].(map[string]any); ok {
			for k, v := range ml {
				if vs, ok := v.(string); ok {
					sel[k] = vs
				}
			}
		}
	}
	out["selector"] = sel
	if m, ok := mapAt(spec, "mtls")["mode"].(string); ok {
		out["mtls"] = map[string]any{"mode": m}
	}
	if plm, ok := spec["portLevelMtls"].(map[string]any); ok {
		ports := map[string]any{}
		for port, v := range plm {
			pm, _ := v.(map[string]any)
			if m, ok := pm["mode"].(string); ok {
				ports[port] = map[string]any{"mode": m}
			}
		}
		out["portLevelMtls"] = ports
	}
	return out
}

// retryBudgetsWithoutPercent counts retryBudget blocks (top-level trafficPolicy and every subset's) with no percent.
func retryBudgetsWithoutPercent(spec map[string]any) int {
	policies := []map[string]any{mapAt(spec, "trafficPolicy")}
	for _, s := range listAt(spec, "subsets") {
		sm, _ := s.(map[string]any)
		policies = append(policies, mapAt(sm, "trafficPolicy"))
	}
	n := 0
	for _, tp := range policies {
		if rb := mapAt(tp, "retryBudget"); rb != nil && rb["percent"] == nil {
			n++
		}
	}
	return n
}

// subsetNames is the agent's subsets[] reduced to the name the coded check reads.
func subsetNames(spec map[string]any) []any {
	out := []any{}
	for _, s := range listAt(spec, "subsets") {
		sm, _ := s.(map[string]any)
		if name, ok := sm["name"].(string); ok {
			out = append(out, map[string]any{"name": name})
		}
	}
	return out
}

// serviceEntryPorts is the agent's ports[]: name, number, protocol, targetPort.
func serviceEntryPorts(spec map[string]any) []any {
	out := []any{}
	for _, p := range listAt(spec, "ports") {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		port := map[string]any{}
		for _, k := range []string{"name", "number", "protocol", "targetPort"} {
			if v, ok := pm[k]; ok && v != nil {
				port[k] = v
			}
		}
		out = append(out, port)
	}
	return out
}

func wasmURLScheme(url any) string {
	u, ok := url.(string)
	if !ok || u == "" {
		return "unset"
	}
	i := strings.Index(u, "://")
	if i < 0 {
		return "none"
	}
	switch s := strings.ToLower(u[:i]); s {
	case "oci", "http", "https", "file":
		return s
	}
	return "other"
}

// projectWasmPlugin: the URL scheme as a token and the pluginConfig's istio_authn count.
func projectWasmPlugin(obj map[string]any, _ map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	out := map[string]any{"urlScheme": wasmURLScheme(spec["url"])}
	putCount(out, "istioAuthnRefCount", countIstioAuthnRefs(spec["pluginConfig"]))
	return out
}

var istioBuiltinProfiles = map[string]bool{"ambient": true, "default": true, "demo": true, "empty": true, "external": true,
	"minimal": true, "openshift": true, "openshift-ambient": true, "preview": true, "remote": true, "stable": true}

// istioOperatorValueKeys are the spec.values paths the upgrade rules ask about; only whether each is set leaves.
var istioOperatorValueKeys = []string{
	"values.cni.privileged",
	"values.pilot.configNamespace", "values.pilot.configSource",
	"values.pilot.enableProtocolSniffingForOutbound", "values.pilot.enableProtocolSniffingForInbound",
	"values.pilot.useMCP", "values.global.autoscalingV2API", "values.global.configRootNamespace",
	"values.global.defaultConfigVisibilitySettings", "values.global.useMCP",
	"values.sidecarInjectorWebhook.objectSelector", "values.sidecarInjectorWebhook.useLegacySelectors",
	"values.global.multiCluster.enabled", "values.global.multiCluster.globalDomainSuffix",
	"values.global.multiCluster.includeEnvoyFilter",
}

// projectIstioOperator: a built-in profile name ("unset" / "custom" otherwise) and which value keys are set.
func projectIstioOperator(obj map[string]any, _ map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	profile := "unset"
	if p, ok := spec["profile"]; ok && p != nil {
		profile = "custom"
		if s, ok := p.(string); ok && istioBuiltinProfiles[s] {
			profile = s
		}
	}
	set := []any{}
	for _, path := range istioOperatorValueKeys {
		var node any = spec
		for _, part := range strings.Split(path, ".") {
			m, _ := node.(map[string]any)
			node = m[part]
		}
		if node != nil {
			set = append(set, path)
		}
	}
	return map[string]any{"profile": profile, "valueKeysSet": set}
}

func isNumber(v any) bool {
	switch v.(type) {
	case int, int32, int64, float32, float64:
		return true
	}
	return false
}

// projectInferencePool: the API group the pool is stored in, which picker block it sets, the picker's kind as a
// token and whether its port (v1 port.number, pre-v1 portNumber) is set. Names and ports never leave.
func projectInferencePool(obj map[string]any, _ map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	apiVersion, _ := obj["apiVersion"].(string)
	group, _, _ := strings.Cut(apiVersion, "/")
	if group != "inference.networking.k8s.io" && group != "inference.networking.x-k8s.io" {
		group = "other"
	}
	refKey := "none"
	if mapAt(spec, "endpointPickerRef") != nil {
		refKey = "endpointPickerRef"
	} else if mapAt(spec, "extensionRef") != nil {
		refKey = "extensionRef"
	}
	ref := mapAt(spec, refKey)
	kind := "other"
	switch k := ref["kind"]; k {
	case nil, "":
		kind = "unset"
	case "Service":
		kind = "Service"
	}
	return map[string]any{
		"apiGroup":      group,
		"ref":           refKey,
		"kind":          kind,
		"portSet":       isNumber(mapAt(ref, "port")["number"]),
		"portNumberSet": isNumber(ref["portNumber"]),
	}
}
