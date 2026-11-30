package inventory

import (
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Istio config values: the meshConfig switches, the istio-cni ConfigMap and the istiod / ztunnel /
// install-cni env values the Istio upgrade rules read. Mirrors the Runtimez agent's projection (0.4.179):
// enum tokens, counts, booleans and names only — a mesh value, a namespace list entry that is not a
// name, or an env value of another shape never leaves.

var istioMeshConfigMap = regexp.MustCompile(`^istio(-[a-z0-9-]+)?$`)

const maxIstioMeshBytes = 2 * 1024 * 1024

var (
	istioAccessLogEncodings = map[string]bool{"TEXT": true, "JSON": true}
	istioTLSProtocols       = map[string]bool{"TLS_AUTO": true, "TLSV1_2": true, "TLSV1_3": true}
	// Go's strconv.ParseBool spellings, as written.
	goBool = regexp.MustCompile(`^(1|t|T|TRUE|true|True|0|f|F|FALSE|false|False)$`)
	// legacy defaultConfig.tracing keys that are settings, not the tracer kind
	tracingSettings = map[string]bool{"sampling": true, "custom_tags": true, "customTags": true, "max_path_tag_length": true}
)

// projectIstioMesh is the projection of a meshConfig document. An unparseable or oversized one yields
// {parseError: true}. yaml.v3 refuses documents whose aliases expand excessively.
func projectIstioMesh(mesh string) map[string]any {
	if len(mesh) > maxIstioMeshBytes {
		return map[string]any{"parseError": true}
	}
	var root any
	if err := yaml.Unmarshal([]byte(mesh), &root); err != nil {
		return map[string]any{"parseError": true}
	}
	m, ok := root.(map[string]any)
	if !ok {
		return map[string]any{"parseError": true}
	}
	out := map[string]any{}
	providers := []any{}
	kinds := map[string]bool{}
	for _, ep := range listOf(m["extensionProviders"]) {
		pm, ok := ep.(map[string]any)
		if !ok {
			continue
		}
		p := map[string]any{}
		if n, ok := pm["name"].(string); ok {
			p["name"] = n
		}
		for _, k := range sortedMapKeys(pm) {
			if k != "name" {
				p["type"] = k
				kinds[k] = true
				break
			}
		}
		providers = append(providers, p)
	}
	out["extensionProviders"] = providers
	defTracing := []any{}
	if dp, ok := m["defaultProviders"].(map[string]any); ok {
		for _, t := range listOf(dp["tracing"]) {
			if s, ok := t.(string); ok {
				defTracing = append(defTracing, s)
			}
		}
	}
	out["defaultTracingProviders"] = defTracing
	dc, _ := m["defaultConfig"].(map[string]any)
	if tr, ok := dc["tracing"].(map[string]any); ok {
		for _, k := range sortedMapKeys(tr) {
			if !tracingSettings[k] {
				out["legacyTracingType"] = k
				kinds[k] = true
				break
			}
		}
	}
	kindList := []any{}
	for _, k := range sortedBoolKeys(kinds) {
		kindList = append(kindList, k)
	}
	out["providerKinds"] = kindList
	out["enableTracing"] = m["enableTracing"] != false
	out["discoverySelectorCount"] = len(listOf(m["discoverySelectors"]))
	out["accessLogEncoding"] = enumToken(m["accessLogEncoding"], istioAccessLogEncodings)
	td, _ := m["tlsDefaults"].(map[string]any)
	out["tlsMinProtocolVersion"] = enumToken(td["minProtocolVersion"], istioTLSProtocols)
	changed := []any{}
	for _, field := range []string{"defaultServiceExportTo", "defaultVirtualServiceExportTo"} {
		l, ok := m[field].([]any)
		if !ok {
			continue
		}
		entries := map[string]bool{}
		for _, o := range l {
			if s, ok := o.(string); ok {
				entries[s] = true
			}
		}
		namespace := false
		for e := range entries {
			if e != "." && e != "*" && e != "~" {
				namespace = true
			}
		}
		dot, star := entries["."], entries["*"]
		if (dot && len(entries) > 1) || (!dot && !star && namespace) {
			changed = append(changed, field)
		}
	}
	out["exportToDefaultsChanged"] = changed
	pmd, _ := dc["proxyMetadata"].(map[string]any)
	_, set := pmd["ISTIO_META_DNS_AUTO_ALLOCATE"]
	out["dnsAutoAllocateMetadataSet"] = set
	// meshConfig.rootNamespace (the agent's since projection 5): where a mesh-wide PeerAuthentication lives.
	if r, ok := m["rootNamespace"].(string); ok && dns1123Label.MatchString(r) {
		out["rootNamespace"] = r
	}
	return out
}

// projectIstioCni is the istio-cni chart's ConfigMap: two switches as Go bool tokens and the
// excluded namespace names.
func projectIstioCni(data map[string]any) map[string]any {
	excluded := []any{}
	seen := map[string]bool{}
	truncated := false
	if raw, ok := data["EXCLUDE_NAMESPACES"].(string); ok {
		for _, ns := range strings.Split(raw, ",") {
			t := strings.TrimSpace(ns)
			if !dns1123Label.MatchString(t) || seen[t] {
				continue
			}
			if len(excluded) >= 64 {
				truncated = true
				break
			}
			seen[t] = true
			excluded = append(excluded, t)
		}
	}
	out := map[string]any{
		"nativeNftables":    goBoolToken(data["NATIVE_NFTABLES"]),
		"ambientEnabled":    goBoolToken(data["AMBIENT_ENABLED"]),
		"excludeNamespaces": excluded,
	}
	if truncated {
		out["excludeNamespacesTruncated"] = true
	}
	return out
}

var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// istioEnvImage: istiod (pilot), ztunnel and the CNI node agent (install-cni), by image repository name.
var istioEnvImage = regexp.MustCompile(`(^|/)(pilot|ztunnel|install-cni)([:@][^/]*)?$`)

// istioEnvShapes are the env vars whose value the Istio upgrade rules read, each with its shape.
var istioEnvShapes = map[string]*regexp.Regexp{
	"JWT_POLICY":                          regexp.MustCompile(`^(first-party-jwt|third-party-jwt)$`),
	"PILOT_AUTO_SEND_UNHEALTHY_ENDPOINTS": goBool,
	"PILOT_SEND_UNHEALTHY_ENDPOINTS":      goBool,
	// pilot/pkg/features/pilot.go @1.24.0 (default true; gone by 1.32).
	"EXCLUDE_UNSAFE_503_FROM_DEFAULT_RETRY": goBool,
	// Phase 4b: the opt-outs / gate of four behaviour changes (pilot/pkg/features @1.30.0).
	"PILOT_ENABLE_ALPHA_GATEWAY_API":            goBool,
	"ENABLE_ENHANCED_DESTINATIONRULE_MERGE":     goBool,
	"PILOT_UNIFIED_SIDECAR_SCOPE":               goBool,
	"PILOT_SIDECAR_PICK_BEST_SERVICE_NAMESPACE": goBool,
}

// projectIstioEnv: every allow-listed name → its value when it has the name's shape, else "unset",
// "fromRef" (valueFrom) or "other". The last entry for a name wins.
func projectIstioEnv(env []any) map[string]any {
	out := map[string]any{}
	for k := range istioEnvShapes {
		out[k] = "unset"
	}
	for _, e := range env {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		shape := istioEnvShapes[name]
		if shape == nil {
			continue
		}
		if _, ok := m["valueFrom"]; ok {
			out[name] = "fromRef"
			continue
		}
		v, _ := m["value"].(string)
		if shape.MatchString(v) {
			out[name] = v
		} else {
			out[name] = "other"
		}
	}
	return out
}

func enumToken(v any, allowed map[string]bool) string {
	if v == nil {
		return "unset"
	}
	if s, ok := v.(string); ok && allowed[s] {
		return s
	}
	return "other"
}

func goBoolToken(v any) string {
	if v == nil {
		return "unset"
	}
	if s, ok := v.(string); ok && goBool.MatchString(s) {
		return s
	}
	return "other"
}

func listOf(v any) []any {
	l, _ := v.([]any)
	return l
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedBoolKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
