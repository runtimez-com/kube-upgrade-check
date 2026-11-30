package generated

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

// Istio rules phase 4a: checks that read the whole object (annotation keys, creation time) or other kinds of the same
// scan. Mirrors the backend's CodedChecks.ObjectCheck / IstioJoinChecks. Same contract as codedChecks: nil = not
// judged, empty = clean, else one line per problem. A joined kind that could not be read is nil — never "absent".

type joinRef struct{ kind, nameRegex string }

// joinedRows returns a joined kind's rows: nil when the kind could not be read, empty when it holds none.
type joinedRows func(j joinRef) []row

type objectCheck struct {
	joins []joinRef
	check func(self row, joined joinedRows) []string
}

var (
	cniConfigJoin  = joinRef{"ConfigMap", "^istio-cni-config$"}
	meshConfigJoin = joinRef{"ConfigMap", "^istio$"}
	namespaceJoin  = joinRef{kind: "Namespace"}
	vsJoin         = joinRef{kind: "VirtualService"}
	seJoin         = joinRef{kind: "ServiceEntry"}
	serviceJoin    = joinRef{kind: "Service"}
	sidecarJoin    = joinRef{kind: "Sidecar"}
	paJoin         = joinRef{kind: "PeerAuthentication"}
)

var objectChecks = map[string]objectCheck{
	"istio-tlsroute-hostname-narrower-listener":              {nil, istioTLSRouteNarrowerListener},
	"istio-httproute-cors-filter":                            {nil, istioHTTPRouteCors},
	"istio-tlsroute-tls-listener":                            {nil, istioTLSRouteTLSListener},
	"istio-workloadentry-autoregistered-no-tunnel-label":     {nil, istioAutoRegisteredNoTunnel},
	"istio-cni-excluded-ambient-namespace":                   {[]joinRef{cniConfigJoin}, istioCniExcludedAmbientNamespace},
	"istio-waypoint-service-default-retries":                 {[]joinRef{namespaceJoin, vsJoin}, istioWaypointServiceDefaultRetries},
	"istio-waypoint-service-several-virtualservices":         {[]joinRef{namespaceJoin, vsJoin}, istioWaypointServiceSeveralVS},
	"istio-serviceentry-redeclares-service-host":             {[]joinRef{serviceJoin}, istioServiceEntryRedeclaresService},
	"istio-host-defined-in-several-namespaces":               {[]joinRef{seJoin, serviceJoin}, istioHostInSeveralNamespaces},
	"istio-duplicate-host-with-sidecar":                      {[]joinRef{seJoin, serviceJoin, sidecarJoin}, istioDuplicateHostWithSidecar},
	"istio-vs-older-wildcard-overlaps-specific-host":         {[]joinRef{vsJoin}, istioOlderWildcardVirtualService},
	"istio-peerauthentication-port-strict-under-mesh-strict": {[]joinRef{paJoin, meshConfigJoin}, istioPortStrictUnderMeshStrict},
}

// joinedFrom reads joined kinds from the scan, once each.
func joinedFrom(inv *inventory.Inventory) joinedRows {
	cache := map[joinRef][]row{}
	done := map[joinRef]bool{}
	return func(j joinRef) []row {
		if done[j] {
			return cache[j]
		}
		done[j] = true
		got, state, _ := rowsOf(inv, j.kind)
		switch state {
		case rowsNotServed:
			got = nil
		case rowsUnread, rowsNotCollected:
			return nil
		}
		var re *regexp.Regexp
		if j.nameRegex != "" {
			re = regexp.MustCompile(j.nameRegex)
		}
		out := []row{}
		for _, r := range got {
			if re == nil || re.MatchString(r.name) {
				out = append(out, r)
			}
		}
		cache[j] = out
		return out
	}
}

// ── small helpers ──

func jm(v any) map[string]any { m, _ := v.(map[string]any); return m }
func jl(v any) []any          { l, _ := v.([]any); return l }
func js(v any) string         { s, _ := v.(string); return s }
func jtrue(v any) bool        { b, _ := v.(bool); return b }

func jmaps(v any) []map[string]any {
	var out []map[string]any
	for _, e := range jl(v) {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func jint(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}

func hasKey(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

// ── Gateway API routes (the CLI's route projection carries no resolved parents, so these decline here) ──

func istioController(v any) bool { return strings.HasPrefix(js(v), "istio.io/") }

// istioRoute: whether an Istio controller serves the route; known is false when a parent could not be resolved.
func istioRoute(spec map[string]any) (istio, known bool) {
	unknown := !jtrue(spec["parentsRead"]) || jtrue(spec["parentRefsTruncated"])
	for _, p := range jmaps(spec["parents"]) {
		if istioController(p["controllerName"]) {
			return true, true
		}
		if _, ok := p["resolved"].(bool); !ok {
			unknown = true
		}
	}
	for _, sp := range jmaps(spec["statusParents"]) {
		if istioController(sp["controllerName"]) {
			return true, true
		}
	}
	return false, !unknown
}

func istioListeners(spec map[string]any, protocol string) [][3]string {
	var out [][3]string
	for _, p := range jmaps(spec["parents"]) {
		if !istioController(p["controllerName"]) {
			continue
		}
		gw := js(p["namespace"]) + "/" + js(p["name"])
		for _, l := range jmaps(p["listeners"]) {
			if sn, ok := p["sectionName"]; ok && sn != l["name"] {
				continue
			}
			if pp, ok := jint(p["port"]); ok {
				if lp, ok := jint(l["port"]); !ok || lp != pp {
					continue
				}
			}
			if protocol != "" && js(l["protocol"]) != protocol {
				continue
			}
			out = append(out, [3]string{gw, js(l["name"]), js(l["hostname"])})
		}
	}
	return out
}

func broaderThan(route, listener string) bool {
	if route == "" || listener == "" {
		return false
	}
	r, l := strings.ToLower(route), strings.ToLower(listener)
	if !strings.HasPrefix(r, "*.") || r == l {
		return false
	}
	suffix := r[1:]
	body := l
	if strings.HasPrefix(l, "*.") {
		body = l[1:]
	}
	return strings.HasSuffix(body, suffix) && len(body) > len(suffix)
}

func istioTLSRouteNarrowerListener(self row, _ joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	hosts, ok := spec["hostnames"].([]any)
	if !ok {
		return nil
	}
	hits := []string{}
	for _, l := range istioListeners(spec, "TLS") {
		for _, h := range hosts {
			if broaderThan(js(h), l[2]) {
				hits = append(hits, "hostname "+js(h)+" on listener "+l[1]+" ("+l[2]+") of Istio Gateway "+l[0]+
					": from 1.29.2 only the intersection "+l[2]+" matches")
			}
		}
	}
	if len(hits) > 0 {
		return hits
	}
	if jtrue(spec["hostnamesTruncated"]) {
		return nil
	}
	if _, known := istioRoute(spec); !known {
		return nil
	}
	return []string{}
}

func istioHTTPRouteCors(self row, _ joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	if _, ok := spec["rules"].([]any); !ok {
		return nil
	}
	cors := 0
	for _, rule := range jmaps(spec["rules"]) {
		for _, f := range jmaps(rule["filters"]) {
			if f["type"] == "CORS" {
				cors++
			}
		}
		for _, b := range jmaps(rule["backendRefs"]) {
			for _, f := range jmaps(b["filters"]) {
				if f["type"] == "CORS" {
					cors++
				}
			}
		}
	}
	istio, known := istioRoute(spec)
	if cors > 0 && istio {
		return []string{strconv.Itoa(cors) + " CORS filter(s) on a route Istio serves: wildcard origins and unmatched preflights change"}
	}
	if cors > 0 && !known {
		return nil
	}
	if cors == 0 && (jtrue(spec["rulesTruncated"]) || jtrue(spec["filtersTruncated"]) || jtrue(spec["backendRefsTruncated"])) {
		return nil
	}
	return []string{}
}

func istioTLSRouteTLSListener(self row, _ joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	if _, ok := spec["parents"].([]any); !ok {
		return nil
	}
	hits := []string{}
	seen := map[string]bool{}
	for _, l := range istioListeners(spec, "TLS") {
		h := "attaches to TLS listener " + l[1] + " of Istio Gateway " + l[0] + ": served from 1.30 without PILOT_ENABLE_ALPHA_GATEWAY_API"
		if !seen[h] {
			seen[h] = true
			hits = append(hits, h)
		}
	}
	if len(hits) > 0 {
		return hits
	}
	if _, known := istioRoute(spec); !known {
		return nil
	}
	return []string{}
}

// ── labels / annotation keys ──

func istioAutoRegisteredNoTunnel(self row, _ joinedRows) []string {
	if !hasKey(self.annKeys, "istio.io/autoRegistrationGroup") {
		return []string{}
	}
	if _, ok := self.labels["networking.istio.io/tunnel"]; ok {
		return []string{}
	}
	return []string{"auto-registered without label networking.istio.io/tunnel: reached over plaintext until it re-registers"}
}

func istioCniExcludedAmbientNamespace(self row, joined joinedRows) []string {
	if self.labels["istio.io/dataplane-mode"] != "ambient" {
		return []string{}
	}
	configs := joined(cniConfigJoin)
	if configs == nil {
		return nil
	}
	unknown := false
	for _, cm := range configs {
		cni := jm(cm.spec["istioCni"])
		excluded, ok := cni["excludeNamespaces"].([]any)
		if !ok {
			unknown = true
			continue
		}
		for _, e := range excluded {
			if e == self.name {
				return []string{"labelled istio.io/dataplane-mode=ambient and listed in " + cm.ref +
					" excludeNamespaces: its pods are un-enrolled from 1.30"}
			}
		}
		if jtrue(cni["excludeNamespacesTruncated"]) {
			unknown = true
		}
	}
	if unknown {
		return nil
	}
	return []string{}
}

// ── waypoints ↔ VirtualServices ──

// waypointOf: the waypoint a Service uses (its label, else its Namespace's; "none" opts out); known false when the
// Namespaces could not be read.
func waypointOf(svc row, joined joinedRows) (waypoint string, known bool) {
	if v, ok := svc.labels["istio.io/use-waypoint"]; ok {
		if v == "none" {
			return "", true
		}
		return v, true
	}
	nss := joined(namespaceJoin)
	if nss == nil {
		return "", false
	}
	for _, ns := range nss {
		if ns.name == svc.namespace {
			if v := ns.labels["istio.io/use-waypoint"]; v != "none" {
				return v, true
			}
			return "", true
		}
	}
	return "", true
}

func namesService(host, vsNs, name, ns string) bool {
	if host == "" || strings.Contains(host, "*") {
		return false
	}
	p := strings.Split(strings.ToLower(host), ".")
	if len(p) == 1 {
		return p[0] == name && ns == vsNs
	}
	if len(p) == 2 || p[2] == "svc" {
		return p[0] == name && p[1] == ns
	}
	return false
}

func meshBound(vs map[string]any) bool {
	gws := jl(vs["gateways"])
	if len(gws) == 0 {
		return true
	}
	for _, g := range gws {
		if g == "mesh" {
			return true
		}
	}
	return false
}

func meshVirtualServicesFor(svc row, vss []row) []row {
	var out []row
	for _, vs := range vss {
		if vs.spec == nil || !meshBound(vs.spec) {
			continue
		}
		for _, h := range jl(vs.spec["hosts"]) {
			if namesService(js(h), vs.namespace, svc.name, svc.namespace) {
				out = append(out, vs)
				break
			}
		}
	}
	return out
}

// istioVSHTTPCap is the agent's cap on a VirtualService's http[] (ResourceMapper MAX_ISTIO_HTTP_ENTRIES).
const istioVSHTTPCap = 50

func istioWaypointServiceDefaultRetries(self row, joined joinedRows) []string {
	waypoint, known := waypointOf(self, joined)
	if !known {
		return nil
	}
	if waypoint == "" {
		return []string{}
	}
	vss := joined(vsJoin)
	if vss == nil {
		return nil
	}
	var without []string
	routes, capped := 0, false
	for _, vs := range meshVirtualServicesFor(self, vss) {
		http := jmaps(vs.spec["http"])
		routes += len(http)
		if len(http) >= istioVSHTTPCap {
			capped = true
		}
		for _, r := range http {
			if r["retries"] == nil {
				without = append(without, vs.ref)
				break
			}
		}
	}
	if len(without) > 0 {
		return []string{"uses waypoint " + waypoint + "; http routes without retries in " + strings.Join(without, ", ") +
			" start retrying on the mesh default policy"}
	}
	if routes == 0 {
		return []string{"uses waypoint " + waypoint + " and no VirtualService sets retries for it: requests start retrying on the mesh default policy"}
	}
	if capped {
		return nil
	}
	return []string{}
}

func istioWaypointServiceSeveralVS(self row, joined joinedRows) []string {
	waypoint, known := waypointOf(self, joined)
	if !known {
		return nil
	}
	if waypoint == "" {
		return []string{}
	}
	vss := joined(vsJoin)
	if vss == nil {
		return nil
	}
	mine := meshVirtualServicesFor(self, vss)
	if len(mine) < 2 {
		return []string{}
	}
	var refs []string
	for _, vs := range mine {
		refs = append(refs, vs.ref)
	}
	return []string{"uses waypoint " + waypoint + " and " + strconv.Itoa(len(mine)) + " VirtualServices route it (" +
		strings.Join(refs, ", ") + "): the waypoint now merges them"}
}

// ── duplicated hostnames ──

func serviceHost(host string) (name, ns string, ok bool) {
	if host == "" || strings.Contains(host, "*") {
		return "", "", false
	}
	p := strings.Split(strings.ToLower(host), ".")
	if len(p) >= 3 && p[2] == "svc" {
		return p[0], p[1], true
	}
	return "", "", false
}

func serviceExists(services []row, name, ns string) bool {
	for _, s := range services {
		if s.name == name && s.namespace == ns {
			return true
		}
	}
	return false
}

func istioServiceEntryRedeclaresService(self row, joined joinedRows) []string {
	if self.spec == nil {
		return nil
	}
	hosts, ok := self.spec["hosts"].([]any)
	if !ok {
		return nil
	}
	hits := []string{}
	var services []row
	for _, h := range hosts {
		name, ns, ok := serviceHost(js(h))
		if !ok {
			continue
		}
		if services == nil {
			if services = joined(serviceJoin); services == nil {
				return nil
			}
		}
		if serviceExists(services, name, ns) {
			hits = append(hits, "host "+js(h)+" re-declares Service "+ns+"/"+name+": ztunnel resolves it to the Service for clients outside "+self.namespace)
		}
	}
	return hits
}

func sharedHosts(self row, joined joinedRows, sameNamespaceToo bool) []string {
	if self.spec == nil {
		return nil
	}
	hosts, ok := self.spec["hosts"].([]any)
	if !ok {
		return nil
	}
	entries, services := joined(seJoin), joined(serviceJoin)
	if entries == nil || services == nil {
		return nil
	}
	hits := []string{}
	for _, h := range hosts {
		host := js(h)
		if host == "" {
			continue
		}
		if name, ns, ok := serviceHost(host); ok && (sameNamespaceToo || ns != self.namespace) && serviceExists(services, name, ns) {
			hits = append(hits, "host "+host+" is also Service "+ns+"/"+name)
		}
		for _, other := range entries {
			if other.namespace == "" || other.namespace == self.namespace || other.spec == nil {
				continue
			}
			for _, oh := range jl(other.spec["hosts"]) {
				if strings.EqualFold(host, js(oh)) {
					hits = append(hits, "host "+host+" is also defined by ServiceEntry "+other.ref)
					break
				}
			}
		}
	}
	return hits
}

func istioHostInSeveralNamespaces(self row, joined joinedRows) []string {
	hits := sharedHosts(self, joined, false)
	if len(hits) == 0 {
		return hits
	}
	out := []string{}
	for _, h := range hits {
		out = append(out, h+": from 1.30 the Kubernetes Service, then the oldest definition, wins")
	}
	return out
}

func istioDuplicateHostWithSidecar(self row, joined joinedRows) []string {
	sidecars := joined(sidecarJoin)
	if sidecars == nil {
		return nil
	}
	if len(sidecars) == 0 {
		return []string{}
	}
	hits := sharedHosts(self, joined, true)
	if len(hits) == 0 {
		return hits
	}
	out := []string{}
	for _, h := range hits {
		out = append(out, h+"; "+strconv.Itoa(len(sidecars))+" Sidecar resource(s): 1.24 unifies which definition wins")
	}
	return out
}

// ── VirtualService wildcard precedence ──

func covers(w, h string) bool {
	if w == "" || h == "" {
		return false
	}
	a, b := strings.ToLower(w), strings.ToLower(h)
	if a == b || !strings.HasPrefix(a, "*") {
		return false
	}
	if a == "*" {
		return true
	}
	suffix := a[1:]
	body := b
	if strings.HasPrefix(b, "*") {
		body = b[1:]
	}
	return strings.HasSuffix(body, suffix) && len(body) > len(suffix)
}

func gatewaySet(vs row) map[string]bool {
	out := map[string]bool{}
	for _, g := range jl(vs.spec["gateways"]) {
		s := js(g)
		if s == "" {
			continue
		}
		if s == "mesh" || strings.Contains(s, "/") {
			out[s] = true
		} else {
			out[vs.namespace+"/"+s] = true
		}
	}
	if len(out) == 0 {
		out["mesh"] = true
	}
	return out
}

func createdOf(r row) (time.Time, bool) {
	if r.createdAt == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, r.createdAt)
	return t, err == nil
}

func istioOlderWildcardVirtualService(self row, joined joinedRows) []string {
	if self.spec == nil {
		return nil
	}
	hosts, ok := self.spec["hosts"].([]any)
	if !ok {
		return nil
	}
	var wildcards []string
	for _, h := range hosts {
		if strings.HasPrefix(js(h), "*") {
			wildcards = append(wildcards, js(h))
		}
	}
	if len(wildcards) == 0 {
		return []string{}
	}
	vss := joined(vsJoin)
	if vss == nil {
		return nil
	}
	mine, mineOK := createdOf(self)
	myGateways := gatewaySet(self)
	hits := []string{}
	unknown := false
	for _, other := range vss {
		if other.spec == nil || other.ref == self.ref {
			continue
		}
		var shared []string
		for g := range gatewaySet(other) {
			if myGateways[g] {
				shared = append(shared, g)
			}
		}
		if len(shared) == 0 {
			continue
		}
		for _, oh := range jl(other.spec["hosts"]) {
			host := js(oh)
			w := ""
			for _, x := range wildcards {
				if covers(x, host) {
					w = x
					break
				}
			}
			if w == "" {
				continue
			}
			theirs, theirsOK := createdOf(other)
			if !mineOK || !theirsOK {
				unknown = true
				continue
			}
			if mine.Before(theirs) {
				hits = append(hits, "wildcard "+w+" is older than "+other.ref+" ("+host+") on "+strings.Join(sortedStrings(shared), ",")+
					": from 1.21 the more specific "+other.ref+" wins for "+host)
			}
		}
	}
	if len(hits) > 0 {
		return hits
	}
	if unknown {
		return nil
	}
	return []string{}
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// ── PeerAuthentication ──

func mtlsMode(pa map[string]any) string {
	mode := js(jm(pa["mtls"])["mode"])
	if mode == "" {
		return "UNSET"
	}
	return strings.ToUpper(mode)
}

func namespaceWide(pas []row, ns string) *row {
	var best *row
	for i := range pas {
		pa := pas[i]
		if pa.spec == nil || pa.namespace != ns {
			continue
		}
		if sel := jm(pa.spec["selector"]); len(sel) > 0 {
			continue
		}
		if best == nil {
			best = &pas[i]
			continue
		}
		a, aok := createdOf(pa)
		b, bok := createdOf(*best)
		if aok && (!bok || a.Before(b)) {
			best = &pas[i]
		}
	}
	return best
}

// istioPortStrictUnderMeshStrict mirrors IstioJoinChecks.portStrictUnderMeshStrict (GHSA-rr2c-p22p-6r9r, fixed in
// 1.30.8 / 1.31.4).
func istioPortStrictUnderMeshStrict(self row, joined joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	sel, ok := spec["selector"].(map[string]any)
	if !ok {
		return nil
	}
	if len(sel) == 0 {
		return []string{}
	}
	mode := mtlsMode(spec)
	if mode != "PERMISSIVE" && mode != "DISABLE" {
		return []string{}
	}
	var strict []string
	for port, v := range jm(spec["portLevelMtls"]) {
		if strings.EqualFold(js(jm(v)["mode"]), "STRICT") {
			strict = append(strict, port)
		}
	}
	if len(strict) == 0 {
		return []string{}
	}
	pas, mesh := joined(paJoin), joined(meshConfigJoin)
	if pas == nil || mesh == nil {
		return nil
	}
	root := "istio-system"
	for _, cm := range mesh {
		if r := js(jm(cm.spec["istioMesh"])["rootNamespace"]); r != "" {
			root = r
			break
		}
	}
	if ns := namespaceWide(pas, self.namespace); ns != nil && mtlsMode(ns.spec) != "UNSET" {
		return []string{}
	}
	rootCfg := namespaceWide(pas, root)
	if rootCfg == nil || mtlsMode(rootCfg.spec) != "STRICT" {
		return []string{}
	}
	return []string{"mode " + mode + " with STRICT port(s) " + strings.Join(sortedStrings(strict), ", ") + ", no namespace-wide mode in " +
		self.namespace + ", mesh-wide STRICT " + rootCfg.ref + ": ambient starts enforcing mTLS on those ports"}
}
