package generated

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

// Istio rules phase 4a: checks that read the whole object (annotation keys, creation time) or other kinds of the same
// scan. Mirrors the backend's CodedChecks.ObjectCheck / IstioJoinChecks, each predicate following the istiod code path
// the vendor change touched. Same contract as codedChecks: nil = not judged, empty = clean, else one line per problem.
// A joined kind that could not be read is nil — never "absent".

type joinRef struct{ kind, nameRegex, namespace string }

// joinedRows returns a joined kind's rows: nil when the kind could not be read, empty when it holds none.
type joinedRows func(j joinRef) []row

type objectCheck struct {
	joins []joinRef
	check func(self row, joined joinedRows) []string
}

var (
	cniConfigJoin  = joinRef{kind: "ConfigMap", nameRegex: "^istio-cni-config$"}
	meshConfigJoin = joinRef{kind: "ConfigMap", nameRegex: "^istio(-[a-z0-9-]+)?$"}
	namespaceJoin  = joinRef{kind: "Namespace"}
	vsJoin         = joinRef{kind: "VirtualService"}
	httpRouteJoin  = joinRef{kind: "HTTPRoute"}
	seJoin         = joinRef{kind: "ServiceEntry"}
	serviceJoin    = joinRef{kind: "Service"}
	podJoin        = joinRef{kind: "Pod"}
	paJoin         = joinRef{kind: "PeerAuthentication"}
)

var objectChecks = map[string]objectCheck{
	"istio-tlsroute-hostname-narrower-listener":              {nil, istioTLSRouteNarrowerListener},
	"istio-httproute-cors-filter":                            {nil, istioHTTPRouteCors},
	"istio-tlsroute-tls-listener":                            {nil, istioTLSRouteTLSListener},
	"istio-workloadentry-autoregistered-no-tunnel-label":     {nil, istioAutoRegisteredNoTunnel},
	"istio-cni-excluded-ambient-namespace":                   {[]joinRef{cniConfigJoin, podJoin}, istioCniExcludedAmbientNamespace},
	"istio-waypoint-service-default-retries":                 {[]joinRef{namespaceJoin, vsJoin, httpRouteJoin}, istioWaypointServiceDefaultRetries},
	"istio-waypoint-service-several-virtualservices":         {[]joinRef{namespaceJoin, vsJoin}, istioWaypointServiceSeveralVS},
	"istio-serviceentry-redeclares-service-host":             {[]joinRef{serviceJoin}, istioServiceEntryRedeclaresService},
	"istio-host-defined-in-several-namespaces":               {[]joinRef{seJoin, serviceJoin}, istioHostInSeveralNamespaces},
	"istio-duplicate-host-across-namespaces":                 {[]joinRef{seJoin, serviceJoin}, istioDuplicateHostAcrossNamespaces},
	"istio-vs-older-wildcard-overlaps-specific-host":         {[]joinRef{vsJoin, serviceJoin, seJoin}, istioOlderWildcardVirtualService},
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
			if (re == nil || re.MatchString(r.name)) && (j.namespace == "" || r.namespace == j.namespace) {
				out = append(out, r)
			}
		}
		cache[j] = out
		return out
	}
}

func orNone(rows []row) []row {
	if rows == nil {
		return []row{}
	}
	return rows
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

// istioRoute: whether an Istio controller serves the route; known is false for an unresolved Gateway parent or a
// Service (GAMMA) parent with no status yet.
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
	status := jmaps(spec["statusParents"])
	for _, sp := range status {
		if istioController(sp["controllerName"]) {
			return true, true
		}
	}
	for _, ref := range jmaps(spec["parentRefs"]) {
		if ref["kind"] == "Service" && len(status) == 0 {
			unknown = true
		}
	}
	return false, !unknown
}

// istioListeners: the Istio-controlled listeners the route attaches to; unknown when a parent or listener cannot be judged.
func istioListeners(self row, spec map[string]any, protocol, routeKind string) (out [][3]string, unknown bool) {
	unknown = !jtrue(spec["parentsRead"]) || jtrue(spec["parentRefsTruncated"])
	for _, p := range jmaps(spec["parents"]) {
		resolved, ok := p["resolved"].(bool)
		if !ok {
			unknown = true
			continue
		}
		if !resolved || !istioController(p["controllerName"]) {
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
			if kinds := jl(l["kinds"]); len(kinds) > 0 {
				admitted := false
				for _, k := range kinds {
					admitted = admitted || k == routeKind
				}
				if !admitted {
					continue
				}
			}
			switch from := js(l["allowedFrom"]); from {
			case "", "Same":
				if js(p["namespace"]) != self.namespace {
					continue
				}
			case "All":
			default:
				unknown = true
				continue
			}
			out = append(out, [3]string{gw, js(l["name"]), js(l["hostname"])})
		}
	}
	return out, unknown
}

func broaderThan(route, listener string) bool {
	if route == "" || listener == "" {
		return false
	}
	r, l := strings.ToLower(route), strings.ToLower(listener)
	if r == "*" {
		return l != "*"
	}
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
	written, ok := spec["hostnames"].([]any)
	if !ok {
		return nil
	}
	hostnames, note := written, ""
	if len(written) == 0 {
		hostnames, note = []any{"*"}, " (none set)"
	}
	listeners, unknown := istioListeners(self, spec, "TLS", "TLSRoute")
	hits := []string{}
	for _, l := range listeners {
		for _, h := range hostnames {
			if broaderThan(js(h), l[2]) {
				hits = append(hits, "hostname "+js(h)+note+" on listener "+l[1]+" ("+l[2]+") of Istio Gateway "+l[0]+
					": from 1.29.2 only the intersection "+l[2]+" matches")
			}
		}
	}
	if len(hits) > 0 {
		return hits
	}
	if unknown || jtrue(spec["hostnamesTruncated"]) {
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
	if cors == 0 {
		if jtrue(spec["rulesTruncated"]) || jtrue(spec["filtersTruncated"]) || jtrue(spec["backendRefsTruncated"]) {
			return nil
		}
		return []string{}
	}
	istio, known := istioRoute(spec)
	if !known {
		return nil
	}
	if istio {
		return []string{strconv.Itoa(cors) + " CORS filter(s) on a route Istio serves: wildcard origins and unmatched preflights change"}
	}
	return []string{}
}

func istioTLSRouteTLSListener(self row, joined joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	if _, ok := spec["parents"].([]any); !ok {
		return nil
	}
	listeners, unknown := istioListeners(self, spec, "TLS", "TLSRoute")
	hits := []string{}
	seen := map[string]bool{}
	for _, l := range listeners {
		h := "attaches to TLS listener " + l[1] + " of Istio Gateway " + l[0] + ": served from 1.30 without PILOT_ENABLE_ALPHA_GATEWAY_API"
		if !seen[h] {
			seen[h] = true
			hits = append(hits, h)
		}
	}
	if len(hits) > 0 {
		// a mesh that already set the alpha flag served these listeners before 1.30 (agent 0.4.181 reads it)
		if everyIstiodSets(joined, "PILOT_ENABLE_ALPHA_GATEWAY_API", true) {
			return []string{}
		}
		return hits
	}
	if unknown {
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
	configs := joined(cniConfigJoin)
	if configs == nil {
		return nil
	}
	excludedBy, unknown := "", false
	for _, cm := range configs {
		cni := jm(cm.spec["istioCni"])
		excluded, ok := cni["excludeNamespaces"].([]any)
		if !ok {
			unknown = true
			continue
		}
		for _, e := range excluded {
			if e == self.name {
				excludedBy = cm.ref
			}
		}
		if excludedBy != "" {
			break
		}
		if jtrue(cni["excludeNamespacesTruncated"]) {
			unknown = true
		}
	}
	if excludedBy == "" {
		if unknown {
			return nil
		}
		return []string{}
	}
	if self.labels["istio.io/dataplane-mode"] == "ambient" {
		return []string{"labelled istio.io/dataplane-mode=ambient and listed in " + excludedBy + " excludeNamespaces: its pods are un-enrolled from 1.30"}
	}
	pods := joined(joinRef{kind: "Pod", namespace: self.name})
	if pods == nil {
		return nil
	}
	n := 0
	for _, p := range pods {
		if p.labels["istio.io/dataplane-mode"] == "ambient" {
			n++
		}
	}
	if n == 0 {
		return []string{}
	}
	return []string{strconv.Itoa(n) + " pod(s) labelled istio.io/dataplane-mode=ambient in a namespace " + excludedBy +
		" excludes: no longer enrolled from 1.30"}
}

// ── waypoints ↔ VirtualServices (listener_waypoint.go getVirtualServiceForWaypoint) ──

const istioClusterDomain = "cluster.local"

type waypoint struct{ name, namespace string }

// waypointOf: the waypoint a Service uses (its label, else its Namespace's; "none" opts out); known false when the
// Namespaces could not be read.
func waypointOf(svc row, joined joinedRows) (wp waypoint, known bool) {
	var source map[string]string
	if _, ok := svc.labels["istio.io/use-waypoint"]; ok {
		source = svc.labels
	} else {
		nss := joined(namespaceJoin)
		if nss == nil {
			return waypoint{}, false
		}
		for _, ns := range nss {
			if ns.name == svc.namespace {
				source = ns.labels
				break
			}
		}
	}
	name := source["istio.io/use-waypoint"]
	if name == "" || name == "none" {
		return waypoint{}, true
	}
	ns := source["istio.io/use-waypoint-namespace"]
	if ns == "" {
		ns = svc.namespace
	}
	return waypoint{name, ns}, true
}

func serviceFqdn(svc row) string {
	return strings.ToLower(svc.name + "." + svc.namespace + ".svc." + istioClusterDomain)
}

func resolveHost(host, ns string) string {
	h := strings.ToLower(host)
	if h == "" || strings.Contains(h, ".") || strings.Contains(h, "*") {
		return h
	}
	return h + "." + ns + ".svc." + istioClusterDomain
}

func hostMatches(pattern, target string) bool {
	if pattern == "" || target == "" {
		return false
	}
	if pattern == target {
		return true
	}
	if !strings.HasPrefix(pattern, "*") {
		return false
	}
	if pattern == "*" {
		return true
	}
	suffix := pattern[1:]
	body := strings.TrimPrefix(target, "*")
	return strings.HasSuffix(body, suffix)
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

func waypointVirtualServices(svc row, wp waypoint, vss []row) []row {
	fqdn := serviceFqdn(svc)
	var out []row
	for _, vs := range vss {
		if vs.spec == nil || !meshBound(vs.spec) {
			continue
		}
		if vs.namespace != svc.namespace && vs.namespace != wp.namespace {
			continue
		}
		if len(jl(vs.spec["http"])) == 0 {
			continue
		}
		for _, h := range jl(vs.spec["hosts"]) {
			if hostMatches(resolveHost(js(h), vs.namespace), fqdn) {
				out = append(out, vs)
				break
			}
		}
	}
	return out
}

func istioWaypointServiceDefaultRetries(self row, joined joinedRows) []string {
	wp, known := waypointOf(self, joined)
	if !known {
		return nil
	}
	if wp.name == "" {
		return []string{}
	}
	// the CLI knows when it did not read VirtualServices (the backend cannot tell that from "none", and names the Service)
	vss := joined(vsJoin)
	if vss == nil {
		return nil
	}
	if len(waypointVirtualServices(self, wp, vss)) > 0 {
		return []string{}
	}
	// an HTTPRoute becomes a VirtualService in its own namespace, so only one in the Service's or the waypoint's
	// namespace reaches the waypoint
	for _, route := range orNone(joined(httpRouteJoin)) {
		if route.namespace != self.namespace && route.namespace != wp.namespace {
			continue
		}
		for _, ref := range jmaps(route.spec["parentRefs"]) {
			ns := js(ref["namespace"])
			if ns == "" {
				ns = route.namespace
			}
			if ref["kind"] == "Service" && js(ref["name"]) == self.name && ns == self.namespace {
				return []string{}
			}
		}
	}
	return []string{"uses waypoint " + wp.namespace + "/" + wp.name + " and no VirtualService or HTTPRoute routes it: " +
		"from 1.30.3 the waypoint's default route retries on the mesh default policy"}
}

func istioWaypointServiceSeveralVS(self row, joined joinedRows) []string {
	wp, known := waypointOf(self, joined)
	if !known {
		return nil
	}
	if wp.name == "" {
		return []string{}
	}
	vss := joined(vsJoin)
	if vss == nil {
		return nil
	}
	mine := waypointVirtualServices(self, wp, vss)
	if len(mine) < 2 {
		return []string{}
	}
	var refs []string
	for _, vs := range mine {
		refs = append(refs, vs.ref)
	}
	return []string{"uses waypoint " + wp.namespace + "/" + wp.name + " and " + strconv.Itoa(len(mine)) +
		" VirtualServices route it (" + strings.Join(refs, ", ") + "): the waypoint now merges them"}
}

// ── duplicated hostnames ──

func serviceHost(host string) (name, ns string, ok bool) {
	if host == "" || strings.Contains(host, "*") {
		return "", "", false
	}
	p := strings.Split(strings.ToLower(host), ".")
	if len(p) >= 4 && p[2] == "svc" {
		return p[0], p[1], true
	}
	return "", "", false
}

func findService(services []row, name, ns string) *row {
	for i := range services {
		if services[i].name == name && services[i].namespace == ns {
			return &services[i]
		}
	}
	return nil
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
		if findService(services, name, ns) != nil {
			hits = append(hits, "host "+js(h)+" re-declares Service "+ns+"/"+name+": ztunnel resolves it to the Service for clients outside "+self.namespace)
		}
	}
	return hits
}

type definer struct {
	namespace string
	service   bool
	created   time.Time
	known     bool
	ref       string
}

// definers: every definition of host (a Service, ServiceEntries); ok false when a join could not be read.
func definers(host string, joined joinedRows) ([]definer, bool) {
	entries, services := joined(seJoin), joined(serviceJoin)
	if entries == nil || services == nil {
		return nil, false
	}
	var out []definer
	if name, ns, ok := serviceHost(host); ok {
		if s := findService(services, name, ns); s != nil {
			t, known := createdOf(*s)
			out = append(out, definer{s.namespace, true, t, known, "Service " + s.ref})
		}
	}
	for _, e := range entries {
		if e.spec == nil || e.namespace == "" {
			continue
		}
		for _, eh := range jl(e.spec["hosts"]) {
			if strings.EqualFold(host, js(eh)) {
				t, known := createdOf(e)
				out = append(out, definer{e.namespace, false, t, known, "ServiceEntry " + e.ref})
				break
			}
		}
	}
	return out, true
}

func istioHostInSeveralNamespaces(self row, joined joinedRows) []string {
	if self.spec == nil {
		return nil
	}
	hosts, ok := self.spec["hosts"].([]any)
	if !ok {
		return nil
	}
	hits := []string{}
	unknown := false
	for _, h := range hosts {
		host := js(h)
		if host == "" || strings.Contains(host, "*") {
			continue
		}
		defs, ok := definers(host, joined)
		if !ok {
			return nil
		}
		set := map[string]bool{}
		for _, d := range defs {
			set[d.namespace] = true
		}
		if len(set) < 2 {
			continue
		}
		var nss []string
		for ns := range set {
			nss = append(nss, ns)
		}
		sort.Strings(nss)
		before, after := nss[0], ""
		for _, d := range defs {
			if d.service {
				after = d.namespace
				break
			}
		}
		if after == "" {
			var oldest *definer
			for i := range defs {
				if !defs[i].known {
					oldest = nil
					break
				}
				if oldest == nil || defs[i].created.Before(oldest.created) {
					oldest = &defs[i]
				}
			}
			if oldest == nil {
				unknown = true
				continue
			}
			after = oldest.namespace
		}
		if before != after {
			hits = append(hits, "host "+host+" is defined in "+strings.Join(nss, ", ")+": 1.30 picks "+after+
				"'s definition, no longer the alphabetically first "+before)
		}
	}
	if len(hits) > 0 {
		if everyIstiodSets(joined, "PILOT_SIDECAR_PICK_BEST_SERVICE_NAMESPACE", false) {
			return []string{}
		}
		return hits
	}
	if unknown {
		return nil
	}
	return []string{}
}

func istioDuplicateHostAcrossNamespaces(self row, joined joinedRows) []string {
	if self.spec == nil {
		return nil
	}
	hosts, ok := self.spec["hosts"].([]any)
	if !ok {
		return nil
	}
	hits := []string{}
	for _, h := range hosts {
		host := js(h)
		if host == "" || strings.Contains(host, "*") {
			continue
		}
		defs, ok := definers(host, joined)
		if !ok {
			return nil
		}
		var elsewhere []string
		for _, d := range defs {
			if d.namespace != self.namespace {
				elsewhere = append(elsewhere, d.ref)
			}
		}
		if len(elsewhere) > 0 {
			hits = append(hits, "host "+host+" is also defined by "+strings.Join(elsewhere, ", ")+
				": from 1.24 proxies in "+self.namespace+" prefer this definition")
		}
	}
	if len(hits) > 0 && everyIstiodSets(joined, "PILOT_UNIFIED_SIDECAR_SCOPE", false) {
		return []string{}
	}
	return hits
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
	body := strings.TrimPrefix(b, "*")
	return strings.HasSuffix(body, suffix) && len(body) > len(suffix)
}

// createdOf: a row's creation time; the epoch stands for unknown.
func createdOf(r row) (time.Time, bool) {
	if r.createdAt == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, r.createdAt)
	if err != nil || t.Unix() <= 0 {
		return time.Time{}, false
	}
	return t, true
}

func istioOlderWildcardVirtualService(self row, joined joinedRows) []string {
	if self.spec == nil {
		return nil
	}
	hosts, ok := self.spec["hosts"].([]any)
	if !ok {
		return nil
	}
	if !meshBound(self.spec) {
		return []string{}
	}
	var wildcards []string
	for _, h := range hosts {
		if strings.HasPrefix(js(h), "*") {
			wildcards = append(wildcards, strings.ToLower(js(h)))
		}
	}
	if len(wildcards) == 0 {
		return []string{}
	}
	vss, services, entries := joined(vsJoin), joined(serviceJoin), joined(seJoin)
	if vss == nil || services == nil || entries == nil {
		return nil
	}
	registry := map[string]bool{}
	for _, s := range services {
		registry[serviceFqdn(s)] = true
	}
	for _, e := range entries {
		for _, h := range jl(e.spec["hosts"]) {
			registry[strings.ToLower(js(h))] = true
		}
	}
	mine, mineOK := createdOf(self)
	hits := []string{}
	unknown := false
	for _, other := range vss {
		if other.spec == nil || other.ref == self.ref || !meshBound(other.spec) {
			continue
		}
		for _, oh := range jl(other.spec["hosts"]) {
			host := resolveHost(js(oh), other.namespace)
			if host == "" || strings.Contains(host, "*") || !registry[host] {
				continue
			}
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
				hits = append(hits, "wildcard "+w+" is older than "+other.ref+" ("+host+"): from 1.21 the more specific "+
					other.ref+" wins for "+host)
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

// rootNamespace: meshConfig.rootNamespace, istio-system's mesh ConfigMap first; ok false when a mesh ConfigMap did not parse.
func rootNamespace(mesh []row) (string, bool) {
	other := ""
	for _, cm := range mesh {
		m := jm(cm.spec["istioMesh"])
		if m == nil {
			continue
		}
		if jtrue(m["parseError"]) {
			return "", false
		}
		if r := js(m["rootNamespace"]); r != "" {
			if cm.namespace == "istio-system" {
				return r, true
			}
			if other == "" {
				other = r
			}
		}
	}
	if other == "" {
		return "istio-system", true
	}
	return other, true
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
	root, ok := rootNamespace(mesh)
	if !ok {
		return nil
	}
	if ns := namespaceWide(pas, self.namespace); ns != nil && mtlsMode(ns.spec) != "UNSET" {
		return []string{}
	}
	rootCfg := namespaceWide(pas, root)
	if rootCfg == nil || mtlsMode(rootCfg.spec) != "STRICT" {
		return []string{}
	}
	sort.Strings(strict)
	return []string{"mode " + mode + " with STRICT port(s) " + strings.Join(strict, ", ") + ", no namespace-wide mode in " +
		self.namespace + ", mesh-wide STRICT " + rootCfg.ref + ": ambient starts enforcing mTLS on those ports"}
}
