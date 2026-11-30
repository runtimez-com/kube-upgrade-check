package generated

import (
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Istio rules phase 4b: checks on the agent's 0.4.181 rows — Gateway API Gateways (kind GatewayAPIGateway),
// ListenerSets, DestinationRule exportTo — and the istiod switches that opt out of three earlier rules. Mirrors the
// backend's IstioJoinChecks; same contract (nil = not judged, empty = clean, else one line per problem).

var (
	istiodJoin       = joinRef{kind: "Deployment", nameRegex: "^istiod(-[a-z0-9-]+)?$"}
	gatewayAPIJoin   = joinRef{kind: "GatewayAPIGateway"}
	listenerSetJoin  = joinRef{kind: "ListenerSet"}
	weJoin           = joinRef{kind: "WorkloadEntry"}
	drJoin           = joinRef{kind: "DestinationRule"}
	meshController   = "istio.io/mesh-controller"
	istioGatewayCtrl = "istio.io/gateway-controller"
	agentGatewayCtrl = "istio.io/agentgateway-controller"
)

func init() {
	objectChecks["istio-waypoint-without-use-waypoint-label"] = objectCheck{
		[]joinRef{namespaceJoin, serviceJoin, seJoin, weJoin, podJoin}, istioWaypointWithoutUseWaypointLabel}
	objectChecks["istio-gateway-pods-unexpected-serviceaccount"] = objectCheck{[]joinRef{podJoin}, istioGatewayPodsUnexpectedSA}
	objectChecks["istio-listenerset-listener-conflict"] = objectCheck{[]joinRef{gatewayAPIJoin, listenerSetJoin}, istioListenerSetConflict}
	objectChecks["istio-destinationrule-exportto-no-merge"] = objectCheck{[]joinRef{drJoin, istiodJoin}, istioDestinationRuleExportToNoMerge}
	// the opt-outs read istiod's env
	for _, id := range []string{"istio-tlsroute-tls-listener", "istio-host-defined-in-several-namespaces", "istio-duplicate-host-across-namespaces"} {
		oc := objectChecks[id]
		oc.joins = append(append([]joinRef{}, oc.joins...), istiodJoin)
		objectChecks[id] = oc
	}
}

// goBoolToken is strconv.ParseBool; known false for "unset" / "other" / "fromRef".
func goBoolToken(v any) (value, known bool) {
	switch js(v) {
	case "1", "t", "T", "TRUE", "true", "True":
		return true, true
	case "0", "f", "F", "FALSE", "false", "False":
		return false, true
	}
	return false, false
}

// everyIstiodSets: every istiod's istioEnv sets flag to value. False when istiod could not be read, none was found, or
// a row predates the flag — an opt-out that cannot be seen is not assumed.
func everyIstiodSets(joined joinedRows, flag string, value bool) bool {
	if joined == nil {
		return false
	}
	deployments := joined(istiodJoin)
	if deployments == nil {
		return false
	}
	seen := 0
	for _, d := range deployments {
		if d.spec == nil {
			return false
		}
		for _, c := range jmaps(d.spec["containers"]) {
			env := jm(c["istioEnv"])
			if env == nil {
				continue
			}
			v, known := goBoolToken(env[flag])
			if !known || v != value {
				return false
			}
			seen++
		}
	}
	return seen > 0
}

// ── waypoint attachment (1.22) ──

func usesWaypoint(labels map[string]string, ns, wpName, wpNs string) bool {
	if labels["istio.io/use-waypoint"] != wpName {
		return false
	}
	target := labels["istio.io/use-waypoint-namespace"]
	if target == "" {
		target = ns
	}
	return target == wpNs
}

func istioWaypointWithoutUseWaypointLabel(self row, joined joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	if _, ok := jint(spec["projection"]); !ok {
		return nil
	}
	if js(spec["controllerName"]) != meshController {
		return []string{}
	}
	name, ns := self.name, self.namespace
	// fetchWaypointForService / fetchWaypointForWorkload @1.22.0: istio.io/waypoint-for (unset = service) decides which
	// labels attach — a Service's or ServiceEntry's for service / all, a Pod's or WorkloadEntry's for workload / all;
	// a Namespace label attaches either
	traffic := self.labels["istio.io/waypoint-for"]
	if traffic == "" {
		traffic = "service"
	}
	forServices := traffic == "service" || traffic == "all"
	forWorkloads := traffic == "workload" || traffic == "all"
	if traffic == "none" {
		return []string{}
	}
	if !forServices && !forWorkloads {
		return []string{"istio.io/waypoint-for=" + traffic + " is not service, workload, all or none: from 1.22 nothing attaches to this waypoint"}
	}
	nss, services, entries, wes := joined(namespaceJoin), joined(serviceJoin), joined(seJoin), joined(weJoin)
	if nss == nil || services == nil || entries == nil || wes == nil {
		return nil
	}
	for _, n := range nss {
		if usesWaypoint(n.labels, n.name, name, ns) {
			return []string{}
		}
	}
	attached := func(rows []row) bool {
		for _, o := range rows {
			if usesWaypoint(o.labels, o.namespace, name, ns) {
				return true
			}
		}
		return false
	}
	if forServices && (attached(services) || attached(entries)) {
		return []string{}
	}
	if forWorkloads {
		if attached(wes) {
			return []string{}
		}
		pods := joined(podJoin)
		if pods == nil {
			return nil
		}
		if attached(pods) {
			return []string{}
		}
	}
	which := "Namespace, Service, ServiceEntry, Pod or WorkloadEntry"
	if !forWorkloads {
		which = "Namespace, Service or ServiceEntry (it takes " + traffic + " traffic, so Pod labels do not attach)"
	} else if !forServices {
		which = "Namespace, Pod or WorkloadEntry (it takes workload traffic, so Service and ServiceEntry labels do not attach)"
	}
	note := ""
	if sa := js(spec["forServiceAccountAnnotation"]); sa != "" {
		note = " (it carries istio.io/for-service-account=" + sa + ", which 1.22 ignores)"
	}
	return []string{"no " + which + " is labelled istio.io/use-waypoint=" + name +
		note + ": from 1.22 traffic bypasses this waypoint"}
}

// ── Gateway API TLS secrets and the gateway's ServiceAccount (1.28) ──

func istioGatewayPodsUnexpectedSA(self row, joined joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	if _, ok := spec["listeners"].([]any); !ok {
		return nil
	}
	if js(spec["controllerName"]) != istioGatewayCtrl {
		return []string{}
	}
	// IsManaged (conversion.go @1.28.0): no address, or exactly one IPAddress; anything else is a manual gateway
	if types := jl(spec["addressTypes"]); jtrue(spec["addressesTruncated"]) || len(types) > 1 || len(types) == 1 && js(types[0]) != "IPAddress" {
		return []string{}
	}
	withCerts := 0
	for _, l := range jmaps(spec["listeners"]) {
		if n, ok := jint(l["certificateRefCount"]); ok && n > 0 {
			withCerts++
		}
	}
	if withCerts == 0 {
		if jtrue(spec["listenersTruncated"]) {
			return nil
		}
		return []string{}
	}
	annotated := js(spec["serviceAccountAnnotation"])
	if annotated == "other" {
		return nil
	}
	expected := annotated
	if expected == "" {
		expected = self.name + "-" + js(spec["gatewayClassName"])
	}
	pods := joined(joinRef{kind: "Pod", namespace: self.namespace})
	if pods == nil {
		return nil
	}
	accounts := map[string]bool{}
	gatewayPods := 0
	for _, p := range pods {
		if p.namespace != self.namespace || p.labels["gateway.networking.k8s.io/gateway-name"] != self.name {
			continue
		}
		gatewayPods++
		sa := ""
		if p.spec != nil {
			sa = js(p.spec["serviceAccountName"])
		}
		if sa == "" {
			return nil
		}
		if sa != expected {
			accounts[sa] = true
		}
	}
	if gatewayPods == 0 {
		return nil
	}
	if len(accounts) == 0 {
		return []string{}
	}
	var list []string
	for a := range accounts {
		list = append(list, a)
	}
	sort.Strings(list)
	return []string{"its pods run as ServiceAccount " + strings.Join(list, ", ") + ": from 1.28 istiod serves the certificates of its " +
		strconv.Itoa(withCerts) + " listener(s) with certificateRefs only to " + expected}
}

// ── ListenerSet conflicts (1.30.4) ──

type mergedListener struct {
	owner, name, protocol, hostname string
	port                            int
}

func listenerPort(l map[string]any) int {
	if n, ok := jint(l["port"]); ok && n != 0 {
		return n
	}
	switch js(l["protocol"]) {
	case "HTTP":
		return 80
	case "HTTPS":
		return 443
	}
	return 0
}

func tcpUDP(p string) bool   { return p == "TCP" || p == "UDP" }
func httpLike(p string) bool { return p == "HTTP" || p == "HTTPS" || p == "TLS" }

func listenersDistinct(a, b mergedListener) bool {
	if a.port != b.port {
		return true
	}
	if tcpUDP(a.protocol) && httpLike(b.protocol) || httpLike(a.protocol) && tcpUDP(b.protocol) {
		return false
	}
	if tcpUDP(a.protocol) && tcpUDP(b.protocol) {
		return false
	}
	if httpLike(a.protocol) && httpLike(b.protocol) {
		return a.hostname != b.hostname
	}
	return a.protocol != b.protocol
}

func listenerConflictReason(a, b mergedListener) string {
	if tcpUDP(a.protocol) && tcpUDP(b.protocol) || a.protocol != b.protocol {
		return "ProtocolConflict"
	}
	return "HostnameConflict"
}

// allowsListenerSetFrom: allowed, known (a Selector is not judged).
func allowsListenerSetFrom(parent map[string]any, parentNs, lsNs string) (allowed, known bool) {
	switch js(parent["allowedListenersFrom"]) {
	case "All":
		return true, true
	case "Same":
		return parentNs == lsNs, true
	case "None", "unset":
		return false, true
	}
	return false, false
}

func addMerged(out []mergedListener, owner string, listeners any) []mergedListener {
	for _, l := range jmaps(listeners) {
		host := js(l["hostname"])
		if host == "" {
			host = "*"
		}
		out = append(out, mergedListener{owner: owner, name: js(l["name"]), protocol: js(l["protocol"]), hostname: host, port: listenerPort(l)})
	}
	return out
}

func istioListenerSetConflict(self row, joined joinedRows) []string {
	spec := self.spec
	if spec == nil {
		return nil
	}
	if _, ok := spec["listeners"].([]any); !ok {
		return nil
	}
	ref := jm(spec["parentRef"])
	if ref == nil {
		return nil
	}
	if g := js(ref["group"]); g != "" && g != "gateway.networking.k8s.io" {
		return []string{}
	}
	if k := js(ref["kind"]); k != "" && k != "Gateway" {
		return []string{}
	}
	parentNs := js(ref["namespace"])
	if parentNs == "" {
		parentNs = self.namespace
	}
	parentName := js(ref["name"])
	if parentName == "" {
		return nil
	}
	gateways := joined(joinRef{kind: "GatewayAPIGateway", namespace: parentNs})
	if gateways == nil {
		return nil
	}
	var parent *row
	for i := range gateways {
		if gateways[i].name == parentName && gateways[i].namespace == parentNs {
			parent = &gateways[i]
			break
		}
	}
	if parent == nil {
		for _, g := range gateways {
			if g.spec != nil && jtrue(g.spec["namespaceListTruncated"]) {
				return nil
			}
		}
		return []string{}
	}
	if parent.spec == nil {
		return nil
	}
	if c := js(parent.spec["controllerName"]); c != istioGatewayCtrl && c != agentGatewayCtrl {
		return []string{}
	}
	mine, known := allowsListenerSetFrom(parent.spec, parentNs, self.namespace)
	if !known {
		return nil
	}
	if !mine {
		return []string{}
	}
	sets := joined(listenerSetJoin)
	if sets == nil {
		return nil
	}
	type attachedSet struct {
		r       row
		created time.Time
	}
	var attached []attachedSet
	selfSeen := false
	for _, ls := range sets {
		var r map[string]any
		if ls.spec != nil {
			r = jm(ls.spec["parentRef"])
		}
		if r == nil {
			if ls.ref == self.ref {
				continue
			}
			return nil
		}
		rNs := js(r["namespace"])
		if rNs == "" {
			rNs = ls.namespace
		}
		if js(r["name"]) != parentName || rNs != parentNs {
			continue
		}
		if k := js(r["kind"]); k != "" && k != "Gateway" {
			continue
		}
		allowed, known := allowsListenerSetFrom(parent.spec, parentNs, ls.namespace)
		if !known {
			return nil
		}
		if !allowed {
			continue
		}
		created, ok := createdOf(ls)
		if _, isList := ls.spec["listeners"].([]any); !ok || !isList {
			return nil
		}
		if ls.ref == self.ref {
			selfSeen = true
		}
		attached = append(attached, attachedSet{ls, created})
	}
	if !selfSeen {
		return nil
	}
	sort.SliceStable(attached, func(i, j int) bool {
		if !attached[i].created.Equal(attached[j].created) {
			return attached[i].created.Before(attached[j].created)
		}
		return attached[i].r.ref < attached[j].r.ref
	})
	ordered := addMerged(nil, "Gateway "+parent.ref, parent.spec["listeners"])
	for _, a := range attached {
		ordered = addMerged(ordered, "ListenerSet "+a.r.ref, a.r.spec["listeners"])
	}
	selfOwner := "ListenerSet " + self.ref
	var accepted []mergedListener
	hits := []string{}
	for _, m := range ordered {
		var prior *mergedListener
		for i := range accepted {
			if !listenersDistinct(m, accepted[i]) {
				prior = &accepted[i]
				break
			}
		}
		if prior == nil {
			accepted = append(accepted, m)
			continue
		}
		if m.owner == selfOwner {
			hits = append(hits, "listener "+m.name+" ("+m.protocol+" "+strconv.Itoa(m.port)+" "+m.hostname+") conflicts with "+
				prior.owner+" listener "+prior.name+" ("+listenerConflictReason(m, *prior)+"): rejected from 1.30.4")
		}
	}
	if len(hits) > 0 {
		return hits
	}
	truncated := jtrue(parent.spec["listenersTruncated"])
	for _, a := range attached {
		truncated = truncated || jtrue(a.r.spec["listenersTruncated"])
	}
	if truncated {
		return nil
	}
	return []string{}
}

// ── DestinationRule exportTo merge (1.24) ──

type mergeRule struct {
	r        row
	host     string
	exportTo map[string]bool
	selector map[string]any
	created  time.Time
	known    bool
}

func toMergeRule(o row) (mergeRule, bool) {
	spec := o.spec
	if spec == nil || jtrue(spec["exportToTruncated"]) {
		return mergeRule{}, false
	}
	et, ok := spec["exportTo"].([]any)
	host := js(spec["host"])
	if !ok || host == "" {
		return mergeRule{}, false
	}
	var selector map[string]any
	if jtrue(spec["workloadSelectorSet"]) {
		selector = jm(spec["workloadSelectorLabels"])
		if selector == nil {
			return mergeRule{}, false
		}
	}
	exportTo := map[string]bool{}
	if selector != nil {
		exportTo["."] = true
	} else {
		for _, e := range et {
			if s := js(e); s != "" {
				exportTo[s] = true
			}
		}
	}
	created, known := createdOf(o)
	return mergeRule{o, resolveHost(host, o.namespace), exportTo, selector, created, known}, true
}

func sameMergeBucket(a, b mergeRule, ns string) bool {
	local := func(d mergeRule) bool {
		return len(d.exportTo) == 0 || d.exportTo["*"] || d.exportTo["."] || d.exportTo[ns]
	}
	exported := func(d mergeRule) bool {
		return !(len(d.exportTo) == 1 && (d.exportTo["."] || d.exportTo[ns]))
	}
	return local(a) && local(b) || exported(a) && exported(b)
}

// mergeOrderLess: sortConfigBySelectorAndCreationTime @1.24.0.
func mergeOrderLess(a, b mergeRule) bool {
	if (a.selector != nil) != (b.selector != nil) {
		return a.selector != nil
	}
	if !a.created.Equal(b.created) {
		return a.created.Before(b.created)
	}
	if a.r.name != b.r.name {
		return a.r.name < b.r.name
	}
	return a.r.namespace < b.r.namespace
}

func stillMerges(earlier, later mergeRule) bool {
	if reflect.DeepEqual(earlier.exportTo, later.exportTo) {
		return true
	}
	if len(earlier.exportTo) == 0 {
		return false
	}
	for e := range earlier.exportTo {
		if !later.exportTo[e] {
			return false
		}
	}
	return true
}

func fmtExportTo(set map[string]bool) string {
	if len(set) == 0 {
		return "(unset)"
	}
	var l []string
	for e := range set {
		l = append(l, e)
	}
	sort.Strings(l)
	return "[" + strings.Join(l, ", ") + "]"
}

func istioDestinationRuleExportToNoMerge(self row, joined joinedRows) []string {
	me, ok := toMergeRule(self)
	if !ok {
		return nil
	}
	rows := joined(joinRef{kind: "DestinationRule", namespace: self.namespace})
	if rows == nil {
		return nil
	}
	unknown := !me.known
	var peers []mergeRule
	for _, o := range rows {
		if o.ref == self.ref || o.spec == nil || o.namespace != self.namespace || resolveHost(js(o.spec["host"]), o.namespace) != me.host {
			continue
		}
		d, ok := toMergeRule(o)
		if !ok || !d.known {
			unknown = true
			continue
		}
		peers = append(peers, d)
	}
	hits := []string{}
	if !unknown {
		for _, other := range peers {
			if me.selector != nil && other.selector != nil && !reflect.DeepEqual(me.selector, other.selector) {
				continue
			}
			if !sameMergeBucket(me, other, self.namespace) {
				continue
			}
			earlier, later := me, other
			if mergeOrderLess(other, me) {
				earlier, later = other, me
			}
			if stillMerges(earlier, later) {
				continue
			}
			hits = append(hits, "same host "+me.host+" as "+other.r.ref+" with exportTo "+fmtExportTo(me.exportTo)+" vs "+
				fmtExportTo(other.exportTo)+": merged before 1.24, kept apart from 1.24")
		}
	}
	if len(hits) > 0 {
		if everyIstiodSets(joined, "ENABLE_ENHANCED_DESTINATIONRULE_MERGE", false) {
			return []string{}
		}
		return hits
	}
	if unknown {
		return nil
	}
	return []string{}
}
