package generated

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

// targets splits an `a|b` target into its alternatives: the value may sit under either path.
func targets(target string) []string {
	var out []string
	for _, t := range strings.Split(target, "|") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// noneMatches settles SPEC_PATH_NONE_MATCHES, the absence form of SPEC_PATH_MATCHES: an object is
// hit when its path resolves and no value there matches. The AWS LBC's "apply the CRDs by hand
// under Helm" notes are a field missing from the installed CRD's crdSpecFields[], and its default
// flips are a flag missing from the controller's containers[].args[].
//
// Only an object whose path RESOLVED can be judged: an unresolved path is a projection gap, never
// "the value is absent", which would accuse every object. The subject is narrowed by objectName
// and/or objectImage; a narrowed scan that finds no subject declines, never clears. Mirrors the
// backend's GeneratedRuleEvaluator.specPathNoneMatches.
func noneMatches(inv *inventory.Inventory, d catalog.Detection) outcome {
	pattern, err := regexp.Compile(d.Value)
	if err != nil {
		return declinedFor(d.ObjectKind, "rule value is not a valid regex: "+d.Value, "")
	}
	rows, applies, _, decline := subject(inv, d)
	if decline.isDeclined {
		return decline
	}
	if !applies {
		return clear()
	}
	subj := ""
	if d.ObjectName != "" {
		subj += " named /" + d.ObjectName + "/"
	}
	if d.ObjectImage != "" {
		subj += " running " + d.ObjectImage
	}
	var scoped []row
	for _, r := range rows {
		if d.ObjectImage == "" || anyContains(images(r.spec), d.ObjectImage) {
			scoped = append(scoped, r)
		}
	}
	if len(scoped) == 0 && subj != "" {
		return declinedFor(d.ObjectKind, "no "+d.ObjectKind+subj+" is in this scan — the object this rule reads "+
			"was not collected or does not exist; absence is not clean", verifyList(d.ObjectKind))
	}
	var hits []row
	judged := 0
	for _, r := range scoped {
		var leaves []string
		resolved := false
		for _, path := range targets(d.Target) {
			for _, section := range []map[string]any{r.spec, r.status} {
				l, ok := resolveAt(section, strings.Split(path, "."))
				leaves = append(leaves, l...)
				resolved = resolved || ok
			}
		}
		if !resolved {
			continue
		}
		judged++
		hit := true
		for _, v := range leaves {
			if pattern.MatchString(v) {
				hit = false
				break
			}
		}
		if hit {
			hits = append(hits, r)
		}
	}
	if len(hits) > 0 {
		return fired(fmt.Sprintf("no value at %s matches /%s/ on %d %s object(s)%s",
			d.Target, d.Value, len(hits), d.ObjectKind, subj), refs(hits), len(hits))
	}
	if judged == 0 {
		return declinedFor(d.ObjectKind, "path "+d.Target+" is not in the collected projection of "+d.ObjectKind+subj,
			verifyList(d.ObjectKind))
	}
	return clear()
}

// resolveAt walks segments ("[]" fans out over an array) and collects the scalar leaves as text,
// with the same map-leaf reading as leavesAt. resolved reports whether the path RESOLVED: a leaf
// was reached, or a "[]" segment found an EMPTY array (present but holding nothing reads clean);
// a non-empty array whose elements all dead-end does not, so a leaf that is never projected reads
// as a gap rather than as clean. Mirrors the backend's collectAtPath.
func resolveAt(node any, segments []string) (leaves []string, resolved bool) {
	if node == nil {
		return nil, false
	}
	if len(segments) > 0 {
		if key, field, want, ok := filteredSegment(segments[0]); ok {
			// The array is there: no element passing the filter reads as "nothing matches" (resolved),
			// like an empty array; once one passes, resolution depends on its leaves.
			if _, exists := filteredArray(node, key); !exists {
				return nil, false
			}
			passed := filteredElements(node, key, field, want)
			resolved = len(passed) == 0
			for _, e := range passed {
				l, ok := resolveAt(e, segments[1:])
				leaves = append(leaves, l...)
				resolved = resolved || ok
			}
			return leaves, resolved
		}
	}
	if len(segments) == 0 {
		switch n := node.(type) {
		case []any:
			return nil, false // an array leaf must be stepped into with "[]"
		case map[string]any:
			if n == nil {
				return nil, false
			}
		}
		return leavesAt(node, nil), true
	}
	m, ok := node.(map[string]any)
	if !ok || m == nil {
		return nil, false
	}
	seg := segments[0]
	each := strings.HasSuffix(seg, "[]")
	child, ok := m[strings.TrimSuffix(seg, "[]")]
	if !ok || child == nil {
		return nil, false
	}
	if !each {
		return resolveAt(child, segments[1:])
	}
	list, ok := child.([]any)
	if !ok {
		return nil, false
	}
	resolved = len(list) == 0
	for _, e := range list {
		l, ok := resolveAt(e, segments[1:])
		leaves = append(leaves, l...)
		resolved = resolved || ok
	}
	return leaves, resolved
}

func anyContains(items []string, sub string) bool {
	for _, s := range items {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ---------- CODED_CHECK ----------

// codedChecks are the checks a CODED_CHECK rule names by target: a condition across several
// fields of ONE object that the regex vocabulary cannot state. Each returns nil when the
// projection lacks what it reads (never judged), empty when clean, else what is wrong, one line
// each. Mirrors the backend's CodedChecks; catalog.CodedCheckIDs lists the same ids.
var codedChecks = map[string]func(spec map[string]any, labels map[string]string) []string{
	"karpenter-kubelet-fields-unsupported":    onSpec(karpenterKubeletUnsupported),
	"istio-app-labels-differ":                 istioAppLabelsDiffer,
	"istio-cacerts-incomplete":                onSpec(istioCacertsIncomplete),
	"istio-implicit-zipkin-tracing":           onSpec(istioImplicitZipkin),
	"istio-ztunnel-single-worker":             onSpec(istioZtunnelSingleWorker),
	"istio-dr-duplicate-subsets":              onSpec(istioDuplicateSubsets),
	"istio-se-none-targetport":                onSpec(istioNoneResolutionTargetPort),
	"istio-envoyfilter-listener-filter-merge": onSpec(istioListenerFilterMerge),
	"istio-inferencepool-endpointpicker-port": onSpec(istioInferencePoolPort),
	"external-dns-dnsendpoint-0.24-schema":    onSpec(externalDNSEndpointSchema024),

	"aws-lbc-gateway-sg-prefixes-without-source-ranges": onSpec(awsLbcSGPrefixesWithoutSourceRanges),
}

// istioAgentListCap is the agent's cap on subsets, ServiceEntry ports and EnvoyFilter patches: a list at it with no
// hit is not judged, here as in the backend, so both products settle the same rule the same way.
const istioAgentListCap = 50

// istioDuplicateSubsets: a DestinationRule with two subsets of one name (rejected from 1.22).
// Mirrors CodedChecks.duplicateSubsets.
func istioDuplicateSubsets(spec map[string]any) []string {
	subsets, ok := spec["subsets"].([]any)
	if !ok {
		return nil
	}
	seen, repeated := map[string]bool{}, map[string]bool{}
	for _, s := range subsets {
		if sm, ok := s.(map[string]any); ok {
			if name, ok := sm["name"].(string); ok {
				if seen[name] {
					repeated[name] = true
				}
				seen[name] = true
			}
		}
	}
	if len(repeated) > 0 {
		names := make([]string, 0, len(repeated))
		for n := range repeated {
			names = append(names, n)
		}
		sort.Strings(names)
		return []string{"subset name repeated: " + strings.Join(names, ", ")}
	}
	if len(subsets) >= istioAgentListCap {
		return nil
	}
	return []string{}
}

// istioNoneResolutionTargetPort: resolution NONE (or unset) and a targetPort on a port — honoured from 1.22.
// Mirrors CodedChecks.noneResolutionTargetPort.
func istioNoneResolutionTargetPort(spec map[string]any) []string {
	ports, ok := spec["ports"].([]any)
	if !ok {
		return nil
	}
	resolution, set := spec["resolution"]
	if set && resolution != nil && resolution != "NONE" {
		return []string{}
	}
	var withTarget []string
	for _, p := range ports {
		if pm, ok := p.(map[string]any); ok && pm["targetPort"] != nil {
			withTarget = append(withTarget, fmt.Sprint(pm["number"]))
		}
	}
	if len(withTarget) > 0 {
		r := "NONE"
		if !set || resolution == nil {
			r = "unset (NONE)"
		}
		return []string{"resolution " + r + " and a targetPort on port " + strings.Join(withTarget, ", ") +
			": 1.22 starts sending to the targetPort"}
	}
	if len(ports) >= istioAgentListCap {
		return nil
	}
	return []string{}
}

// istioListenerFilterMerge: one patch with applyTo LISTENER_FILTER and operation MERGE (scoped from 1.32).
// Mirrors CodedChecks.listenerFilterMerge.
func istioListenerFilterMerge(spec map[string]any) []string {
	patches, ok := spec["configPatches"].([]any)
	if !ok {
		return nil
	}
	hits := []string{}
	for i, p := range patches {
		if pm, ok := p.(map[string]any); ok && pm["applyTo"] == "LISTENER_FILTER" && pm["operation"] == "MERGE" {
			hits = append(hits, fmt.Sprintf("configPatches[%d] LISTENER_FILTER MERGE", i))
		}
	}
	if len(hits) > 0 {
		return hits
	}
	if len(patches) >= istioAgentListCap {
		return nil
	}
	return []string{}
}

// istioInferencePoolPort: a pool in the alpha group (istiod reads only the GA group from 1.28), on the pre-v1
// portNumber, or a Service picker without port.number. Mirrors CodedChecks.inferencePoolPort.
func istioInferencePoolPort(spec map[string]any) []string {
	group, ok := spec["apiGroup"].(string)
	if !ok {
		return nil
	}
	if group == "inference.networking.x-k8s.io" {
		return []string{"inference.networking.x-k8s.io/v1alpha2 pool: istiod reads only inference.networking.k8s.io/v1 from 1.28"}
	}
	if group != "inference.networking.k8s.io" {
		return []string{}
	}
	if spec["portNumberSet"] == true {
		return []string{"endpointPickerRef.portNumber: replaced by endpointPickerRef.port.number"}
	}
	if spec["ref"] == "none" {
		return []string{"no endpointPickerRef"}
	}
	if kind := spec["kind"]; (kind == "unset" || kind == "Service") && spec["portSet"] == false {
		return []string{fmt.Sprintf("endpointPickerRef of kind %v without port.number: 9002 is no longer inferred", kind)}
	}
	return []string{}
}

// tracingProviderTypes are the meshConfig extension-provider kinds that are tracers.
var tracingProviderTypes = map[string]bool{"zipkin": true, "opentelemetry": true, "datadog": true, "lightstep": true,
	"skywalking": true, "stackdriver": true, "opencensus": true}

// istioImplicitZipkin: Istio 1.22 stops sending traces to zipkin.istio-system:9411 when the mesh names no tracer.
// Tracing on, no defaultConfig.tracing tracer, no default tracing provider and no tracing-type extension provider.
// Mirrors CodedChecks.implicitZipkin.
func istioImplicitZipkin(spec map[string]any) []string {
	mesh, ok := spec["istioMesh"].(map[string]any)
	if !ok {
		return nil
	}
	on, ok := mesh["enableTracing"].(bool)
	if !ok {
		return nil
	}
	if !on || mesh["legacyTracingType"] != nil {
		return []string{}
	}
	if d, ok := mesh["defaultTracingProviders"].([]any); ok && len(d) > 0 {
		return []string{}
	}
	if eps, ok := mesh["extensionProviders"].([]any); ok {
		for _, ep := range eps {
			if m, ok := ep.(map[string]any); ok {
				if t, _ := m["type"].(string); tracingProviderTypes[t] {
					return []string{}
				}
			}
		}
	}
	return []string{"tracing is on and the mesh names no tracer (no defaultConfig.tracing, no default tracing provider," +
		" no tracing extension provider): traces went to zipkin.istio-system:9411 by default"}
}

var (
	ztunnelImage = regexp.MustCompile(`(^|/)ztunnel([:@][^/]*)?$`)
	cpuQuantity  = regexp.MustCompile(`^(\d+(?:\.\d+)?)(m?)$`)
)

// istioZtunnelSingleWorker: Istio 1.31 ztunnel runs as many worker threads as its CPU limit rounded up; a limit of
// one core or less without ZTUNNEL_WORKER_THREADS drops it from two threads to one. Mirrors
// CodedChecks.ztunnelSingleWorker.
func istioZtunnelSingleWorker(spec map[string]any) []string {
	containers, ok := spec["containers"].([]any)
	if !ok {
		return nil
	}
	for _, o := range containers {
		c, ok := o.(map[string]any)
		if !ok {
			continue
		}
		if image, _ := c["image"].(string); !ztunnelImage.MatchString(image) {
			continue
		}
		if env, ok := c["env"].([]any); ok {
			for _, e := range env {
				if em, ok := e.(map[string]any); ok && em["name"] == "ZTUNNEL_WORKER_THREADS" {
					return []string{}
				}
			}
		}
		res, _ := c["resources"].(map[string]any)
		limits, _ := res["limits"].(map[string]any)
		limit, ok := limits["cpu"]
		if !ok || limit == nil {
			return []string{}
		}
		text := strings.TrimSpace(fmt.Sprint(limit))
		m := cpuQuantity.FindStringSubmatch(text)
		if m == nil {
			return nil
		}
		v, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return nil
		}
		if m[2] == "" {
			v *= 1000
		}
		if v <= 1000 {
			return []string{"limits.cpu=" + text + " and no ZTUNNEL_WORKER_THREADS: one worker thread from 1.31 (two before)"}
		}
		return []string{}
	}
	return []string{}
}

// istioCacertsIncomplete: istiod 1.26.1 / 1.27 refuses to start on a partial plug-in CA bundle in
// the cacerts Secret. The kubernetes.io/tls layout (tls.crt present) needs tls.key and ca.crt; istiod's
// own needs all four *.pem once any is present; none of them is no bundle (self-signed CA, clean).
// Reads key NAMES only. Mirrors CodedChecks.cacertsIncomplete.
func istioCacertsIncomplete(spec map[string]any) []string {
	raw, ok := spec["keys"].([]any)
	if !ok {
		return nil
	}
	keys := map[string]bool{}
	for _, k := range raw {
		if s, ok := k.(string); ok {
			keys[s] = true
		}
	}
	required := []string{"ca-cert.pem", "ca-key.pem", "root-cert.pem", "cert-chain.pem"}
	if keys["tls.crt"] {
		required = []string{"tls.crt", "tls.key", "ca.crt"}
	} else {
		any := false
		for _, f := range required {
			any = any || keys[f]
		}
		if !any {
			return []string{}
		}
	}
	var missing []string
	for _, f := range required {
		if !keys[f] {
			missing = append(missing, f)
		}
	}
	if len(missing) == 0 {
		return []string{}
	}
	return []string{"missing " + strings.Join(missing, ", ")}
}

// awsLbcSpecKeysCap is the cap on a gateway.k8s.aws row's specKeys, in the agent and in
// inventory.projectAwsLbcLoadBalancerConfiguration: a list at it may be cut, so it proves no absence.
const awsLbcSpecKeysCap = 64

// awsLbcSGPrefixesWithoutSourceRanges: AWS Load Balancer Controller 3.8 gives a Gateway's managed
// security group 0.0.0.0/0 and ::/0 only when neither sourceRanges nor securityGroupPrefixes is set,
// so a LoadBalancerConfiguration naming prefix lists alone loses them on upgrade. Reads the
// top-level spec key NAMES only. Mirrors CodedChecks.sgPrefixesWithoutSourceRanges.
func awsLbcSGPrefixesWithoutSourceRanges(spec map[string]any) []string {
	raw, ok := spec["specKeys"].([]any)
	if !ok || len(raw) >= awsLbcSpecKeysCap {
		return nil
	}
	keys := map[string]bool{}
	for _, k := range raw {
		if s, ok := k.(string); ok {
			keys[s] = true
		}
	}
	if !keys["securityGroupPrefixes"] || keys["sourceRanges"] || keys["securityGroups"] {
		return []string{}
	}
	why := "securityGroupPrefixes without sourceRanges: the managed security group loses 0.0.0.0/0 and ::/0 on 3.8"
	if keys["disableSecurityGroup"] {
		why += " (disableSecurityGroup is set — when true on an NLB Gateway there is no security group and nothing changes)"
	}
	return []string{why}
}

// onSpec adapts a check that reads only the projected spec.
func onSpec(check func(spec map[string]any) []string) func(map[string]any, map[string]string) []string {
	return func(spec map[string]any, _ map[string]string) []string { return check(spec) }
}

// istioAppLabelsDiffer: a pod whose app and app.kubernetes.io/name labels are both set and differ —
// Istio 1.30.8 / 1.31.4 move its source_app / destination_app metric labels from the second to the
// first. Labels are on every row, so it always judges. Mirrors CodedChecks.appLabelsDiffer.
func istioAppLabelsDiffer(_ map[string]any, labels map[string]string) []string {
	app, okApp := labels["app"]
	name, okName := labels["app.kubernetes.io/name"]
	if !okApp || !okName || app == name {
		return []string{}
	}
	return []string{"app=" + app + " but app.kubernetes.io/name=" + name}
}

// codedCheck runs the check a rule names on every object of its kind. Mirrors the backend's
// GeneratedRuleEvaluator.codedCheck.
func codedCheck(inv *inventory.Inventory, d catalog.Detection) outcome {
	check := codedChecks[d.Target]
	oc, isObject := objectChecks[d.Target]
	if check == nil && !isObject {
		return declinedFor(d.ObjectKind, "no coded check named "+d.Target, "")
	}
	rows, applies, _, decline := subject(inv, d)
	if decline.isDeclined {
		return decline
	}
	if !applies {
		return clear()
	}
	if len(rows) == 0 && d.ObjectName != "" {
		return declinedFor(d.ObjectKind, "no "+d.ObjectKind+" named /"+d.ObjectName+"/ was found, and this rule "+
			"asks about that object's content; absence is not clean", verifyList(d.ObjectKind))
	}
	var hits []row
	var why []string
	unjudged := 0
	var joined joinedRows
	if isObject {
		joined = joinedFrom(inv)
	}
	for _, r := range rows {
		var found []string
		if isObject {
			found = oc.check(r, joined)
		} else {
			found = check(r.spec, r.labels)
		}
		if found == nil {
			unjudged++
			continue
		}
		if len(found) == 0 {
			continue
		}
		hits = append(hits, r)
		if len(why) < 5 {
			why = append(why, r.ref+": "+strings.Join(found, "; "))
		}
	}
	if len(hits) > 0 {
		evidence := "coded check " + d.Target + " — " + strings.Join(why, " · ")
		if len(hits) > len(why) {
			evidence += fmt.Sprintf(" (%d objects affected; first %d described)", len(hits), len(why))
		}
		return fired(evidence, refs(hits), len(hits))
	}
	if unjudged > 0 {
		reason := fmt.Sprintf("%d of %d %s lack the fields coded check %s reads", unjudged, len(rows), d.ObjectKind, d.Target)
		if isObject && len(oc.joins) > 0 {
			var kinds []string
			for _, j := range oc.joins {
				if !contains(kinds, j.kind) {
					kinds = append(kinds, j.kind)
				}
			}
			reason += ", or a kind it joins (" + strings.Join(kinds, ", ") + ") could not be read"
		}
		return declinedFor(d.ObjectKind, reason, verifyList(d.ObjectKind))
	}
	return clear()
}

// mappedKubelet is every spec.kubelet field Karpenter 1.15's validateKubeletFieldsSupported lets a
// non-AL2023 family keep.
var mappedKubelet = map[string]bool{
	"clusterDNS": true, "maxPods": true, "podsPerCore": true, "systemReserved": true, "kubeReserved": true,
	"evictionHard": true, "evictionSoft": true, "evictionSoftGracePeriod": true, "evictionMaxPodGracePeriod": true,
	"imageGCHighThresholdPercent": true, "imageGCLowThresholdPercent": true, "cpuCFSQuota": true,
}

// karpenterKubeletUnsupported is what Karpenter 1.15 rejects on a projected EC2NodeClass: kubelet
// fields outside mappedKubelet, podsPerCore on Bottlerocket, more than one clusterDNS entry. The
// family is amiFamily, else the alias family. Empty for AL2023, Custom, no kubelet, or a family
// the spec does not name; nil when the row carries no kubeletKeys. Mirrors the backend's
// KarpenterPrRules.unsupportedKubeletInProjection.
func karpenterKubeletUnsupported(spec map[string]any) []string {
	if spec == nil {
		return nil
	}
	keyList, ok := spec["kubeletKeys"].([]any)
	if !ok {
		return nil
	}
	family := ""
	if f, _ := spec["amiFamily"].(string); strings.TrimSpace(f) != "" {
		family = strings.ToLower(f)
	} else if a, _ := spec["amiAliasFamily"].(string); strings.TrimSpace(a) != "" {
		family = strings.ToLower(a)
	}
	keys := map[string]bool{}
	for _, k := range keyList {
		if s, ok := k.(string); ok {
			keys[s] = true
		}
	}
	if family == "" || len(keys) == 0 || family == "al2023" || family == "custom" {
		return []string{}
	}
	var unmapped []string
	for k := range keys {
		if !mappedKubelet[k] || (k == "podsPerCore" && family == "bottlerocket") {
			unmapped = append(unmapped, k)
		}
	}
	sort.Strings(unmapped)
	out := []string{}
	if len(unmapped) > 0 {
		out = append(out, "spec.kubelet sets "+strings.Join(unmapped, ", ")+", which this family does not apply")
	}
	if keys["clusterDNS"] {
		n := 1
		switch c := spec["kubeletClusterDnsCount"].(type) {
		case int:
			n = c
		case float64:
			n = int(c)
		}
		if n > 1 {
			out = append(out, fmt.Sprintf("spec.kubelet.clusterDNS has %d entries; this family accepts one", n))
		}
	}
	if len(out) > 0 {
		out[0] = "AMI family " + family + ": " + out[0]
	}
	return out
}
