package generated

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/cluster"
	"github.com/runtimez-com/kube-upgrade-check/internal/eval/addons"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

func karpenterHop() Hops {
	return Hops{"karpenter": addons.Hop{AddonID: "karpenter", InstalledVersion: "1.14.0", RequiredVersion: "1.15.1", Reason: addons.HopK8sSupport}}
}

func lbcHop(installed, required string) Hops {
	return Hops{"aws-load-balancer-controller": addons.Hop{AddonID: "aws-load-balancer-controller",
		InstalledVersion: installed, RequiredVersion: required, Reason: addons.HopCurrency}}
}

// nodeClass is an EC2NodeClass row as projectEC2NodeClass writes it.
func nodeClass(name, family, alias string, dns int, kubelet ...string) inventory.CustomResource {
	keys := []any{}
	for _, k := range kubelet {
		keys = append(keys, k)
	}
	return inventory.CustomResource{Kind: "EC2NodeClass", Name: name, Spec: map[string]any{
		"amiFamily": family, "amiAliasFamily": alias, "kubeletKeys": keys, "kubeletClusterDnsCount": dns}}
}

// `a|b`: a Bottlerocket pool picked by alias alone (amiFamily empty) opens the RAID0 gate, and
// only that pool is named.
func TestAlternativeFieldTargetMatchesEitherField(t *testing.T) {
	r := sourced("karpenter", "raid", "1.1", catalog.Detection{Kind: catalog.DetectSpecFieldEquals, ObjectKind: "EC2NodeClass",
		Target: "instanceStorePolicy", Value: "RAID0"})
	r.Gate = &catalog.Gate{Kind: catalog.DetectSpecFieldEquals, ObjectKind: "EC2NodeClass", Target: "amiFamily|amiAliasFamily",
		Value: "Bottlerocket", Reason: "only Bottlerocket nodes are affected"}
	hops := Hops{"karpenter": addons.Hop{AddonID: "karpenter", InstalledVersion: "1.0.0", RequiredVersion: "1.2.0", Reason: addons.HopK8sSupport}}
	in := inv()
	in.CRs["EC2NodeClass"] = []inventory.CustomResource{
		{Kind: "EC2NodeClass", Name: "br-alias", Spec: map[string]any{"amiFamily": "", "amiAliasFamily": "bottlerocket", "instanceStorePolicy": "RAID0"}},
		{Kind: "EC2NodeClass", Name: "al2023", Spec: map[string]any{"amiFamily": "", "amiAliasFamily": "al2023", "instanceStorePolicy": "RAID0"}},
	}
	findings, _ := Analyze(in, nil, "1.35", "1.36", cat(r), hops)
	f := byRule(findings, "rtz-karpenter-1.1-raid")
	if f == nil || len(f.AffectedResources) != 1 || f.AffectedResources[0] != "br-alias" {
		t.Fatalf("the alias-only Bottlerocket class must open the gate and be the only one named: %+v", f)
	}
	// The plain field still answers on its own.
	in.CRs["EC2NodeClass"] = []inventory.CustomResource{
		{Kind: "EC2NodeClass", Name: "br", Spec: map[string]any{"amiFamily": "Bottlerocket", "amiAliasFamily": "", "instanceStorePolicy": "RAID0"}},
	}
	findings, _ = Analyze(in, nil, "1.35", "1.36", cat(r), hops)
	if f := byRule(findings, "rtz-karpenter-1.1-raid"); f == nil || f.AffectedResources[0] != "br" {
		t.Fatalf("amiFamily must still open the gate: %+v", f)
	}
	// And Wants keeps both fields when a projection is in play.
	if keep := Wants(cat(r), "1.35", "1.36", hops)["EC2NodeClass"].Keep; !contains(keep, "amiFamily") || !contains(keep, "amiAliasFamily") {
		t.Errorf("both alternatives must be kept: %v", keep)
	}
}

func TestKarpenterKubeletCodedCheck(t *testing.T) {
	cases := []struct {
		name string
		spec map[string]any
		want []string // nil = unjudged
	}{
		{"bottlerocket by alias, unmapped field and podsPerCore", nodeClass("x", "", "bottlerocket", 0, "podsPerCore", "maxPods", "cpuManagerPolicy").Spec,
			[]string{"AMI family bottlerocket: spec.kubelet sets cpuManagerPolicy, podsPerCore, which this family does not apply"}},
		{"amiFamily wins over the alias", nodeClass("x", "AL2023", "bottlerocket", 0, "cpuManagerPolicy").Spec, []string{}},
		{"two clusterDNS entries on AL2", nodeClass("x", "AL2", "", 2, "clusterDNS").Spec,
			[]string{"AMI family al2: spec.kubelet.clusterDNS has 2 entries; this family accepts one"}},
		{"one clusterDNS entry is fine", nodeClass("x", "AL2", "", 1, "clusterDNS", "maxPods").Spec, []string{}},
		{"custom is never judged wrong", nodeClass("x", "Custom", "", 0, "cpuManagerPolicy").Spec, []string{}},
		{"no family named", nodeClass("x", "", "", 0, "cpuManagerPolicy").Spec, []string{}},
		{"no kubelet keys", nodeClass("x", "Bottlerocket", "", 0).Spec, []string{}},
		{"row without kubeletKeys is unjudged", map[string]any{"amiFamily": "Bottlerocket"}, nil},
	}
	for _, tc := range cases {
		got := karpenterKubeletUnsupported(tc.spec)
		if (got == nil) != (tc.want == nil) || strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: got %#v, want %#v", tc.name, got, tc.want)
		}
	}
}

// The SHIPPED 1.15 rule, not a look-alike: it loads, fires on the broken class only, and declines
// on rows the projection could not judge.
func TestShippedKarpenterKubeletRule(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var shipped []catalog.GeneratedRule
	for _, r := range c.GeneratedRules {
		if r.Detection.Kind == catalog.DetectCodedCheck && r.Detection.Target == "karpenter-kubelet-fields-unsupported" {
			shipped = append(shipped, r)
		}
	}
	if len(shipped) != 1 || shipped[0].SourceID != "karpenter" || shipped[0].AppliesAtVersion != "1.15" {
		t.Fatalf("want the one karpenter 1.15 coded rule, got %+v", shipped)
	}
	in := inv()
	in.CRs["EC2NodeClass"] = []inventory.CustomResource{
		nodeClass("br", "", "bottlerocket", 0, "podsPerCore"),
		nodeClass("al2023", "", "al2023", 3, "clusterDNS", "cpuManagerPolicy"),
	}
	findings, coverage := Analyze(in, nil, "1.35", "1.36", cat(shipped...), karpenterHop())
	f := byRule(findings, shipped[0].RuleID)
	if f == nil || len(f.AffectedResources) != 1 || f.AffectedResources[0] != "br" || len(coverage) != 0 {
		t.Fatalf("want br only: %+v coverage=%+v", f, coverage)
	}
	if !strings.Contains(strings.Join(f.Evidence, " "), "br: AMI family bottlerocket: spec.kubelet sets podsPerCore") {
		t.Errorf("evidence must say what is wrong: %v", f.Evidence)
	}
	in.CRs["EC2NodeClass"] = []inventory.CustomResource{{Kind: "EC2NodeClass", Name: "old", Spec: map[string]any{"amiFamily": "Bottlerocket"}}}
	findings, coverage = Analyze(in, nil, "1.35", "1.36", cat(shipped...), karpenterHop())
	if byRule(findings, shipped[0].RuleID) != nil || len(coverage) != 1 || !strings.Contains(coverage[0].Reason, "lack the fields") {
		t.Errorf("an unjudged row is a decline, never clean: findings=%+v coverage=%+v", findings, coverage)
	}
}

func controller(name string, args ...string) inventory.CustomResource {
	c := map[string]any{"name": "controller", "image": "602401143452.dkr.ecr.us-west-2.amazonaws.com/amazon/aws-load-balancer-controller:v2.13.0"}
	if args != nil {
		list := []any{}
		for _, a := range args {
			list = append(list, a)
		}
		c["args"] = list
	}
	return inventory.CustomResource{Kind: "Deployment", Namespace: "kube-system", Name: name, Spec: map[string]any{"containers": []any{c}}}
}

func TestSpecPathNoneMatches(t *testing.T) {
	r := sourced("aws-load-balancer-controller", "endpointslices", "2.14", catalog.Detection{Kind: catalog.DetectSpecPathNoneMatches,
		ObjectKind: "Deployment", ObjectImage: "/aws-load-balancer-controller", Target: "containers[].args[]|containers[].command[]",
		Value: "^--enable-endpoint-slices(=|$)"})
	hops := lbcHop("2.13.0", "2.14.1")
	run := func(rows ...inventory.CustomResource) (bool, int, string) {
		in := inv()
		in.CRs["Deployment"] = rows
		findings, coverage := Analyze(in, nil, "1.35", "1.36", cat(r), hops)
		reason := ""
		if len(coverage) > 0 {
			reason = coverage[0].Reason
		}
		return byRule(findings, r.RuleID) != nil, len(coverage), reason
	}
	other := inventory.CustomResource{Kind: "Deployment", Namespace: "app", Name: "web", Spec: map[string]any{
		"containers": []any{map[string]any{"name": "web", "image": "nginx:1.27", "args": []any{"--x"}}}}}
	if fired, gaps, _ := run(controller("aws-load-balancer-controller", "--cluster-name=c"), other); !fired || gaps != 0 {
		t.Errorf("the controller without the flag must fire (and the app Deployment is not its subject)")
	}
	if fired, gaps, _ := run(controller("aws-load-balancer-controller", "--cluster-name=c", "--enable-endpoint-slices=false")); fired || gaps != 0 {
		t.Errorf("the flag set must clear")
	}
	if fired, gaps, why := run(controller("aws-load-balancer-controller")); fired || gaps != 1 || !strings.Contains(why, "not in the collected projection") {
		t.Errorf("no args and no command is unresolved, a gap rather than clean or a hit: %v", why)
	}
	if fired, gaps, why := run(other); fired || gaps != 1 || !strings.Contains(why, "absence is not clean") {
		t.Errorf("no controller Deployment in the scan must decline: %v", why)
	}
	// A CRD's schema fields: a missing field fires; a CRD carrying it clears.
	crdRule := sourced("aws-load-balancer-controller", "crd", "3.6", catalog.Detection{Kind: catalog.DetectSpecPathNoneMatches,
		ObjectKind: "CustomResourceDefinition", ObjectName: `^(targetgroupbindings\.elbv2\.k8s\.aws)$`, Target: "crdSpecFields[]",
		Value: "^(registerTargetsWithPodAvailabilityZone)$"})
	crd := func(fields ...string) inventory.CRD {
		props := map[string]any{}
		for _, f := range fields {
			props[f] = map[string]any{"type": "string"}
		}
		return inventory.CRD{Name: "targetgroupbindings.elbv2.k8s.aws", Spec: map[string]any{"group": "elbv2.k8s.aws",
			"versions": []any{map[string]any{"name": "v1beta1", "served": true, "storage": true, "schema": map[string]any{
				"openAPIV3Schema": map[string]any{"properties": map[string]any{"spec": map[string]any{"properties": props}}}}}}}}
	}
	in := inv()
	in.Collected[inventory.CollectorCRDs] = inventory.CollectionState{OK: true}
	in.CRDs = []inventory.CRD{crd("serviceRef", "targetGroupARN")}
	findings, _ := Analyze(in, nil, "1.35", "1.36", cat(crdRule), lbcHop("3.5.0", "3.6.2"))
	if f := byRule(findings, crdRule.RuleID); f == nil || f.AffectedResources[0] != "targetgroupbindings.elbv2.k8s.aws" {
		t.Errorf("a CRD lacking the field must fire: %+v", findings)
	}
	in.CRDs = []inventory.CRD{crd("serviceRef", "registerTargetsWithPodAvailabilityZone")}
	if findings, coverage := Analyze(in, nil, "1.35", "1.36", cat(crdRule), lbcHop("3.5.0", "3.6.2")); len(findings) != 0 || len(coverage) != 0 {
		t.Errorf("an updated CRD must clear: %+v %+v", findings, coverage)
	}
}

// versions[served=true].name reads only the versions a CRD SERVES. Gateway API v1.6.3 TLSRoute keeps
// v1alpha2 declared with served: false (live rtz-eks 2026-11-13); versions[].name counted it as
// available, so a rule requiring v1alpha2 missed tlsroutes. Mirrors the backend's FILTERED_SEGMENT.
func TestFilteredSegmentReadsOnlyServedVersions(t *testing.T) {
	r := sourced("aws-load-balancer-controller", "served", "3.6", catalog.Detection{Kind: catalog.DetectSpecPathNoneMatches,
		ObjectKind: "CustomResourceDefinition", ObjectName: `^(grpcroutes|tlsroutes)\.gateway\.networking\.k8s\.io$`,
		Target: "versions[served=true].name", Value: "^v1alpha2$"})
	crd := func(name string, versions ...any) inventory.CRD {
		return inventory.CRD{Name: name, Spec: map[string]any{"group": "gateway.networking.k8s.io", "versions": versions}}
	}
	v := func(name string, served bool) map[string]any {
		return map[string]any{"name": name, "served": served, "storage": served}
	}
	in := inv()
	in.Collected[inventory.CollectorCRDs] = inventory.CollectionState{OK: true}
	in.CRDs = []inventory.CRD{
		crd("tlsroutes.gateway.networking.k8s.io", v("v1", true), v("v1alpha2", false), v("v1alpha3", false)),
		crd("grpcroutes.gateway.networking.k8s.io", v("v1", true), v("v1alpha2", true)),
	}
	findings, coverage := Analyze(in, nil, "1.35", "1.36", cat(r), lbcHop("3.5.0", "3.6.2"))
	f := byRule(findings, r.RuleID)
	if f == nil || len(f.AffectedResources) != 1 || f.AffectedResources[0] != "tlsroutes.gateway.networking.k8s.io" {
		t.Fatalf("a declared-but-unserved v1alpha2 must not count: want tlsroutes only, got %+v (coverage %+v)", f, coverage)
	}
	// Nothing passing the filter is still a resolved path ("serves nothing that matches"), not a projection gap.
	in.CRDs = []inventory.CRD{crd("tlsroutes.gateway.networking.k8s.io", v("v1alpha2", false))}
	findings, coverage = Analyze(in, nil, "1.35", "1.36", cat(r), lbcHop("3.5.0", "3.6.2"))
	if byRule(findings, r.RuleID) == nil || len(coverage) != 0 {
		t.Errorf("a CRD serving no version must fire, not decline: %+v %+v", findings, coverage)
	}
	if k, f, val, ok := filteredSegment("versions[served=true]"); !ok || k != "versions" || f != "served" || val != "true" {
		t.Errorf("filteredSegment parse: %q %q %q %v", k, f, val, ok)
	}
}

// A shipped Cilium policy rule reads the projected features[] across both policy kinds, names only
// the policy that has the feature, and declines (never clears) when the kind could not be read.
func TestCiliumPolicyRuleReadsFeatures(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	const id = "rtz-cilium-1.16-tofqdns-selector-overhaul"
	var only *catalog.Catalog
	for _, r := range c.GeneratedRules {
		if r.RuleID == id {
			only = cat(r)
		}
	}
	if only == nil {
		t.Fatalf("%s is not in the catalog", id)
	}
	feats := func(f ...any) map[string]any { return map[string]any{"projection": 1, "features": f} }
	hops := Hops{"cilium": {InstalledVersion: "1.15.19", RequiredVersion: "1.16.19"}}
	in := inv()
	in.CRs["CiliumNetworkPolicy"] = []inventory.CustomResource{
		{Kind: "CiliumNetworkPolicy", Namespace: "checkout", Name: "egress-dns", Spec: feats("toFQDNs", "denyRules")},
		{Kind: "CiliumNetworkPolicy", Namespace: "checkout", Name: "plain", Spec: feats()},
	}
	in.CRs["CiliumClusterwideNetworkPolicy"] = []inventory.CustomResource{
		{Kind: "CiliumClusterwideNetworkPolicy", Name: "cluster-default", Spec: feats("denyRules")},
	}
	findings, _ := Analyze(in, nil, "1.35", "1.36", only, hops)
	f := byRule(findings, id)
	if f == nil || len(f.AffectedResources) != 1 || f.AffectedResources[0] != "checkout/egress-dns" {
		t.Fatalf("want checkout/egress-dns only, got %+v", f)
	}
	unread := inv()
	unread.CRUnread["CiliumNetworkPolicy"] = "forbidden"
	unread.CRUnread["CiliumClusterwideNetworkPolicy"] = "forbidden"
	findings, coverage := Analyze(unread, nil, "1.35", "1.36", only, hops)
	if byRule(findings, id) != nil || len(coverage) == 0 {
		t.Errorf("an unreadable policy kind must decline, not clear or fire: %+v %+v", findings, coverage)
	}
}

func TestRequiresInstalledSinceFloors(t *testing.T) {
	r := advisoryRule("traefik", "encoded", "3.6")
	r.IntroducedIn = []string{"2.11.35", "3.6.7"}
	r.RequiresInstalledSince = []string{"2.11.32", "3.6.4"}
	cases := []struct {
		installed, required string
		want                bool
	}{
		{"v3.6.5", "3.6.9", true},   // carries what the change reverts
		{"v3.6.2", "3.6.9", false},  // below the floor: never had it
		{"v3.5.4", "3.6.9", false},  // a line with no floor never had it
		{"v2.11.33", "3.6.9", true}, // floor met on the older line
		{"latest", "3.6.9", true},   // unreadable installed version keeps the rule
	}
	for _, tc := range cases {
		if got := inAddonHop(r, tc.installed, tc.required); got != tc.want {
			t.Errorf("installed %s → %s: got %v, want %v", tc.installed, tc.required, got, tc.want)
		}
	}
}

// A per-rule alwaysOn reaches every hop of its add-on, but still needs the add-on resolved.
func TestAlwaysOnRuleIgnoresTheHopWindowButNeedsTheAddon(t *testing.T) {
	r := advisoryRule("aws-load-balancer-controller", "deprecated", "2.4")
	r.AlwaysOn = true
	plain := advisoryRule("aws-load-balancer-controller", "plain", "2.4")
	sel := onPath(cat(r, plain), "1.35", "1.36", lbcHop("3.5.0", "3.6.2"))
	if len(sel.rules) != 1 || sel.rules[0].RuleID != r.RuleID {
		t.Errorf("only the alwaysOn rule rides a 3.5 → 3.6 hop: %+v", sel.rules)
	}
	if sel := onPath(cat(r), "1.35", "1.36", Hops{}); len(sel.rules) != 0 || len(sel.skipped) != 1 {
		t.Errorf("no hop for the add-on: nothing selected, the source stated: %+v", sel)
	}
}

// istio-app-labels-differ reads the row's LABELS, not its spec: a pod whose app and
// app.kubernetes.io/name are both set and differ, and only that pod. Mirrors the backend's
// theShipped1_31MetricLabelRule_namesPodsWhoseTwoAppLabelsDiffer.
func TestTheAppLabelsCheckReadsLabels(t *testing.T) {
	r := rule("labels", "1.36", "", catalog.Detection{Kind: catalog.DetectCodedCheck, ObjectKind: "Pod", Target: "istio-app-labels-differ"})
	in := inv()
	in.CRs["Pod"] = []inventory.CustomResource{
		{Kind: "Pod", Namespace: "shop", Name: "differ", Spec: map[string]any{}, Labels: map[string]string{"app": "cart", "app.kubernetes.io/name": "cart-svc"}},
		{Kind: "Pod", Namespace: "shop", Name: "agree", Spec: map[string]any{}, Labels: map[string]string{"app": "cart", "app.kubernetes.io/name": "cart"}},
		{Kind: "Pod", Namespace: "shop", Name: "app-only", Spec: map[string]any{}, Labels: map[string]string{"app": "cart"}},
	}
	findings, coverage := Analyze(in, nil, "1.35", "1.36", cat(r), nil)
	f := byRule(findings, "labels")
	if f == nil || len(f.AffectedResources) != 1 || !strings.HasSuffix(f.AffectedResources[0], "differ") {
		t.Fatalf("want only the pod whose two labels differ, got %+v (coverage %+v)", f, coverage)
	}
	in.CRs["Pod"] = in.CRs["Pod"][1:]
	if f, _ := Analyze(in, nil, "1.35", "1.36", cat(r), nil); byRule(f, "labels") != nil {
		t.Errorf("agreeing or single labels must clear: %+v", byRule(f, "labels"))
	}
}

func TestTheCacertsCheckNamesAPartialBundleInEitherLayout(t *testing.T) {
	cases := []struct {
		keys []any
		want string
	}{
		{[]any{"ca-key.pem", "ca-cert.pem", "root-cert.pem"}, "missing cert-chain.pem"},
		{[]any{"tls.crt", "tls.key"}, "missing ca.crt"},
		{[]any{"ca-key.pem", "ca-cert.pem", "root-cert.pem", "cert-chain.pem"}, ""},
		{[]any{"README"}, ""},
	}
	for _, c := range cases {
		got := istioCacertsIncomplete(map[string]any{"keys": c.keys})
		if (c.want == "" && len(got) != 0) || (c.want != "" && (len(got) != 1 || got[0] != c.want)) {
			t.Errorf("%v: got %v, want %q", c.keys, got, c.want)
		}
	}
	if istioCacertsIncomplete(map[string]any{}) != nil {
		t.Error("no keys projected: not judged")
	}
}

func TestIstioImplicitZipkinCodedCheck(t *testing.T) {
	mesh := func(fields map[string]any) map[string]any {
		m := map[string]any{"extensionProviders": []any{}, "defaultTracingProviders": []any{}}
		for k, v := range fields {
			m[k] = v
		}
		return map[string]any{"istioMesh": m}
	}
	cases := []struct {
		name string
		spec map[string]any
		hit  bool
		nilW bool
	}{
		{"no tracer named", mesh(map[string]any{"enableTracing": true}), true, false},
		{"tracing off", mesh(map[string]any{"enableTracing": false}), false, false},
		{"legacy tracer", mesh(map[string]any{"enableTracing": true, "legacyTracingType": "zipkin"}), false, false},
		{"default provider", mesh(map[string]any{"enableTracing": true, "defaultTracingProviders": []any{"otel"}}), false, false},
		{"tracing provider", mesh(map[string]any{"enableTracing": true, "extensionProviders": []any{map[string]any{"type": "zipkin"}}}), false, false},
		{"a non-tracing provider does not count", mesh(map[string]any{"enableTracing": true, "extensionProviders": []any{map[string]any{"type": "envoyFileAccessLog"}}}), true, false},
		{"older agent: no enableTracing", mesh(map[string]any{}), false, true},
		{"not a mesh row", map[string]any{"keys": []any{"config"}}, false, true},
	}
	for _, tc := range cases {
		got := istioImplicitZipkin(tc.spec)
		if (got == nil) != tc.nilW || (len(got) > 0) != tc.hit {
			t.Errorf("%s: got %#v", tc.name, got)
		}
	}
}

func TestIstioZtunnelSingleWorkerCodedCheck(t *testing.T) {
	zt := func(cpu any, env ...string) map[string]any {
		c := map[string]any{"image": "docker.io/istio/ztunnel:1.30.2"}
		if cpu != nil {
			c["resources"] = map[string]any{"limits": map[string]any{"cpu": cpu}}
		}
		e := []any{}
		for _, n := range env {
			e = append(e, map[string]any{"name": n})
		}
		c["env"] = e
		return map[string]any{"containers": []any{c}}
	}
	for _, cpu := range []string{"1", "1000m", "500m", "0.5"} {
		if got := istioZtunnelSingleWorker(zt(cpu)); len(got) != 1 {
			t.Errorf("limit %s: got %#v", cpu, got)
		}
	}
	for name, spec := range map[string]map[string]any{"1500m": zt("1500m"), "2": zt("2"), "no limit": zt(nil),
		"explicit threads": zt("1", "ZTUNNEL_WORKER_THREADS"),
		"not ztunnel":      {"containers": []any{map[string]any{"image": "docker.io/istio/install-cni:1.30.2"}}}} {
		if got := istioZtunnelSingleWorker(spec); got == nil || len(got) != 0 {
			t.Errorf("%s: got %#v, want clean", name, got)
		}
	}
	if got := istioZtunnelSingleWorker(zt("1e3m")); got != nil {
		t.Errorf("unreadable quantity: got %#v, want unjudged", got)
	}
}

func TestIstioPhase3CodedChecks(t *testing.T) {
	sub := func(names ...string) map[string]any {
		s := []any{}
		for _, n := range names {
			s = append(s, map[string]any{"name": n})
		}
		return map[string]any{"subsets": s}
	}
	if got := istioDuplicateSubsets(sub("v1", "v2", "v1")); len(got) != 1 || got[0] != "subset name repeated: v1" {
		t.Errorf("dup: %#v", got)
	}
	if got := istioDuplicateSubsets(sub("v1", "v2")); got == nil || len(got) != 0 {
		t.Errorf("clean: %#v", got)
	}
	fifty := make([]string, 50)
	for i := range fifty {
		fifty[i] = "s" + strconv.Itoa(i)
	}
	if got := istioDuplicateSubsets(sub(fifty...)); got != nil {
		t.Errorf("at the cap: %#v, want unjudged", got)
	}
	if got := istioDuplicateSubsets(map[string]any{}); got != nil {
		t.Errorf("no subsets: %#v", got)
	}

	port := func(target bool) map[string]any {
		p := map[string]any{"number": int64(80)}
		if target {
			p["targetPort"] = int64(8080)
		}
		return p
	}
	for name, spec := range map[string]map[string]any{
		"unset": {"ports": []any{port(true)}}, "NONE": {"resolution": "NONE", "ports": []any{port(false), port(true)}}} {
		if got := istioNoneResolutionTargetPort(spec); len(got) != 1 {
			t.Errorf("%s: %#v", name, got)
		}
	}
	for name, spec := range map[string]map[string]any{
		"DNS": {"resolution": "DNS", "ports": []any{port(true)}}, "no target": {"resolution": "NONE", "ports": []any{port(false)}}} {
		if got := istioNoneResolutionTargetPort(spec); got == nil || len(got) != 0 {
			t.Errorf("%s: %#v, want clean", name, got)
		}
	}
	if got := istioNoneResolutionTargetPort(map[string]any{"resolution": "NONE"}); got != nil {
		t.Errorf("no ports: %#v", got)
	}

	patch := func(applyTo, op string) map[string]any { return map[string]any{"applyTo": applyTo, "operation": op} }
	if got := istioListenerFilterMerge(map[string]any{"configPatches": []any{patch("HTTP_FILTER", "MERGE"), patch("LISTENER_FILTER", "MERGE")}}); len(got) != 1 ||
		got[0] != "configPatches[1] LISTENER_FILTER MERGE" {
		t.Errorf("merge: %#v", got)
	}
	if got := istioListenerFilterMerge(map[string]any{"configPatches": []any{patch("LISTENER_FILTER", "INSERT_FIRST"), patch("HTTP_FILTER", "MERGE")}}); got == nil || len(got) != 0 {
		t.Errorf("split: %#v, want clean", got)
	}

	pool := func(group, ref, kind string, port, portNumber bool) map[string]any {
		return map[string]any{"apiGroup": group, "ref": ref, "kind": kind, "portSet": port, "portNumberSet": portNumber}
	}
	v1, alpha := "inference.networking.k8s.io", "inference.networking.x-k8s.io"
	for name, spec := range map[string]map[string]any{
		"alpha": pool(alpha, "extensionRef", "unset", false, true), "pre-v1 field": pool(v1, "endpointPickerRef", "Service", false, true),
		"no port": pool(v1, "endpointPickerRef", "unset", false, false), "no ref": pool(v1, "none", "unset", false, false)} {
		if got := istioInferencePoolPort(spec); len(got) != 1 {
			t.Errorf("%s: %#v", name, got)
		}
	}
	for name, spec := range map[string]map[string]any{
		"ok": pool(v1, "endpointPickerRef", "Service", true, false), "custom kind": pool(v1, "endpointPickerRef", "other", false, false)} {
		if got := istioInferencePoolPort(spec); got == nil || len(got) != 0 {
			t.Errorf("%s: %#v, want clean", name, got)
		}
	}
	if got := istioInferencePoolPort(map[string]any{}); got != nil {
		t.Errorf("unprojected: %#v", got)
	}
}

const awsLbcSGPrefixesID = "aws-lbc-gateway-sg-prefixes-without-source-ranges"

func specKeysRow(keys ...string) map[string]any {
	list := []any{}
	for _, k := range keys {
		list = append(list, k)
	}
	return map[string]any{"specKeys": list}
}

func TestAwsLbcSGPrefixesWithoutSourceRanges(t *testing.T) {
	const why = "securityGroupPrefixes without sourceRanges: the managed security group loses 0.0.0.0/0 and ::/0 on 3.8"
	filler := func(n int) []string {
		keys := []string{"securityGroupPrefixes"}
		for i := 1; i < n; i++ {
			keys = append(keys, fmt.Sprintf("field%02d", i))
		}
		return keys
	}
	cases := []struct {
		name string
		spec map[string]any
		want []string // nil = unjudged
	}{
		{"prefixes alone", specKeysRow("scheme", "securityGroupPrefixes"), []string{why}},
		{"disableSecurityGroup is named, its value is unknown", specKeysRow("disableSecurityGroup", "securityGroupPrefixes"),
			[]string{why + " (disableSecurityGroup is set — when true on an NLB Gateway there is no security group and nothing changes)"}},
		{"with sourceRanges", specKeysRow("scheme", "securityGroupPrefixes", "sourceRanges"), []string{}},
		{"with securityGroups", specKeysRow("scheme", "securityGroupPrefixes", "securityGroups"), []string{}},
		{"no prefixes", specKeysRow("scheme"), []string{}},
		{"nothing set", specKeysRow(), []string{}},
		{"row without specKeys is unjudged", map[string]any{}, nil},
		{"no spec at all is unjudged", nil, nil},
		{"one key below the cap is judged", specKeysRow(filler(63)...), []string{why}},
		{"a list at the cap may be cut", specKeysRow(filler(64)...), nil},
	}
	for _, tc := range cases {
		got := awsLbcSGPrefixesWithoutSourceRanges(tc.spec)
		if (got == nil) != (tc.want == nil) || strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: got %#v, want %#v", tc.name, got, tc.want)
		}
	}
}

func loadBalancerConfiguration(namespace, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "gateway.k8s.aws/v1beta1", "kind": "LoadBalancerConfiguration",
		"metadata": map[string]any{"namespace": namespace, "name": name}, "spec": spec,
	}}
}

// lbcCluster serves gateway.k8s.aws LoadBalancerConfiguration and nothing else.
func lbcCluster(objects ...runtime.Object) (*cluster.Client, *dynamicfake.FakeDynamicClient) {
	gvr := schema.GroupVersionResource{Group: "gateway.k8s.aws", Version: "v1beta1", Resource: "loadbalancerconfigurations"}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{gvr: "LoadBalancerConfigurationList"}, objects...)
	return &cluster.Client{Dynamic: dyn, Discovery: &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{
		Resources: []*metav1.APIResourceList{{GroupVersion: gvr.GroupVersion().String(), APIResources: []metav1.APIResource{
			{Name: gvr.Resource, Kind: "LoadBalancerConfiguration", Namespaced: true, Verbs: []string{"list"}}}}}}}}, dyn
}

// The SHIPPED 3.8 rule over the path a scan takes: Wants, computed from the whole catalog, asks for
// the kind, the collector lists and projects it, and Analyze names the affected objects only.
func TestShippedAwsLbcSGPrefixesRuleOnProjectedRows(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var shipped []catalog.GeneratedRule
	for _, r := range c.GeneratedRules {
		if r.Detection.Kind == catalog.DetectCodedCheck && r.Detection.Target == awsLbcSGPrefixesID {
			shipped = append(shipped, r)
		}
	}
	if len(shipped) != 1 || shipped[0].SourceID != "aws-load-balancer-controller" || shipped[0].AppliesAtVersion != "3.8" {
		t.Fatalf("want the one LBC 3.8 coded rule, got %+v", shipped)
	}
	hops := lbcHop("3.7.1", "3.8.0")
	wants := Wants(c, "1.35", "1.36", hops)
	if _, ok := wants["LoadBalancerConfiguration"]; !ok {
		t.Fatal("Wants must ask for LoadBalancerConfiguration")
	}
	scan := func(client *cluster.Client) *inventory.Inventory {
		in := inv()
		inventory.CollectRuleObjects(context.Background(), client, in, wants)
		return in
	}
	prefixes := []any{"pl-0123456789abcdef0"}
	clean := []runtime.Object{
		// sourceRanges: [] is the vendor's own workaround: the key is set, so nothing changes
		loadBalancerConfiguration("edge", "ranges", map[string]any{"securityGroupPrefixes": prefixes, "sourceRanges": []any{}}),
		loadBalancerConfiguration("edge", "sgs", map[string]any{"securityGroupPrefixes": prefixes, "securityGroups": []any{"sg-1"}}),
		// key names are all the projection has: an empty securityGroups list reads as set, as the rule's reason states
		loadBalancerConfiguration("edge", "empty-sgs", map[string]any{"securityGroupPrefixes": prefixes, "securityGroups": []any{}}),
		loadBalancerConfiguration("edge", "plain", map[string]any{"scheme": "internal"}),
		loadBalancerConfiguration("edge", "none", map[string]any{}),
	}

	// Every affected object is named with its namespace; an empty prefix list reads as set.
	client, _ := lbcCluster(append([]runtime.Object{
		loadBalancerConfiguration("edge", "pub", map[string]any{"scheme": "internet-facing", "securityGroupPrefixes": prefixes}),
		loadBalancerConfiguration("other", "pub", map[string]any{"securityGroupPrefixes": prefixes}),
		loadBalancerConfiguration("other", "empty-prefixes", map[string]any{"securityGroupPrefixes": []any{}}),
	}, clean...)...)
	findings, coverage := Analyze(scan(client), nil, "1.35", "1.36", cat(shipped...), hops)
	f := byRule(findings, shipped[0].RuleID)
	if f == nil || len(findings) != 1 || len(coverage) != 0 {
		t.Fatalf("want one finding and no gap: findings=%+v coverage=%+v", findings, coverage)
	}
	named := map[string]bool{}
	for _, r := range f.AffectedResources {
		named[r] = true
	}
	if len(f.AffectedResources) != 3 || !named["edge/pub"] || !named["other/pub"] || !named["other/empty-prefixes"] {
		t.Errorf("affected = %v", f.AffectedResources)
	}
	if evidence := strings.Join(f.Evidence, " "); !strings.Contains(evidence, "securityGroupPrefixes without sourceRanges") ||
		strings.Contains(evidence, "pl-0123456789abcdef0") {
		t.Errorf("evidence must say what is wrong and carry no value: %s", evidence)
	}

	client, _ = lbcCluster(clean...)
	findings, coverage = Analyze(scan(client), nil, "1.35", "1.36", cat(shipped...), hops)
	if len(findings) != 0 || len(coverage) != 0 {
		t.Errorf("the clean set must clear: findings=%+v coverage=%+v", findings, coverage)
	}

	// Never clean when it cannot judge.
	declined := func(name string, in *inventory.Inventory, reason string) {
		t.Helper()
		findings, coverage := Analyze(in, nil, "1.35", "1.36", cat(shipped...), hops)
		if len(findings) != 0 || len(coverage) != 1 || !strings.Contains(coverage[0].Reason, reason) {
			t.Errorf("%s: want a decline saying %q, got findings=%+v coverage=%+v", name, reason, findings, coverage)
		}
	}
	declined("kind not collected", inv(), "not collected")

	client, dyn := lbcCluster()
	dyn.PrependReactor("list", "loadbalancerconfigurations", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("etcd timeout")
	})
	declined("the list failed", scan(client), "etcd timeout")

	in := inv()
	in.CRs["LoadBalancerConfiguration"] = []inventory.CustomResource{
		{Kind: "LoadBalancerConfiguration", Namespace: "edge", Name: "plain", Spec: specKeysRow("scheme")},
		{Kind: "LoadBalancerConfiguration", Namespace: "edge", Name: "unread", Spec: map[string]any{}},
	}
	declined("a row without specKeys", in, "1 of 2 LoadBalancerConfiguration lack the fields")

	wide := map[string]any{}
	for i := 0; i < 70; i++ {
		wide[fmt.Sprintf("field%02d", i)] = "x"
	}
	client, _ = lbcCluster(loadBalancerConfiguration("edge", "wide", wide))
	declined("a key list at the cap", scan(client), "1 of 1 LoadBalancerConfiguration lack the fields")
}
