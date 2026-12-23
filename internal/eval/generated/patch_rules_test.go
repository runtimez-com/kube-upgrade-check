package generated

import (
	"sort"
	"strings"
	"testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/eval/addons"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

func shippedOnHop(t *testing.T, addon, installed, required string) map[string]bool {
	t.Helper()
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	hops := Hops{addon: addons.Hop{AddonID: addon, InstalledVersion: installed, RequiredVersion: required, Reason: addons.HopCurrency}}
	for _, r := range onPath(c, "1.35", "1.36", hops).rules {
		if r.SourceID == addon {
			ids[strings.TrimPrefix(r.RuleID, "rtz-"+addon+"-")] = true
		}
	}
	return ids
}

// The CoreDNS and VPC CNI rules name the patch a change shipped in, so an install already on a
// minor sees what the later patches of that minor changed. 1.14.3 -> 1.14.7 used to list nothing.
func TestShippedRulesBetweenTwoPatchesOfOneMinor(t *testing.T) {
	const hosts = "1.14-hosts-fallthrough-unsupported-types"
	for _, tc := range []struct {
		addon, from, to string
		count           int
		has, not        []string
	}{
		{"coredns", "1.14.3", "1.14.7", 11, []string{"1.14-unknown-block-options-rejected", hosts}, []string{"1.14-doh-oversized-get-rejected", hosts + "-opt-in"}},
		{"coredns", "1.14.6", "1.14.7", 5, []string{hosts + "-opt-in"}, []string{hosts}},
		{"coredns", "1.12.4", "1.14.7", 23, []string{hosts}, []string{hosts + "-opt-in"}},
		{"coredns", "1.14.7", "1.14.7", 0, nil, nil},
		{"aws-vpc-cni", "1.23.3", "1.23.4", 3, []string{"1.23-network-policy-agent-v1-6-conntrack-reset"}, nil},
		{"aws-vpc-cni", "1.22.4", "1.23.4", 5, nil, []string{"1.22-security-group-discovery-reverted", "1.22-network-policy-rollback-loses-enforcement"}},
		{"aws-vpc-cni", "1.22.1", "1.23.4", 7, []string{"1.22-security-group-discovery-reverted", "1.22-network-policy-rollback-loses-enforcement"}, nil},
	} {
		ids := shippedOnHop(t, tc.addon, tc.from, tc.to)
		if len(ids) != tc.count {
			got := make([]string, 0, len(ids))
			for id := range ids {
				got = append(got, id)
			}
			sort.Strings(got)
			t.Errorf("%s %s -> %s selects %d rules, want %d: %v", tc.addon, tc.from, tc.to, len(ids), tc.count, got)
		}
		for _, id := range tc.has {
			if !ids[id] {
				t.Errorf("%s %s -> %s must list %s", tc.addon, tc.from, tc.to, id)
			}
		}
		for _, id := range tc.not {
			if ids[id] {
				t.Errorf("%s %s -> %s must not list %s", tc.addon, tc.from, tc.to, id)
			}
		}
	}
}

// NetworkPolicy has no projector here: the raw ingress and egress keys the rule asks for must be
// enough to name the policies that use except, in either direction. An advisory states its
// precondition in words; it is not evaluated.
func TestShippedIPBlockExceptRuleNamesThePolicies(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	hops := Hops{"aws-vpc-cni": addons.Hop{AddonID: "aws-vpc-cni", InstalledVersion: "1.23.3", RequiredVersion: "1.23.4", Reason: addons.HopCurrency}}
	keep := Wants(c, "1.35", "1.36", hops)["NetworkPolicy"].Keep
	sort.Strings(keep)
	if strings.Join(keep, ",") != "egress,ingress" {
		t.Fatalf("the collector must keep ingress and egress, got %v", keep)
	}
	policy := func(name, direction, peers string, block map[string]any) inventory.CustomResource {
		return inventory.CustomResource{Kind: "NetworkPolicy", Namespace: "shop", Name: name, Spec: map[string]any{
			direction: []any{map[string]any{peers: []any{map[string]any{"ipBlock": block}}}}}}
	}
	except := map[string]any{"cidr": "10.0.0.0/8", "except": []any{"10.1.0.0/16"}}
	in := inv()
	in.CRs["NetworkPolicy"] = []inventory.CustomResource{
		policy("in", "ingress", "from", except), policy("out", "egress", "to", except),
		policy("plain", "ingress", "from", map[string]any{"cidr": "10.0.0.0/8"}),
	}
	findings, _ := Analyze(in, nil, "1.35", "1.36", c, hops)
	f := byRule(findings, "rtz-aws-vpc-cni-1.23-network-policy-overlapping-ip-block-except")
	if f == nil {
		t.Fatal("the rule must be listed")
	}
	if got := strings.Join(f.Evidence, "\n"); !strings.HasSuffix(got, "2 NetworkPolicy object(s) to review: shop/in, shop/out") {
		t.Errorf("must name the two policies with except and not the third, got %q", got)
	}
	if !strings.Contains(f.Recommendation, "Applies only if:") {
		t.Errorf("the precondition must be stated: %s", f.Recommendation)
	}
}
