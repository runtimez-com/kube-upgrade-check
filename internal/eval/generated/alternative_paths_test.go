package generated

import (
	"testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/eval/addons"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

// A gate whose target is `a|b` opens on either path. It used to look for one path spelled
// "args[]|containers[]", never open, and clear the rule without a word.
func TestGateOpensOnEitherOfTwoPaths(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	const id = "rtz-external-dns-0.16-route53-aaaa-alias-default"
	hops := Hops{"external-dns": addons.Hop{AddonID: "external-dns", InstalledVersion: "0.15.1", RequiredVersion: "0.16.1", Reason: addons.HopCurrency}}
	for _, tc := range []struct {
		field, provider string
		fires           bool
	}{
		{"args", "aws", true}, {"command", "aws", true}, {"args", "google", false},
	} {
		in := inv()
		in.CRs["DaemonSet"] = nil
		in.CRs["Deployment"] = []inventory.CustomResource{{Kind: "Deployment", Namespace: "dns", Name: "external-dns", Spec: map[string]any{
			"containers": []any{map[string]any{"name": "external-dns", "image": "registry.k8s.io/external-dns/external-dns:v0.15.1",
				tc.field: []any{"--provider=" + tc.provider, "--source=service"}}}}}}
		findings, _ := Analyze(in, nil, "1.35", "1.36", c, hops)
		if f := byRule(findings, id); (f != nil) != tc.fires {
			t.Errorf("%s --provider=%s: fired=%v, want %v", tc.field, tc.provider, f != nil, tc.fires)
		}
	}
}
