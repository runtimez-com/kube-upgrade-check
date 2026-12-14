package generated

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/eval/addons"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
)

// The cases are the backend's ExternalDnsChecksTest, over the same projection shape.

var (
	dnsTextName = regexp.MustCompile(`^[A-Za-z0-9._*\-]+$`)
	dnsTextType = regexp.MustCompile(`^[A-Za-z0-9]{1,16}$`)
)

// ep is one projected endpoint, as the agent and inventory.projectDNSEndpoint ship it.
func ep(name, recordType string) map[string]any {
	e := map[string]any{}
	if name != "-" {
		e["dnsNameLength"] = int64(len(name))
		if len(name) <= 255 && dnsTextName.MatchString(name) {
			e["dnsName"] = name
		}
	}
	if recordType != "-" {
		e["recordTypeSet"] = true
		if dnsTextType.MatchString(recordType) {
			e["recordType"] = recordType
		}
	}
	return e
}

func dnsSpec(endpoints ...map[string]any) map[string]any {
	list := []any{}
	for _, e := range endpoints {
		list = append(list, e)
	}
	return map[string]any{"projection": int64(1), "endpointCount": int64(len(endpoints)), "endpoints": list}
}

func checkOne(e map[string]any) []string { return externalDNSEndpointSchema024(dnsSpec(e)) }

func wantOne(t *testing.T, got []string, contains string) {
	t.Helper()
	if len(got) != 1 || !strings.Contains(got[0], contains) {
		t.Errorf("want one line containing %q, got %#v", contains, got)
	}
}

func TestDNSEndpointValidEndpointsPass(t *testing.T) {
	srv := ep("_sip._tcp.example.com", "SRV")
	srv["targetCount"], srv["targetsAbsolute"] = int64(1), true
	for _, e := range []map[string]any{ep("shop.example.com", "A"), ep("*.shop.example.com.", "CNAME"),
		ep("_acme-challenge.example.com", "TXT"), ep("5.0.0.10.in-addr.arpa", "PTR"), srv} {
		if got := checkOne(e); got == nil || len(got) != 0 {
			t.Errorf("%v: want a pass, got %#v", e, got)
		}
	}
}

func TestDNSEndpointRecordTypeIsRequiredAndAnEnum(t *testing.T) {
	wantOne(t, checkOne(ep("a.example.com", "-")), "recordType is missing")
	wantOne(t, checkOne(ep("a.example.com", "ALIAS")), "recordType ALIAS is not one of A, AAAA, CNAME")
	wantOne(t, checkOne(ep("a.example.com", "not a type")), "recordType is not one of")
}

func TestDNSEndpointNameIsRequiredADNSNameAndAtMost253(t *testing.T) {
	wantOne(t, checkOne(ep("-", "A")), "dnsName is missing")
	wantOne(t, checkOne(ep("has space.example.com", "A")), "dnsName (21 characters) is not a DNS name")
	wantOne(t, checkOne(ep("-lead.example.com", "A")), "dnsName is not a DNS name")
	if got := checkOne(ep("a."+strings.Repeat("b", 64)+".com", "A")); len(got) == 0 {
		t.Error("a 64-character label must fail")
	}
	l := strings.Repeat("a", 63)
	n253 := l + "." + l + "." + l + "." + strings.Repeat("a", 61)
	if len(n253) != 253 {
		t.Fatal(len(n253))
	}
	if got := checkOne(ep(n253, "A")); len(got) != 0 {
		t.Errorf("253 characters pass: %v", got)
	}
	if got := checkOne(ep(n253+".", "A")); len(got) != 0 {
		t.Errorf("254 with the trailing dot passes: %v", got)
	}
	wantOne(t, checkOne(ep(n253+"a", "A")), "254 characters (253 max)")
}

func TestDNSEndpointBounds(t *testing.T) {
	e := ep("a.example.com", "A")
	for k, v := range map[string]int64{"recordTTL": -1, "targetCount": 1001, "targetMinLength": 0, "targetMaxLength": 5000,
		"setIdentifierLength": 256, "providerSpecificCount": 101, "providerSpecificNameMinLength": 0,
		"providerSpecificNameMaxLength": 254, "providerSpecificValueMaxLength": 4097} {
		e[k] = v
	}
	why := strings.Join(checkOne(e), " ")
	for _, want := range []string{"recordTTL -1 is outside", "1001 targets", "an empty target", "a target over 4096",
		"setIdentifier over 255", "101 providerSpecific", "without a name", "name over 253", "value over 4096"} {
		if !strings.Contains(why, want) {
			t.Errorf("missing %q in %q", want, why)
		}
	}
	maxTTL := ep("a.example.com", "A")
	maxTTL["recordTTL"] = int64(2147483647)
	if got := checkOne(maxTTL); len(got) != 0 {
		t.Errorf("the largest TTL passes: %v", got)
	}
}

func TestDNSEndpointSRVNAPTRAbsoluteAndPTRReverse(t *testing.T) {
	for _, typ := range []string{"SRV", "NAPTR"} {
		e := ep("_x._tcp.example.com", typ)
		e["targetCount"], e["targetsAbsolute"] = int64(2), false
		wantOne(t, checkOne(e), typ+" targets must end with a dot")
	}
	wantOne(t, checkOne(ep("web.example.com", "PTR")), "PTR dnsName is not under")
	if got := checkOne(ep("5.0.0.10.in-addr.arpa.", "PTR")); len(got) == 0 {
		t.Error("the CEL rule rejects the trailing dot")
	}
	if got := checkOne(ep("1.0.IP6.ARPA", "PTR")); len(got) != 0 {
		t.Errorf("the suffix is matched case-insensitively: %v", got)
	}
}

func TestDNSEndpointMoreThan1000Endpoints(t *testing.T) {
	s := dnsSpec(ep("a.example.com", "A"))
	s["endpointCount"], s["endpointsTruncated"] = int64(1001), true
	wantOne(t, externalDNSEndpointSchema024(s), "1001 endpoints")
}

func TestDNSEndpointNotJudged(t *testing.T) {
	if externalDNSEndpointSchema024(nil) != nil {
		t.Error("nil spec")
	}
	if externalDNSEndpointSchema024(map[string]any{"endpoints": []any{}}) != nil {
		t.Error("an unprojected row is not judged")
	}
	cut := dnsSpec(ep("a.example.com", "A"))
	cut["endpointCount"], cut["endpointsTruncated"] = int64(500), true
	if externalDNSEndpointSchema024(cut) != nil {
		t.Error("cut with none failing is not judged")
	}
	if got := externalDNSEndpointSchema024(dnsSpec()); got == nil || len(got) != 0 {
		t.Errorf("no endpoints at all passes: %#v", got)
	}
}

func TestDNSEndpointManyFailingReportTheFirstAndACount(t *testing.T) {
	var eps []map[string]any
	for i := 0; i < 8; i++ {
		eps = append(eps, ep(fmt.Sprintf("h%d.example.com", i), "BOGUS"))
	}
	got := externalDNSEndpointSchema024(dnsSpec(eps...))
	if len(got) != 6 || !strings.Contains(got[5], "8 endpoints fail") {
		t.Errorf("want 5 lines and a count, got %#v", got)
	}
	if codedChecks["external-dns-dnsendpoint-0.24-schema"] == nil || !catalog.CodedCheckIDs["external-dns-dnsendpoint-0.24-schema"] {
		t.Error("the check is not registered in both places")
	}
}

// The SHIPPED 0.24 rule: it loads, fires on the broken DNSEndpoint only, and declines rather than
// passing an object it cannot judge.
func TestShippedExternalDNSEndpointRule(t *testing.T) {
	c, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	var shipped []catalog.GeneratedRule
	for _, r := range c.GeneratedRules {
		if r.Detection.Kind == catalog.DetectCodedCheck && r.Detection.Target == "external-dns-dnsendpoint-0.24-schema" {
			shipped = append(shipped, r)
		}
	}
	if len(shipped) != 1 || shipped[0].SourceID != "external-dns" || shipped[0].AppliesAtVersion != "0.24" {
		t.Fatalf("want the one external-dns 0.24 coded rule, got %+v", shipped)
	}
	hop := Hops{"external-dns": addons.Hop{AddonID: "external-dns", InstalledVersion: "0.23.0",
		RequiredVersion: "0.24.0", Reason: addons.HopCurrency}}

	in := inv()
	in.CRs["DNSEndpoint"] = []inventory.CustomResource{
		{Kind: "DNSEndpoint", Namespace: "apps", Name: "good", Spec: dnsSpec(ep("shop.example.com", "A"))},
		{Kind: "DNSEndpoint", Namespace: "apps", Name: "bad", Spec: dnsSpec(ep("shop.example.com", "ALIAS"))},
	}
	findings, coverage := Analyze(in, nil, "1.33", "1.34", cat(shipped...), hop)
	f := byRule(findings, shipped[0].RuleID)
	if f == nil || len(f.AffectedResources) != 1 || !strings.Contains(f.AffectedResources[0], "bad") || len(coverage) != 0 {
		t.Fatalf("want bad only: %+v coverage=%+v", f, coverage)
	}
	if !strings.Contains(strings.Join(f.Evidence, " "), "recordType ALIAS is not one of") {
		t.Errorf("evidence must say what is wrong: %v", f.Evidence)
	}

	in.CRs["DNSEndpoint"] = []inventory.CustomResource{{Kind: "DNSEndpoint", Namespace: "apps", Name: "old",
		Spec: map[string]any{"endpoints": []any{}}}}
	findings, coverage = Analyze(in, nil, "1.33", "1.34", cat(shipped...), hop)
	if byRule(findings, shipped[0].RuleID) != nil || len(coverage) != 1 || !strings.Contains(coverage[0].Reason, "lack the fields") {
		t.Errorf("an unjudged row is a decline, never clean: findings=%+v coverage=%+v", findings, coverage)
	}
}
