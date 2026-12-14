package inventory

import (
	"fmt"
	"strings"
	"testing"
)

// The DNSEndpoint projection ships the shape the agent ships (ExternalDnsProjection) and never a
// target, a provider-specific value, or a name outside the DNS alphabet.
func TestProjectDNSEndpoint(t *testing.T) {
	spec := projectSpec("DNSEndpoint", obj("DNSEndpoint", "apps", "shop", map[string]any{
		"spec": map[string]any{"endpoints": []any{
			map[string]any{"dnsName": "shop.example.com", "recordType": "A", "recordTTL": float64(300),
				"targets": []any{"10.0.0.7", "10.0.0.8"}, "setIdentifier": "eu",
				"providerSpecific": []any{map[string]any{"name": "aws/weight", "value": "SECRET-VALUE"}}},
			map[string]any{"dnsName": "has space.example.com", "recordType": "not a type",
				"targets": []any{"sip.example.com.", "other.example.com"}},
			"not an endpoint",
			map[string]any{"recordType": "SRV", "targets": []any{}},
		}},
	}), nil)

	if spec["projection"] != int64(1) || spec["endpointCount"] != int64(3) || spec["endpointsTruncated"] != nil {
		t.Fatalf("header: %+v", spec)
	}
	eps := spec["endpoints"].([]any)
	first := eps[0].(map[string]any)
	want := map[string]any{"dnsName": "shop.example.com", "dnsNameLength": int64(16), "recordTypeSet": true,
		"recordType": "A", "recordTTL": int64(300), "targetCount": int64(2), "targetMinLength": int64(8),
		"targetMaxLength": int64(8), "targetsAbsolute": false, "setIdentifierLength": int64(2),
		"providerSpecificCount": int64(1), "providerSpecificNameMinLength": int64(10),
		"providerSpecificNameMaxLength": int64(10), "providerSpecificValueMaxLength": int64(12)}
	if fmt.Sprint(first) != fmt.Sprint(want) {
		t.Errorf("first endpoint:\n got %v\nwant %v", first, want)
	}
	second := eps[1].(map[string]any)
	if _, ok := second["dnsName"]; ok || second["dnsNameLength"] != int64(21) {
		t.Errorf("a name outside the DNS alphabet ships its length only: %+v", second)
	}
	if _, ok := second["recordType"]; ok || second["recordTypeSet"] != true {
		t.Errorf("a free-text record type ships only that one is set: %+v", second)
	}
	third := eps[2].(map[string]any)
	if third["targetCount"] != int64(0) || third["targetsAbsolute"] != true || third["targetMinLength"] != nil {
		t.Errorf("no targets: %+v", third)
	}
	if s := fmt.Sprint(spec); strings.Contains(s, "10.0.0.7") || strings.Contains(s, "SECRET") ||
		strings.Contains(s, "sip.example.com") || strings.Contains(s, "aws/weight") {
		t.Errorf("a target or provider-specific value left the projection: %s", s)
	}
}

func TestProjectDNSEndpointTruncatesButCounts(t *testing.T) {
	var list []any
	for i := 0; i < 250; i++ {
		list = append(list, map[string]any{"dnsName": fmt.Sprintf("h%d.example.com", i), "recordType": "A"})
	}
	spec := projectSpec("DNSEndpoint", obj("DNSEndpoint", "apps", "many", map[string]any{
		"spec": map[string]any{"endpoints": list}}), nil)
	if spec["endpointCount"] != int64(250) || spec["endpointsTruncated"] != true || len(spec["endpoints"].([]any)) != 200 {
		t.Errorf("want 200 shipped of 250 counted: count=%v truncated=%v shipped=%d",
			spec["endpointCount"], spec["endpointsTruncated"], len(spec["endpoints"].([]any)))
	}
}
