package generated

import (
	"fmt"
	"regexp"
	"strings"
)

// externalDNSEndpointSchema024 is ExternalDNS 0.24's DNSEndpoint admission schema (#6620:
// apis/v1alpha1/dnsendpoint.go and endpoint/endpoint.go kubebuilder markers), restated over the
// projection inventory.projectDNSEndpoint writes. Once the 0.24 CRD is applied, an object that
// breaks it can no longer be updated. Mirrors the backend's ExternalDnsChecks.dnsEndpointSchema024.
//
// nil: not projected, or the endpoints were cut with none failing (not judged). Empty: every
// endpoint passes.
func externalDNSEndpointSchema024(spec map[string]any) []string {
	if spec == nil || spec["projection"] == nil {
		return nil
	}
	endpoints, ok := spec["endpoints"].([]any)
	if !ok {
		return nil
	}
	out := []string{}
	if n, ok := num(spec["endpointCount"]); ok && n > dnsMaxEndpoints {
		out = append(out, fmt.Sprintf("%d endpoints; the 0.24 schema allows %d", n, dnsMaxEndpoints))
	}
	failing := 0
	for i, raw := range endpoints {
		e, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		why := dnsEndpointProblems(e)
		if len(why) == 0 {
			continue
		}
		failing++
		if len(out) < dnsMaxLines {
			out = append(out, dnsEndpointLabel(e, i)+": "+strings.Join(why, ", "))
		}
	}
	if failing > 0 && len(out) >= dnsMaxLines {
		out = append(out, fmt.Sprintf("(%d endpoints fail; first ones shown)", failing))
	}
	if len(out) > 0 {
		return out
	}
	if truncated, _ := spec["endpointsTruncated"].(bool); truncated {
		return nil
	}
	return out
}

const (
	dnsMaxEndpoints      = 1000
	dnsMaxTargets        = 1000
	dnsMaxTargetLen      = 4096
	dnsMaxSetID          = 255
	dnsMaxProviderProps  = 100
	dnsMaxProviderName   = 253
	dnsMaxProviderValue  = 4096
	dnsMaxTTL            = 2147483647
	dnsMaxLines          = 5
	dnsRecordTypesSorted = "A, AAAA, CNAME, DNAME, MX, NAPTR, NS, PTR, SRV, TLSA, TXT"
)

var (
	dnsRecordTypes = map[string]bool{"A": true, "AAAA": true, "CNAME": true, "DNAME": true, "MX": true,
		"NAPTR": true, "NS": true, "PTR": true, "SRV": true, "TLSA": true, "TXT": true}
	// dnsNamePattern is endpoint.go's DNSName +kubebuilder:validation:Pattern, verbatim.
	dnsNamePattern = regexp.MustCompile(
		`^(\*\.)?([a-zA-Z0-9_]([-a-zA-Z0-9_]{0,61}[a-zA-Z0-9_])?\.)*[a-zA-Z0-9_]([-a-zA-Z0-9_]{0,61}[a-zA-Z0-9_])?\.?$`)
)

func dnsEndpointLabel(e map[string]any, i int) string {
	label := fmt.Sprintf("endpoints[%d]", i)
	if name, ok := e["dnsName"].(string); ok {
		label += " " + name
	}
	return label
}

func dnsEndpointProblems(e map[string]any) []string {
	var why []string
	name, nameIsText := e["dnsName"].(string)
	nameLen, ok := num(e["dnsNameLength"])
	if !ok {
		nameLen = -1
	}
	switch {
	case nameLen <= 0:
		why = append(why, "dnsName is missing")
	case !nameIsText:
		why = append(why, fmt.Sprintf("dnsName (%d characters) is not a DNS name", nameLen))
	default:
		limit := 253
		if strings.HasSuffix(name, ".") {
			limit = 254
		}
		if len(name) > limit {
			why = append(why, fmt.Sprintf("dnsName is %d characters (253 max)", len(name)))
		} else if !dnsNamePattern.MatchString(name) {
			why = append(why, "dnsName is not a DNS name")
		}
	}

	recordType, typeIsText := e["recordType"].(string)
	if set, _ := e["recordTypeSet"].(bool); !set {
		why = append(why, "recordType is missing")
	} else if !typeIsText || !dnsRecordTypes[recordType] {
		shown := ""
		if typeIsText {
			shown = recordType + " "
		}
		why = append(why, "recordType "+shown+"is not one of "+dnsRecordTypesSorted)
	}

	if ttl, ok := num(e["recordTTL"]); ok && (ttl < 0 || ttl > dnsMaxTTL) {
		why = append(why, fmt.Sprintf("recordTTL %d is outside 0–%d", ttl, int64(dnsMaxTTL)))
	}
	if c, ok := num(e["targetCount"]); ok && c > dnsMaxTargets {
		why = append(why, fmt.Sprintf("%d targets (1000 max)", c))
	}
	if m, ok := num(e["targetMinLength"]); ok && m < 1 {
		why = append(why, "an empty target")
	}
	if m, ok := num(e["targetMaxLength"]); ok && m > dnsMaxTargetLen {
		why = append(why, "a target over 4096 characters")
	}
	if recordType == "SRV" || recordType == "NAPTR" {
		if absolute, ok := e["targetsAbsolute"].(bool); ok && !absolute {
			why = append(why, recordType+" targets must end with a dot")
		}
	}
	if recordType == "PTR" && nameIsText {
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".in-addr.arpa") && !strings.HasSuffix(lower, ".ip6.arpa") {
			why = append(why, "PTR dnsName is not under .in-addr.arpa or .ip6.arpa (without a trailing dot)")
		}
	}
	if l, ok := num(e["setIdentifierLength"]); ok && l > dnsMaxSetID {
		why = append(why, "setIdentifier over 255 characters")
	}
	if c, ok := num(e["providerSpecificCount"]); ok && c > dnsMaxProviderProps {
		why = append(why, fmt.Sprintf("%d providerSpecific properties (100 max)", c))
	}
	if m, ok := num(e["providerSpecificNameMinLength"]); ok && m < 1 {
		why = append(why, "a providerSpecific property without a name")
	}
	if m, ok := num(e["providerSpecificNameMaxLength"]); ok && m > dnsMaxProviderName {
		why = append(why, "a providerSpecific name over 253 characters")
	}
	if m, ok := num(e["providerSpecificValueMaxLength"]); ok && m > dnsMaxProviderValue {
		why = append(why, "a providerSpecific value over 4096 characters")
	}
	return why
}

// num reads a projected number, whichever integer or float type carried it.
func num(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case float64:
		return int64(n), true
	}
	return 0, false
}
