package inventory

import (
	"fmt"
	"math"
	"regexp"
	"unicode/utf16"
)

// projectDNSEndpoint is ExternalDNS's DNSEndpoint (externaldns.k8s.io) as the runtimez agent
// ships it (ExternalDnsProjection.dnsEndpoint, projection 1), so the 0.24 admission-schema check
// settles the same object the same way here and in the hosted product.
//
// Per endpoint it keeps the DNS name, the record type, the TTL, how many targets there are, their
// shortest and longest length and whether every one ends with a dot, the set identifier's length
// and the provider-specific properties' count and name / value lengths. A target, a
// provider-specific name or value, and a DNS name or record type outside a plain character class
// never leave here as text: only a length, or the fact that one is set.
func projectDNSEndpoint(obj map[string]any, base map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	out["projection"] = int64(dnsProjection)
	spec, _ := obj["spec"].(map[string]any)
	endpoints := []any{}
	count := 0
	if list, ok := spec["endpoints"].([]any); ok {
		for _, e := range list {
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			count++
			if len(endpoints) < dnsMaxEndpoints {
				endpoints = append(endpoints, dnsEndpointEntry(m))
			}
		}
	}
	out["endpointCount"] = int64(count)
	if count > len(endpoints) {
		out["endpointsTruncated"] = true
	}
	out["endpoints"] = endpoints
	return out
}

const (
	dnsProjection = 1
	// dnsMaxEndpoints is how many endpoints ship per DNSEndpoint; the exact count always ships.
	dnsMaxEndpoints = 200
	// dnsMaxName is one over the 0.24 dnsName bound (254); a longer name ships its length only.
	dnsMaxName = 255
)

var (
	dnsNameChars   = regexp.MustCompile(`^[A-Za-z0-9._*\-]+$`)
	dnsRecordChars = regexp.MustCompile(`^[A-Za-z0-9]{1,16}$`)
)

func dnsEndpointEntry(e map[string]any) map[string]any {
	out := map[string]any{}
	if name, ok := e["dnsName"].(string); ok {
		n := javaLen(name)
		out["dnsNameLength"] = int64(n)
		if n <= dnsMaxName && dnsNameChars.MatchString(name) {
			out["dnsName"] = name
		}
	}
	if t, present := e["recordType"]; present && t != nil {
		out["recordTypeSet"] = true
		if s, ok := t.(string); ok && dnsRecordChars.MatchString(s) {
			out["recordType"] = s
		}
	}
	if ttl, ok := wholeNumber(e["recordTTL"]); ok {
		out["recordTTL"] = ttl
	}
	if targets, ok := e["targets"].([]any); ok {
		n, minLen, maxLen, absolute := 0, math.MaxInt, 0, true
		for _, t := range targets {
			s := ""
			if t != nil {
				s = fmt.Sprint(t)
			}
			n++
			minLen = min(minLen, javaLen(s))
			maxLen = max(maxLen, javaLen(s))
			absolute = absolute && len(s) > 0 && s[len(s)-1] == '.'
		}
		out["targetCount"] = int64(n)
		if n > 0 {
			out["targetMinLength"] = int64(minLen)
			out["targetMaxLength"] = int64(maxLen)
		}
		out["targetsAbsolute"] = absolute
	}
	if id, ok := e["setIdentifier"].(string); ok && id != "" {
		out["setIdentifierLength"] = int64(javaLen(id))
	}
	if props, ok := e["providerSpecific"].([]any); ok {
		n, nameMin, nameMax, valueMax := 0, math.MaxInt, 0, 0
		for _, p := range props {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			n++
			nameLen := 0
			if s, ok := pm["name"].(string); ok {
				nameLen = javaLen(s)
			}
			nameMin = min(nameMin, nameLen)
			nameMax = max(nameMax, nameLen)
			if v, ok := pm["value"].(string); ok {
				valueMax = max(valueMax, javaLen(v))
			}
		}
		out["providerSpecificCount"] = int64(n)
		if n > 0 {
			out["providerSpecificNameMinLength"] = int64(nameMin)
			out["providerSpecificNameMaxLength"] = int64(nameMax)
			out["providerSpecificValueMaxLength"] = int64(valueMax)
		}
	}
	return out
}

// javaLen is a string's length as the agent measures it (UTF-16 code units), so a length bound
// is crossed at the same character in both products.
func javaLen(s string) int { return len(utf16.Encode([]rune(s))) }

// wholeNumber reads an integer-valued JSON number, whichever Go type the decoder chose.
func wholeNumber(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	case float64:
		if n == math.Trunc(n) && !math.IsInf(n, 0) {
			return int64(n), true
		}
	}
	return 0, false
}
