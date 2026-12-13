package render

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/report"
)

func sample() report.Result {
	return report.Result{
		Cluster: "prod-eu", Provider: "EKS", CurrentVersion: "v1.33.13-eks-a1b2",
		TargetVersion: "1.34", NodeCount: 1, Score: 61, RiskLevel: "HIGH",
		Support: report.Support{
			StandardSupportEnd: "2026-11-23", VendorManaged: true, DataSourced: true,
			CostWarning: "EKS extended support is about $0.60 per cluster per hour",
		},
		Findings: []report.Finding{
			{
				RuleID: "rtz-addon-ingress-nginx-support", Title: "Ingress-NGINX v1.13.3 does not support Kubernetes 1.34",
				Severity: catalog.SeverityHigh, ScoreImpact: 20, ResourceName: "DaemonSet/ingress/controller",
				Evidence: []string{"Detected Ingress-NGINX v1.13.3 from DaemonSet/ingress/controller"},
			},
			{
				RuleID: "rtz-k8s-advisory-metric-rename", Title: "Metric labels were renamed",
				Severity: catalog.SeverityInfo, EnforcementLevel: "advisory",
				VerifyCommand: "kubectl get prometheusrules -A",
			},
			{
				RuleID: "rtz-k8s-config-controlplane-not-assessed", Title: "Control-plane flag checks could not run",
				Severity: catalog.SeverityInfo, EnforcementLevel: "advisory",
			},
		},
		Coverage: []report.Coverage{
			{Source: "removed APIs", Scope: "Ingress", State: report.CoverageComplete},
			{Source: "control-plane flags", State: report.CoverageUnavailable,
				Reason: "no static control-plane pods were found", RulesSkipped: 276,
				VerifyCommand: "kubectl get pods -n kube-system -l tier=control-plane"},
		},
		ScanStatus: report.ScanPartial, CheckedAt: time.Now().UTC(),
	}
}

func renderWith(t *testing.T, format Format, r report.Result) string {
	t.Helper()
	var buf bytes.Buffer
	if err := (&Printer{Out: &buf, Format: format}).Print(r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// The headline must answer "what is wrong", not "what did you see".
func TestBreakLeadsWithTheProblem(t *testing.T) {
	out := renderWith(t, FormatTable, sample())
	if !strings.Contains(out, "does not support Kubernetes 1.34") {
		t.Errorf("the break should state the problem:\n%s", out)
	}
	// The raw observation is supporting detail, never the headline.
	if strings.Contains(firstLineAfter(out, "HIGH"), "Detected") {
		t.Errorf("the break line should not lead with raw observation:\n%s", out)
	}
	// The rule id has to be present so it can be looked up or suppressed.
	if !strings.Contains(out, "rtz-addon-ingress-nginx-support") {
		t.Errorf("the rule id must appear:\n%s", out)
	}
}

// A coverage gap belongs in one place, with its reason and its check command.
func TestCoverageGapsAreNotAlsoListedAsAdvisories(t *testing.T) {
	out := renderWith(t, FormatTable, sample())
	if strings.Count(out, "rtz-k8s-config-controlplane-not-assessed") != 0 {
		t.Errorf("a not-assessed finding must not appear in the finding lists:\n%s", out)
	}
	if !strings.Contains(out, "276 rules not checked") {
		t.Errorf("the gap must be reported with its rule count:\n%s", out)
	}
	if !strings.Contains(out, "kubectl get pods") {
		t.Errorf("the gap must tell the reader how to check it:\n%s", out)
	}
}

// The most dangerous output this tool can produce is an empty break list that reads as a clean
// bill of health when half the checks never ran.
func TestEmptyBreakListWarnsWhenCoverageIsIncomplete(t *testing.T) {
	r := sample()
	r.Findings = nil
	out := renderWith(t, FormatTable, r)
	if !strings.Contains(out, "Nothing found that this upgrade breaks") {
		t.Fatalf("expected an empty break section:\n%s", out)
	}
	if !strings.Contains(out, "Some checks could not run") {
		t.Errorf("an incomplete scan must qualify an empty result:\n%s", out)
	}

	r.ScanStatus = report.ScanComplete
	r.Coverage = []report.Coverage{{Source: "removed APIs", State: report.CoverageComplete}}
	out = renderWith(t, FormatTable, r)
	if strings.Contains(out, "Some checks could not run") {
		t.Errorf("a complete scan must not add the qualifier:\n%s", out)
	}
}

func TestAddonVerdictsReadAsSentences(t *testing.T) {
	cases := map[string]string{
		"SUPPORTED":              "supported",
		"ABOVE_MAX":              "does not support the target",
		"NO_VENDOR_DATA":         "publishes no compatibility matrix",
		"VERSION_UNRESOLVED":     "could not be determined",
		"VERSION_NOT_IN_CATALOG": "not in the vendor's table",
	}
	for verdict, want := range cases {
		got := addonVerdict(report.AddonStatus{Verdict: verdict, MaxK8s: "1.33"})
		if !strings.Contains(got, want) {
			t.Errorf("%s rendered as %q, want it to contain %q", verdict, got, want)
		}
	}
}

// Both machine formats must name fields identically, or one scan produces two vocabularies.
func TestJSONAndYAMLAgreeOnFieldNames(t *testing.T) {
	jsonOut := renderWith(t, FormatJSON, sample())
	yamlOut := renderWith(t, FormatYAML, sample())

	var decoded map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v", err)
	}
	for _, key := range []string{"currentVersion", "targetVersion", "scanStatus", "riskLevel", "findingCountsBySeverity"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSON is missing %q", key)
		}
		if !strings.Contains(yamlOut, key+":") {
			t.Errorf("YAML is missing %q", key)
		}
	}
}

// Machine output carries no decoration; a pipeline parses it.
func TestStructuredOutputIsPureData(t *testing.T) {
	out := renderWith(t, FormatJSON, sample())
	if strings.Contains(out, productLink) {
		t.Error("the product link must not appear in machine-readable output")
	}
	if strings.Contains(out, "COULD NOT SEE") {
		t.Error("section headings must not appear in machine-readable output")
	}
}

func TestParseFormat(t *testing.T) {
	for _, ok := range []string{"", "table", "wide", "json", "yaml", "JSON"} {
		if _, err := ParseFormat(ok); err != nil {
			t.Errorf("ParseFormat(%q) failed: %v", ok, err)
		}
	}
	if _, err := ParseFormat("toml"); err == nil {
		t.Error("an unknown format must be rejected")
	}
}

func TestPluralize(t *testing.T) {
	if got := pluralize(1, "node"); got != "1 node" {
		t.Errorf("got %q", got)
	}
	if got := pluralize(3, "node"); got != "3 nodes" {
		t.Errorf("got %q", got)
	}
}

func firstLineAfter(out, needle string) string {
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if strings.Contains(line, needle) && i+1 < len(lines) {
			return line
		}
	}
	return ""
}

// A restricted account produces the same denial for many resource types. Thirty near-identical
// lines bury the gaps that are specific, and make one permission problem look like thirty.
func TestRepeatedGapsAreGroupedByReason(t *testing.T) {
	r := sample()
	r.Coverage = []report.Coverage{
		{Source: "removed APIs", Scope: "Lease", State: report.CoverageUnavailable,
			Reason:        "listing this resource type is not permitted for this account",
			VerifyCommand: "kubectl get lease -A"},
		{Source: "removed APIs", Scope: "CSINode", State: report.CoverageUnavailable,
			Reason:        "listing this resource type is not permitted for this account",
			VerifyCommand: "kubectl get csinode -A"},
		{Source: "removed APIs", Scope: "Role", State: report.CoverageUnavailable,
			Reason:        "listing this resource type is not permitted for this account",
			VerifyCommand: "kubectl get role -A"},
		{Source: "kubelet configuration", State: report.CoverageUnavailable,
			Reason: "no node's kubelet configuration could be read", RulesSkipped: 93,
			VerifyCommand: "kubectl get --raw /api/v1/nodes/<node>/proxy/configz"},
	}
	out := renderWith(t, FormatTable, r)

	if !strings.Contains(out, "COULD NOT SEE (2)") {
		t.Errorf("three identical denials plus one other should group into two entries:\n%s", out)
	}
	// The affected types must still be named, or grouping would hide what was skipped.
	if !strings.Contains(out, "affects: CSINode, Lease, Role") {
		t.Errorf("grouped scopes must be listed and sorted:\n%s", out)
	}
	// A gap with one member keeps its command, because that command is still exactly right.
	if !strings.Contains(out, "kubectl get --raw") {
		t.Errorf("a single-scope gap must keep its check command:\n%s", out)
	}
	if strings.Contains(out, "kubectl get lease -A") {
		t.Errorf("one of many per-scope commands must not be presented as the fix:\n%s", out)
	}
}

// Rule counts have to survive grouping, or a report understates what went unchecked.
func TestGroupingSumsSkippedRuleCounts(t *testing.T) {
	gaps := groupGaps([]report.Coverage{
		{Source: "control-plane flags", Reason: "no static pods", RulesSkipped: 200},
		{Source: "control-plane flags", Reason: "no static pods", RulesSkipped: 76},
	})
	if len(gaps) != 1 {
		t.Fatalf("expected one group, got %d", len(gaps))
	}
	if gaps[0].rulesSkipped != 276 {
		t.Errorf("skipped counts must add up, got %d", gaps[0].rulesSkipped)
	}
}

// A vendor who publishes nothing and an add-on we know is too old are different facts, and the
// marker has to say which. One alarm for both overstates what we know.
func TestAddonMarkerSeparatesUnknownFromBroken(t *testing.T) {
	st := style{color: false, width: defaultWidth}
	cases := map[string]string{
		"SUPPORTED":              "ok",
		"ABOVE_MAX":              "!!",
		"BELOW_MIN":              "!!",
		"NO_VENDOR_DATA":         "??",
		"VERSION_UNRESOLVED":     "??",
		"VERSION_NOT_IN_CATALOG": "??",
	}
	for verdict, want := range cases {
		if got := addonMarker(st, verdict); got != want {
			t.Errorf("%s marked %q, want %q", verdict, got, want)
		}
	}
}

// The footer link is the only promotion in the output, and it shipped once pointing at a path
// that returned 403. This does not check the network, which would make the suite depend on a
// website being up, but it does catch the shape of that mistake: a path that has to exist.
func TestProductLinkIsABareOriginWithTracking(t *testing.T) {
	u, err := url.Parse(productLink)
	if err != nil {
		t.Fatalf("the product link does not parse: %v", err)
	}
	if u.Scheme != "https" {
		t.Errorf("the link must be https, got %q", u.Scheme)
	}
	if u.Host == "" {
		t.Error("the link has no host")
	}
	// A path is a promise that a particular page exists. The bare origin cannot 404.
	if u.Path != "" && u.Path != "/" {
		t.Errorf("the link points at the path %q, which has to keep existing; prefer the bare origin", u.Path)
	}
	if u.Query().Get("utm_source") == "" {
		t.Error("the link carries no utm_source, so nothing can be attributed to the tool")
	}
}

// It also has to actually reach the reader.
func TestProductLinkIsPrintedInTheHumanReport(t *testing.T) {
	out := renderWith(t, FormatTable, sample())
	if !strings.Contains(out, productLink) {
		t.Errorf("the footer link is missing from the report:\n%s", out)
	}
}

func eolFinding(rule, product, name, cycle, window, date, resource string, days int, sev catalog.Severity) report.Finding {
	d := days
	return report.Finding{
		RuleID: rule, Title: name + " " + cycle, Category: report.CategoryEOL, Severity: sev,
		EnforcementLevel: "advisory", ResourceName: resource, SourceURL: "https://endoflife.date/" + product,
		EndOfLife: &report.EndOfLife{
			Product: product, ProductName: name, Cycle: cycle, Date: date, DaysLeft: &d, Window: window,
			Images: []string{product + ":" + cycle}, CheckedAt: "2026-12-11",
		},
	}
}

func eolSample() report.Result {
	r := sample()
	r.Addons = []report.AddonStatus{{AddonID: "coredns", DisplayName: "CoreDNS", InstalledVersion: "1.11.1", Verdict: "SUPPORTED"}}
	r.Findings = append(r.Findings,
		eolFinding("rtz-eol-nodejs-22", "nodejs", "Node.js", "22", report.EOLWindow180d, "2027-04-30", "Deployment/api/gateway", 138, catalog.SeverityLow),
		eolFinding("rtz-eol-postgresql-14", "postgresql", "PostgreSQL", "14", report.EOLWindowPast, "2026-11-12", "StatefulSet/db/orders-pg", -31, catalog.SeverityHigh),
		eolFinding("rtz-eol-ruby-3.3", "ruby", "Ruby", "3.3", report.EOLWindow90d, "2027-03-31", "Deployment/web/storefront", 108, catalog.SeverityLow),
		eolFinding("rtz-eol-nodejs-22", "nodejs", "Node.js", "22", report.EOLWindow180d, "2027-04-30", "Deployment/api/worker", 138, catalog.SeverityLow),
	)
	r.EndOfLife = &report.EOLSummary{ImagesChecked: 9, UnmatchedImages: 4, NotChecked: []string{"CronJobs", "Jobs", "bare pods"}}
	return r
}

func TestEndOfLifeSection(t *testing.T) {
	out := renderWith(t, FormatTable, eolSample())

	if !strings.Contains(out, "END OF LIFE (3)") {
		t.Fatalf("want an END OF LIFE section with three rows:\n%s", out)
	}
	addons, eolAt, reading := strings.Index(out, "ADD-ONS"), strings.Index(out, "END OF LIFE"), strings.Index(out, "WORTH READING")
	if !(addons < eolAt && eolAt < reading) {
		t.Errorf("END OF LIFE belongs after ADD-ONS and before WORTH READING:\n%s", out)
	}

	section := out[eolAt:reading]
	past, ruby, node := strings.Index(section, "PAST"), strings.Index(section, "Ruby 3.3"), strings.Index(section, "Node.js 22")
	if !(past >= 0 && past < ruby && ruby < node) {
		t.Errorf("rows must run most urgent first:\n%s", section)
	}
	for _, want := range []string{
		"StatefulSet/db/orders-pg", "ended 2026-11-12", "ends 2027-03-31",
		// Two workloads on Node.js 22 are one row with a count.
		"Deployment/api/gateway +1 more", "source: endoflife.date, checked 2026-12-11",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("section missing %q:\n%s", want, section)
		}
	}
	if strings.Count(section, "Node.js 22") != 1 {
		t.Errorf("the same cycle in two workloads must be one row:\n%s", section)
	}

	// An EOL finding is not an upgrade break and not something "worth reading" about the path.
	breaks := out[strings.Index(out, "BREAKS"):addons]
	if strings.Contains(breaks, "PostgreSQL") || strings.Contains(out[reading:], "Node.js") {
		t.Errorf("EOL findings leaked into another section:\n%s", out)
	}
}

func TestEndOfLifeWideListsEveryWorkload(t *testing.T) {
	out := renderWith(t, FormatWide, eolSample())
	for _, want := range []string{"Deployment/api/worker runs nodejs:22", "https://endoflife.date/postgresql"} {
		if !strings.Contains(out, want) {
			t.Errorf("wide output missing %q:\n%s", want, out)
		}
	}
}

func TestEndOfLifeSectionOmittedWhenEmpty(t *testing.T) {
	r := sample()
	r.EndOfLife = &report.EOLSummary{NotChecked: []string{"CronJobs", "Jobs", "bare pods"}}
	if out := renderWith(t, FormatTable, r); strings.Contains(out, "END OF LIFE") {
		t.Errorf("no rows means no section:\n%s", out)
	}
}

func TestEndOfLifeCouldNotSee(t *testing.T) {
	out := renderWith(t, FormatTable, eolSample())
	gaps := out[strings.Index(out, "COULD NOT SEE"):]
	if !strings.Contains(gaps, "COULD NOT SEE (2)") {
		t.Errorf("the end-of-life line counts as an entry:\n%s", gaps)
	}
	for _, want := range []string{"CronJobs, Jobs and bare pods were not checked for end of life", "4 images matched no", "Dockerfile"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("COULD NOT SEE missing %q:\n%s", want, gaps)
		}
	}
	// The closing line stays last.
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if !strings.Contains(lines[len(lines)-1], productLink) {
		t.Errorf("the closing line must stay last, got %q", lines[len(lines)-1])
	}

	// With no other gap, the end-of-life line still gets a COULD NOT SEE section of its own.
	r := eolSample()
	r.Coverage = nil
	if out := renderWith(t, FormatTable, r); !strings.Contains(out, "COULD NOT SEE (1)") {
		t.Errorf("the end-of-life limits must show even on an otherwise complete scan:\n%s", out)
	}

	// With --no-eol there is no summary, and nothing about end of life is printed at all.
	r = sample()
	if out := renderWith(t, FormatTable, r); strings.Contains(out, "end of life") {
		t.Errorf("--no-eol output must not mention end of life:\n%s", out)
	}
}

func TestEndOfLifeStaleWarning(t *testing.T) {
	r := eolSample()
	for i := range r.Findings {
		if r.Findings[i].EndOfLife != nil && r.Findings[i].EndOfLife.Product == "ruby" {
			r.Findings[i].EndOfLife.Stale = true
		}
	}
	if out := renderWith(t, FormatTable, r); !strings.Contains(out, "The dates for Ruby were last checked more than 180 days") {
		t.Errorf("a stale source must be said:\n%s", out)
	}
}

func TestEndOfLifeUnknownVersionRow(t *testing.T) {
	r := sample()
	r.Findings = append(r.Findings, report.Finding{
		RuleID: "rtz-eol-redis-version-unknown", Category: report.CategoryEOL, Severity: catalog.SeverityInfo,
		EnforcementLevel: "advisory", ResourceName: "Deployment/cache/redis", SourceURL: "https://endoflife.date/redis",
		EndOfLife: &report.EndOfLife{Product: "redis", ProductName: "Redis", Window: report.EOLWindowUnknown,
			Reason: `the image uses the "latest" tag, which does not name a version`, CheckedAt: "2026-12-11"},
	})
	out := renderWith(t, FormatTable, r)
	for _, want := range []string{"??", "Redis", "version unknown", `"latest" tag`} {
		if !strings.Contains(out, want) {
			t.Errorf("unknown-version row missing %q:\n%s", want, out)
		}
	}
}

// JSON keeps one finding per workload, each with its own end-of-life detail.
func TestEndOfLifeJSONKeepsEveryWorkload(t *testing.T) {
	var doc struct {
		Findings []struct {
			RuleID       string `json:"ruleId"`
			ResourceName string `json:"resourceName"`
			Category     string `json:"category"`
			EndOfLife    *struct {
				Date      string `json:"date"`
				CheckedAt string `json:"checkedAt"`
			} `json:"endOfLife"`
			SourceURL string `json:"sourceUrl"`
		} `json:"findings"`
		EndOfLife *struct {
			UnmatchedImages int `json:"unmatchedImages"`
		} `json:"endOfLife"`
	}
	if err := json.Unmarshal([]byte(renderWith(t, FormatJSON, eolSample())), &doc); err != nil {
		t.Fatal(err)
	}
	node := 0
	for _, f := range doc.Findings {
		if f.RuleID == "rtz-eol-nodejs-22" {
			node++
			if f.Category != "eol" || f.EndOfLife == nil || f.EndOfLife.Date == "" || f.EndOfLife.CheckedAt == "" || f.SourceURL == "" {
				t.Errorf("an EOL finding must carry its date, source and check date: %+v", f)
			}
		}
	}
	if node != 2 {
		t.Errorf("JSON must keep each workload, got %d node findings", node)
	}
	if doc.EndOfLife == nil || doc.EndOfLife.UnmatchedImages != 4 {
		t.Errorf("JSON must carry the end-of-life summary: %+v", doc.EndOfLife)
	}
}
