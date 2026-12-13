package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
	"github.com/runtimez-com/kube-upgrade-check/internal/render"
	"github.com/runtimez-com/kube-upgrade-check/internal/report"
	"github.com/runtimez-com/kube-upgrade-check/internal/source"
)

// eolScanTime is pinned. PostgreSQL 14 reached end of life on 2026-11-12, so it is past here
// whatever the date the test runs.
var eolScanTime = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

// eolInventory is a cluster whose only interesting fact is a database past its end of life. Every
// collector it reports on succeeded, so nothing else in the scan has anything to say.
func eolInventory() *inventory.Inventory {
	return &inventory.Inventory{
		ClusterName: "eol-fixture", ServerVersion: "v1.33.4",
		Workloads: []inventory.Workload{
			{Kind: "StatefulSet", Namespace: "db", Name: "orders-pg",
				Containers: []inventory.Container{{Name: "postgres", Image: "postgres:14.11-alpine"}}},
			{Kind: "Deployment", Namespace: "api", Name: "gateway",
				Containers:     []inventory.Container{{Name: "app", Image: "registry.example.com/team/gateway:3f9a2c1"}},
				InitContainers: []inventory.Container{{Name: "wait", Image: "busybox:1.36"}}},
		},
		Collected: map[string]inventory.CollectionState{inventory.CollectorWorkloads: {OK: true}},
	}
}

func assembleEOL(t *testing.T, withEOL bool) report.Result {
	t.Helper()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return assemble(eolInventory(), source.Result{}, cat, "v1.33.4", "1.34", eolScanTime, withEOL)
}

func eolFindings(r report.Result) []report.Finding {
	var out []report.Finding
	for _, f := range r.Findings {
		if f.Category == report.CategoryEOL {
			out = append(out, f)
		}
	}
	return out
}

// The end-of-life check runs by default, from the embedded catalog, and reaches every output.
func TestScanReportsEndOfLifeByDefault(t *testing.T) {
	r := assembleEOL(t, true)
	found := eolFindings(r)
	if len(found) != 1 || found[0].RuleID != "rtz-eol-postgresql-14" || found[0].Severity != catalog.SeverityHigh {
		t.Fatalf("want one HIGH PostgreSQL 14 finding, got %+v", found)
	}
	if r.EndOfLife == nil || r.EndOfLife.UnmatchedImages != 2 {
		t.Errorf("summary %+v: the team image and busybox are unmatched", r.EndOfLife)
	}

	var buf bytes.Buffer
	if err := (&render.Printer{Out: &buf, Format: render.FormatTable}).Print(r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"END OF LIFE (1)", "PostgreSQL 14", "StatefulSet/db/orders-pg", "ended 2026-11-12", "source: endoflife.date"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("terminal report missing %q:\n%s", want, buf.String())
		}
	}
}

// --no-eol removes every trace of the check, for CI jobs that gate only the upgrade.
func TestNoEOLHidesTheCheck(t *testing.T) {
	r := assembleEOL(t, false)
	if found := eolFindings(r); len(found) != 0 || r.EndOfLife != nil {
		t.Fatalf("--no-eol still produced %d findings and summary %+v", len(found), r.EndOfLife)
	}
	var buf bytes.Buffer
	if err := (&render.Printer{Out: &buf, Format: render.FormatTable}).Print(r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(buf.String()), "end of life") {
		t.Errorf("--no-eol output mentions end of life:\n%s", buf.String())
	}
}

// A past-EOL image trips --fail-on high, and exits 4, like any other HIGH finding.
func TestFailOnHighTripsOnAPastEOLImage(t *testing.T) {
	threshold, err := failOnThreshold("high")
	if err != nil {
		t.Fatal(err)
	}
	severities := func(r report.Result) []catalog.Severity {
		var out []catalog.Severity
		for _, f := range r.Findings {
			out = append(out, f.Severity)
		}
		return out
	}

	err = gate(threshold, severities(assembleEOL(t, true)), "findings")
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 4 {
		t.Fatalf("want exit 4 from --fail-on high, got %v", err)
	}
	if err := gate(threshold, severities(assembleEOL(t, false)), "findings"); err != nil {
		t.Errorf("with --no-eol nothing else in the fixture reaches high, got %v", err)
	}
}

// The end-of-life check never moves the upgrade risk score.
func TestEndOfLifeLeavesTheScoreAlone(t *testing.T) {
	with, without := assembleEOL(t, true), assembleEOL(t, false)
	if with.Score != without.Score || with.RiskLevel != without.RiskLevel {
		t.Errorf("EOL findings moved the score from %d/%s to %d/%s",
			without.Score, without.RiskLevel, with.Score, with.RiskLevel)
	}
	if with.ScanStatus != without.ScanStatus {
		t.Errorf("the end-of-life check's limits changed the scan status from %s to %s",
			without.ScanStatus, with.ScanStatus)
	}
}

// The flag exists and is off by default, so EOL mode is on in the normal scan.
func TestNoEOLFlagDefaultsOff(t *testing.T) {
	flag := newCheckCmd().Flags().Lookup("no-eol")
	if flag == nil || flag.DefValue != "false" {
		t.Fatalf("want a --no-eol flag defaulting to false, got %+v", flag)
	}
}

// --html writes the same scan as a page, with the END OF LIFE section, and --no-eol leaves it out.
func TestHTMLReportCarriesEndOfLife(t *testing.T) {
	dir := t.TempDir()

	with := filepath.Join(dir, "with.html")
	if err := writeHTMLReport(with, assembleEOL(t, true)); err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(with)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`id="end-of-life"`, "PostgreSQL 14", "StatefulSet/db/orders-pg", "ended 2026-11-12"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("HTML report missing %q", want)
		}
	}

	without := filepath.Join(dir, "without.html")
	if err := writeHTMLReport(without, assembleEOL(t, false)); err != nil {
		t.Fatal(err)
	}
	page, err = os.ReadFile(without)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(page)), "end of life") {
		t.Error("--no-eol HTML report mentions end of life")
	}
}

func TestHTMLReportUnwritablePath(t *testing.T) {
	err := writeHTMLReport(filepath.Join(t.TempDir(), "missing", "report.html"), assembleEOL(t, true))
	if err == nil || !strings.Contains(err.Error(), "could not write the HTML report") {
		t.Errorf("want a plain error naming the HTML report, got %v", err)
	}
}

func TestHTMLFlagDefaultsOff(t *testing.T) {
	flag := newCheckCmd().Flags().Lookup("html")
	if flag == nil || flag.DefValue != "" {
		t.Fatalf("want an --html flag defaulting to empty, got %+v", flag)
	}
}
