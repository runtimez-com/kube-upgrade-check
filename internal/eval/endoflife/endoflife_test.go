package endoflife

import (
	"strings"
	"testing"
	"time"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
	"github.com/runtimez-com/kube-upgrade-check/internal/report"
)

// scanTime is pinned so the windows below never move with the calendar.
var scanTime = time.Date(2026, 12, 13, 15, 30, 0, 0, time.UTC)

func products() []catalog.LifecycleProduct {
	return []catalog.LifecycleProduct{
		{
			ID: "postgresql", Name: "PostgreSQL", ImagePatterns: []string{"postgres", "bitnami/postgresql"},
			Cycles: []catalog.LifecycleCycle{
				{Cycle: "18", EOL: "2030-11-14"}, {Cycle: "14", EOL: "2026-11-12"}, {Cycle: "13", EOL: "2025-11-13"},
			},
			Source: "https://endoflife.date/postgresql", CheckedAt: "2026-12-11",
		},
		{
			ID: "nodejs", Name: "Node.js", ImagePatterns: []string{"library/node"},
			Cycles: []catalog.LifecycleCycle{
				{Cycle: "26", EOL: "2029-04-30"},
				{Cycle: "24", EOL: "2026-12-13"}, // today: past
				{Cycle: "23", EOL: "2027-01-12"}, // 30 days: medium
				{Cycle: "22", EOL: "2027-05-30"}, // 168 days: 180d window
				{Cycle: "21", EOL: "2027-06-12"}, // 181 days: no finding
			},
			Source: "https://endoflife.date/nodejs", CheckedAt: "2026-12-11",
		},
		{
			ID: "ruby", Name: "Ruby", ImagePatterns: []string{"ruby"},
			Cycles: []catalog.LifecycleCycle{
				{Cycle: "3.4"},                    // no date announced
				{Cycle: "3.3", EOL: "2027-01-13"}, // 31 days: 90d window
				{Cycle: "3.2", EOL: "2027-03-13"}, // 90 days: 90d window
				{Cycle: "3.1", EOL: "2027-03-14"}, // 91 days: 180d window
			},
			// Checked more than 180 days before the scan.
			Source: "https://endoflife.date/ruby", CheckedAt: "2026-06-01",
		},
	}
}

func inv(workloads ...inventory.Workload) *inventory.Inventory {
	return &inventory.Inventory{
		Workloads: workloads,
		Collected: map[string]inventory.CollectionState{inventory.CollectorWorkloads: {OK: true}},
	}
}

func deploy(ns, name string, images ...string) inventory.Workload {
	w := inventory.Workload{Kind: "Deployment", Namespace: ns, Name: name}
	for i, img := range images {
		w.Containers = append(w.Containers, inventory.Container{Name: "c" + string(rune('0'+i)), Image: img})
	}
	return w
}

func only(t *testing.T, r Result) report.Finding {
	t.Helper()
	if len(r.Findings) != 1 {
		t.Fatalf("want exactly one finding, got %d: %+v", len(r.Findings), r.Findings)
	}
	return r.Findings[0]
}

func TestWindows(t *testing.T) {
	cases := []struct {
		image    string
		window   string
		severity catalog.Severity
		days     int
	}{
		{"postgres:13.18", report.EOLWindowPast, catalog.SeverityHigh, -395},
		{"postgres:14.11-alpine", report.EOLWindowPast, catalog.SeverityHigh, -31},
		{"node:24-alpine", report.EOLWindowPast, catalog.SeverityHigh, 0},
		{"node:23-alpine", report.EOLWindow30d, catalog.SeverityMedium, 30},
		{"ruby:3.3-slim", report.EOLWindow90d, catalog.SeverityLow, 31},
		{"ruby:3.2", report.EOLWindow90d, catalog.SeverityLow, 90},
		{"ruby:3.1", report.EOLWindow180d, catalog.SeverityLow, 91},
		{"node:22-bookworm-slim", report.EOLWindow180d, catalog.SeverityLow, 168},
	}
	for _, tc := range cases {
		t.Run(tc.image, func(t *testing.T) {
			f := only(t, Analyze(inv(deploy("app", "web", tc.image)), products(), scanTime))
			e := f.EndOfLife
			if e == nil || e.Window != tc.window || f.Severity != tc.severity || e.DaysLeft == nil || *e.DaysLeft != tc.days {
				t.Fatalf("got window %v severity %s days %v, want %s %s %d", e, f.Severity, e.DaysLeft, tc.window, tc.severity, tc.days)
			}
			if f.Category != report.CategoryEOL || f.EnforcementLevel != "advisory" || f.ScoreImpact != 0 {
				t.Errorf("an EOL finding must be category eol, advisory, impact 0: %+v", f)
			}
			if f.SourceURL == "" || e.CheckedAt == "" {
				t.Errorf("every date must carry its source and check date: %+v", f)
			}
		})
	}
}

func TestNoFindingWhenSupportedLongEnough(t *testing.T) {
	for _, image := range []string{"node:21", "node:26", "postgres:18.1", "ruby:3.4.1"} {
		if r := Analyze(inv(deploy("app", "web", image)), products(), scanTime); len(r.Findings) != 0 {
			t.Errorf("%s: want no finding, got %+v", image, r.Findings)
		}
	}
}

func TestPlainWords(t *testing.T) {
	f := only(t, Analyze(inv(deploy("db", "orders-pg", "postgres:14.11")), products(), scanTime))
	if f.Description != "PostgreSQL 14 reached end of life on 2026-11-12 and no longer gets security fixes." {
		t.Errorf("description: %q", f.Description)
	}
	if !strings.HasPrefix(f.Recommendation, "Plan a move to a supported PostgreSQL release.") {
		t.Errorf("recommendation: %q", f.Recommendation)
	}
	if f.RuleID != "rtz-eol-postgresql-14" || f.ResourceName != "Deployment/db/orders-pg" {
		t.Errorf("rule %q resource %q", f.RuleID, f.ResourceName)
	}
}

// Never guess: a product whose version cannot be read is reported, as INFO, with the reason.
func TestUnknownVersionIsReportedNotPassed(t *testing.T) {
	for _, image := range []string{"postgres:latest", "postgres", "postgres@sha256:ab12", "postgres:alpine", "postgres:8.4"} {
		f := only(t, Analyze(inv(deploy("db", "pg", image)), products(), scanTime))
		if f.EndOfLife.Window != report.EOLWindowUnknown || f.Severity != catalog.SeverityInfo || f.EndOfLife.Reason == "" {
			t.Errorf("%s: want an unknown-version finding with a reason, got %+v %+v", image, f, f.EndOfLife)
		}
		if !strings.Contains(f.Description, "This is not a pass") {
			t.Errorf("%s: the description must not read as fine: %q", image, f.Description)
		}
	}
}

// One finding per product cycle per workload: two containers carrying it make one finding with
// both images, and init containers count.
func TestOneFindingPerCyclePerWorkload(t *testing.T) {
	w := deploy("api", "gateway", "node:22-alpine", "node:22.4.1-slim")
	w.InitContainers = []inventory.Container{{Name: "migrate", Image: "postgres:14"}}
	r := Analyze(inv(w, deploy("api", "worker", "node:22-alpine")), products(), scanTime)

	byKey := map[string]report.Finding{}
	for _, f := range r.Findings {
		byKey[f.RuleID+" "+f.ResourceName] = f
	}
	if len(r.Findings) != 3 {
		t.Fatalf("want node 22 on gateway, postgres 14 on gateway, node 22 on worker; got %d: %+v", len(r.Findings), r.Findings)
	}
	gw := byKey["rtz-eol-nodejs-22 Deployment/api/gateway"]
	if len(gw.EndOfLife.Images) != 2 || len(gw.Evidence) != 2 {
		t.Errorf("both node images belong on one finding: %+v", gw.EndOfLife.Images)
	}
	if _, ok := byKey["rtz-eol-postgresql-14 Deployment/api/gateway"]; !ok {
		t.Error("an init container's image must be checked")
	}
	if _, ok := byKey["rtz-eol-nodejs-22 Deployment/api/worker"]; !ok {
		t.Error("the same cycle in another workload is its own finding")
	}
}

// Team-built images are not findings; they are counted, once per distinct reference.
func TestUnmatchedImagesAreCountedNotReported(t *testing.T) {
	r := Analyze(inv(
		deploy("team", "api", "registry.example.com/team/api:3f9a2c1", "postgres:18"),
		deploy("team", "api-canary", "registry.example.com/team/api:3f9a2c1"),
		deploy("team", "web", "ghcr.io/acme/web:main"),
	), products(), scanTime)
	if len(r.Findings) != 0 {
		t.Errorf("team images and a supported database are not findings: %+v", r.Findings)
	}
	if r.Summary.ImagesChecked != 3 || r.Summary.UnmatchedImages != 2 {
		t.Errorf("summary %+v: want 3 checked, 2 unmatched", r.Summary)
	}
	if strings.Join(r.Summary.NotChecked, ",") != "CronJobs,Jobs,bare pods" {
		t.Errorf("not-checked kinds: %v", r.Summary.NotChecked)
	}
}

func TestStaleCatalogIsFlagged(t *testing.T) {
	ruby := only(t, Analyze(inv(deploy("web", "storefront", "ruby:3.3")), products(), scanTime))
	if !ruby.EndOfLife.Stale {
		t.Error("a product checked more than 180 days before the scan must be marked stale")
	}
	pg := only(t, Analyze(inv(deploy("db", "pg", "postgres:14")), products(), scanTime))
	if pg.EndOfLife.Stale {
		t.Error("a product checked two days ago is not stale")
	}
}

// Without the workloads there is nothing to check, and the summary must say so rather than
// report zero images as a clean result.
func TestUnreadWorkloadsAreSaid(t *testing.T) {
	i := inv(deploy("db", "pg", "postgres:14"))
	i.Collected[inventory.CollectorWorkloads] = inventory.CollectionState{OK: false, Reason: "forbidden"}
	r := Analyze(i, products(), scanTime)
	if len(r.Findings) != 0 || r.Summary.Unavailable == "" {
		t.Errorf("want no findings and an unavailable reason, got %+v", r)
	}
}

// The clock is the caller's: the same inventory read on two dates gives two answers.
func TestClockComesFromTheCaller(t *testing.T) {
	early := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if r := Analyze(inv(deploy("db", "pg", "postgres:14")), products(), early); len(r.Findings) != 0 {
		t.Errorf("PostgreSQL 14 was more than 180 days from EOL on 2026-01-01: %+v", r.Findings)
	}
	if r := Analyze(inv(deploy("db", "pg", "postgres:14")), products(), scanTime); len(r.Findings) != 1 {
		t.Errorf("PostgreSQL 14 is past EOL on 2026-12-13: %+v", r.Findings)
	}
}
