package render

import (
	"bytes"
	"html/template"
	"regexp"
	"strings"
	"testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/report"
)

func renderHTML(t *testing.T, r report.Result) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// The page carries the same sections as the terminal report, in the same order, with the
// closing line last.
func TestHTMLSectionsInTerminalOrder(t *testing.T) {
	out := renderHTML(t, eolSample())
	// The template writes the link HTML-escaped: each & in its query string becomes &amp;.
	link := template.HTMLEscapeString(productLink)
	order := []string{
		`id="breaks"`, `id="addons"`, `id="end-of-life"`, `id="worth-reading"`, `id="could-not-see"`,
		"<footer>", link,
	}
	last := -1
	for _, marker := range order {
		i := strings.Index(out, marker)
		if i < 0 {
			t.Fatalf("page missing %q", marker)
		}
		if i < last {
			t.Errorf("%q is out of order", marker)
		}
		last = i
	}
	if tail := out[strings.LastIndex(out, link):]; strings.Contains(tail, "<p") {
		t.Errorf("something is printed after the closing line:\n%s", tail)
	}
}

func TestHTMLEndOfLifeSection(t *testing.T) {
	out := renderHTML(t, eolSample())
	section := out[strings.Index(out, `id="end-of-life"`):strings.Index(out, `id="worth-reading"`)]
	for _, want := range []string{
		"End of life <span class=\"count\">(3)</span>",
		"PostgreSQL 14", "ended 2026-11-12", "StatefulSet/db/orders-pg", "postgresql:14",
		"Node.js 22", "Deployment/api/gateway", "Deployment/api/worker", "ends 2027-04-30",
		`href="https://endoflife.date/postgresql"`, "source: endoflife.date, checked 2026-12-11",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("END OF LIFE section missing %q:\n%s", want, section)
		}
	}
	// Most urgent first, as in the terminal.
	if strings.Index(section, "PostgreSQL 14") > strings.Index(section, "Node.js 22") {
		t.Error("PAST should come before 180d")
	}
	// The section owns these findings; they are not repeated under BREAKS or WORTH READING.
	if strings.Count(out, "PostgreSQL 14") != 1 {
		t.Errorf("PostgreSQL 14 appears %d times", strings.Count(out, "PostgreSQL 14"))
	}
}

func TestHTMLEndOfLifeOmittedWhenEmpty(t *testing.T) {
	out := renderHTML(t, sample())
	if strings.Contains(out, `id="end-of-life"`) || strings.Contains(strings.ToLower(out), "end of life") {
		t.Errorf("a scan with no EOL findings and no EOL summary mentions end of life")
	}
}

func TestHTMLCouldNotSeeEndOfLife(t *testing.T) {
	out := renderHTML(t, eolSample())
	gaps := out[strings.Index(out, `id="could-not-see"`):]
	for _, want := range []string{"Could not see <span class=\"count\">(2)</span>", "end of life",
		"CronJobs, Jobs and bare pods were not checked for end of life.", "4 images matched no catalogued"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("COULD NOT SEE missing %q:\n%s", want, gaps)
		}
	}
}

func TestHTMLStaleWarning(t *testing.T) {
	r := eolSample()
	for i := range r.Findings {
		if r.Findings[i].EndOfLife != nil && r.Findings[i].EndOfLife.Product == "ruby" {
			r.Findings[i].EndOfLife.Stale = true
		}
	}
	if out := renderHTML(t, r); !strings.Contains(out, "The dates for Ruby were last checked more than 180 days") {
		t.Error("stale warning missing")
	}
}

// Workload names, images and every other value from the cluster are text, never markup.
func TestHTMLEscapesClusterData(t *testing.T) {
	r := eolSample()
	r.Cluster = `<img src=x onerror=alert(1)>`
	r.Findings = append(r.Findings, eolFinding("rtz-eol-redis-7.2", "redis", "Redis", "7.2",
		report.EOLWindowPast, "2026-02-28", `Deployment/x/<script>alert(1)</script>`, -10, catalog.SeverityHigh))
	r.Findings[0].SourceURL = "javascript:alert(1)"
	out := renderHTML(t, r)
	for _, bad := range []string{"<script>alert", "<img src=x", `href="javascript:`} {
		if strings.Contains(out, bad) {
			t.Errorf("cluster data reached the page unescaped: %q", bad)
		}
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("the escaped workload name should still be shown")
	}
}

// The page loads nothing from anywhere: no script, no stylesheet, no image, no font.
func TestHTMLIsSelfContained(t *testing.T) {
	out := renderHTML(t, eolSample())
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "@import", "url("} {
		if strings.Contains(out, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	// The only attributes that point anywhere are plain links the reader may click.
	if m := regexp.MustCompile(`\s(src|srcset|action|poster)=`).FindString(out); m != "" {
		t.Errorf("page loads a resource: %q", m)
	}
}

func TestHTMLCleanScan(t *testing.T) {
	r := sample()
	r.Findings = nil
	r.Coverage = nil
	r.ScanStatus = report.ScanComplete
	out := renderHTML(t, r)
	if !strings.Contains(out, "Nothing found that this upgrade breaks.") {
		t.Error("clean scan should say so")
	}
	if strings.Contains(out, "Some checks could not run") || strings.Contains(out, `id="could-not-see"`) {
		t.Error("complete scan should not warn about gaps")
	}
}
