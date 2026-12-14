package render

import (
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/report"
	"github.com/runtimez-com/kube-upgrade-check/internal/support"
)

// WriteHTML writes the scan as one self-contained HTML page: the terminal report's sections, in
// the same order, with the detail wide mode prints shown in full.
//
// The page loads nothing. Styles are inline and there is no script, font or image from anywhere,
// so it opens the same from a laptop, a CI artifact store or an air-gapped bastion, and opening
// it tells no one that it was opened. Every value from the cluster goes through html/template,
// which escapes it for where it lands: a workload named "<script>" is text, not markup.
func WriteHTML(w io.Writer, r report.Result) error {
	return htmlPage.Execute(w, buildHTMLReport(r))
}

// htmlReport is what the template reads. Every decision about what to show is made here, in Go,
// with the same helpers the terminal report uses, so the two cannot drift apart; the template
// only lays it out.
type htmlReport struct {
	Cluster        string
	Details        string
	Target         string
	Score          int
	RiskLevel      string
	RiskClass      string
	CheckedAt      string
	ToolVersion    string
	ScanIncomplete bool

	Breaks     []htmlFinding
	Addons     []htmlAddon
	AddonNotes []string
	EndOfLife  []htmlEOLRow
	EOLSources string
	EOLStale   string
	Advisories []htmlFinding
	Gaps       []htmlGap

	Support     string
	Patch       string
	ProductLink string
}

type htmlFinding struct {
	Severity       string
	SeverityClass  string
	Headline       string
	RuleID         string
	Recommendation string
	Quote          string
	SourceURL      string
	Evidence       []string
	VerifyCommand  string
}

type htmlAddon struct {
	Marker      string
	MarkerClass string
	Label       string
	Verdict     string
}

type htmlEOLRow struct {
	Badge      string
	BadgeClass string
	Product    string
	When       string
	Reason     string
	SourceURL  string
	Workloads  []htmlEOLWorkload
}

type htmlEOLWorkload struct {
	Resource string
	Images   string
}

type htmlGap struct {
	Source       string
	Reason       string
	Scopes       string
	RulesSkipped int
	Verify       string
}

func buildHTMLReport(r report.Result) htmlReport {
	details := []string{r.CurrentVersion}
	if r.Provider != "" {
		details = append(details, r.Provider)
	}
	details = append(details, pluralize(r.NodeCount, "node"))

	out := htmlReport{
		Cluster:        nameOr(r.Cluster, "(unnamed context)"),
		Details:        strings.Join(details, ", "),
		Target:         r.TargetVersion,
		Score:          r.Score,
		RiskLevel:      r.RiskLevel,
		RiskClass:      strings.ToLower(r.RiskLevel),
		ToolVersion:    r.ToolVersion,
		ScanIncomplete: r.ScanStatus != report.ScanComplete,
		Support:        support.Describe(r.Support, r.CurrentVersion),
		ProductLink:    productLink,
	}
	if !r.CheckedAt.IsZero() {
		out.CheckedAt = r.CheckedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	if r.PatchCurrency != nil && !r.PatchCurrency.UpToDate {
		out.Patch = fmt.Sprintf("This cluster runs %s; the newest patch of that minor is %s.",
			r.PatchCurrency.CurrentPatch, r.PatchCurrency.LatestPatch)
	}

	breaks, advisories := split(r.Findings)
	for _, f := range breaks {
		out.Breaks = append(out.Breaks, htmlFindingFrom(f))
	}
	for _, f := range advisories {
		out.Advisories = append(out.Advisories, htmlFindingFrom(f))
	}

	for _, a := range r.Addons {
		marker, class := "??", "unknown"
		switch a.Verdict {
		case "SUPPORTED":
			marker, class = "ok", "ok"
		case "ABOVE_MAX", "BELOW_MIN":
			marker, class = "!!", "bad"
		}
		out.Addons = append(out.Addons, htmlAddon{
			Marker: marker, MarkerClass: class,
			Label:   a.DisplayName + " " + nameOr(a.InstalledVersion, "version unknown"),
			Verdict: addonVerdict(a) + addonHop(a),
		})
	}
	out.AddonNotes = addonNotes(r.Addons)

	rows := endOfLifeRows(r.Findings)
	for _, row := range rows {
		h := htmlEOLRow{
			Badge: eolBadgeText(row.window), BadgeClass: "eol-" + row.window,
			Product: row.product, When: eolWhen(row), Reason: row.reason, SourceURL: row.source,
		}
		for _, f := range row.findings {
			images := ""
			if f.EndOfLife != nil {
				images = strings.Join(f.EndOfLife.Images, ", ")
			}
			h.Workloads = append(h.Workloads, htmlEOLWorkload{Resource: f.ResourceName, Images: images})
		}
		out.EndOfLife = append(out.EndOfLife, h)
	}
	if len(rows) > 0 {
		out.EOLSources = eolSources(rows)
		out.EOLStale = eolStale(rows)
	}

	for _, g := range groupGaps(unavailable(r.Coverage)) {
		out.Gaps = append(out.Gaps, htmlGap{
			Source: g.source, Reason: g.reason, Scopes: strings.Join(g.scopes, ", "),
			RulesSkipped: g.rulesSkipped, Verify: g.verify,
		})
	}
	// As in the terminal report: the end-of-life check's limits are by design, so they are a line
	// here rather than a coverage row.
	if eolGap := endOfLifeGap(r.EndOfLife); eolGap != "" {
		out.Gaps = append(out.Gaps, htmlGap{Source: "end of life", Reason: eolGap})
	}
	return out
}

func htmlFindingFrom(f report.Finding) htmlFinding {
	return htmlFinding{
		Severity:       strings.TrimSpace(severityLabel(f.Severity)),
		SeverityClass:  severityClass(f.Severity),
		Headline:       headline(f),
		RuleID:         f.RuleID,
		Recommendation: f.Recommendation,
		Quote:          f.Quote,
		SourceURL:      f.SourceURL,
		Evidence:       f.Evidence,
		VerifyCommand:  f.VerifyCommand,
	}
}

func severityClass(s catalog.Severity) string {
	switch s {
	case catalog.SeverityCritical:
		return "crit"
	case catalog.SeverityHigh:
		return "high"
	case catalog.SeverityMedium:
		return "med"
	case catalog.SeverityLow:
		return "low"
	default:
		return "info"
	}
}

// eolBadgeText is eolBadge without the terminal colour: the class carries the colour in HTML, and
// the word carries the meaning in both.
func eolBadgeText(window string) string {
	switch window {
	case report.EOLWindowPast:
		return "PAST"
	case report.EOLWindow30d, report.EOLWindow90d, report.EOLWindow180d:
		return window
	default:
		return "??"
	}
}

var htmlPage = template.Must(template.New("report").Parse(htmlTemplate))

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Cluster}} — upgrade to {{.Target}}</title>
<style>
:root {
  --fg: #1c1e21; --muted: #5f6670; --line: #e3e6ea; --bg: #ffffff; --panel: #f6f7f9;
  --red: #b42318; --amber: #a15c07; --blue: #1d5fb4; --green: #1a7f37;
}
@media (prefers-color-scheme: dark) {
  :root {
    --fg: #e6e8eb; --muted: #9aa3ad; --line: #2c3238; --bg: #14171a; --panel: #1b1f23;
    --red: #f97066; --amber: #f5b14c; --blue: #77a7f2; --green: #56c271;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 32px 24px 48px; }
header { border-bottom: 1px solid var(--line); padding-bottom: 20px; margin-bottom: 8px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 13px; letter-spacing: .08em; text-transform: uppercase; margin: 32px 0 12px;
  color: var(--muted); }
h2 .count { font-weight: normal; }
.muted { color: var(--muted); }
.small { font-size: 13px; }
.summary { display: flex; gap: 28px; flex-wrap: wrap; margin-top: 12px; }
.summary div span { display: block; font-size: 12px; color: var(--muted); text-transform: uppercase;
  letter-spacing: .06em; }
.summary strong { font-size: 20px; }
.risk-high, .risk-critical { color: var(--red); }
.risk-medium { color: var(--amber); }
.risk-low { color: var(--green); }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px; }
pre { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px;
  margin: 6px 0 0; white-space: pre-wrap; word-break: break-all; }
.item { border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; margin-bottom: 10px; }
.item p { margin: 6px 0 0; }
.badge { display: inline-block; min-width: 48px; text-align: center; font-size: 12px; font-weight: 600;
  border-radius: 4px; padding: 1px 6px; margin-right: 8px; border: 1px solid currentColor; }
.crit, .high, .bad, .eol-past { color: var(--red); }
.med, .eol-30d, .unknown { color: var(--amber); }
.low, .eol-90d, .eol-180d { color: var(--blue); }
.info { color: var(--muted); }
.ok { color: var(--green); }
.eol-unknown { color: var(--amber); }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: 8px 10px; border-bottom: 1px solid var(--line); }
th { font-size: 12px; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: .05em; }
td.nowrap { white-space: nowrap; }
ul.plain { list-style: none; padding: 0; margin: 0; }
ul.plain li { margin: 0 0 4px; }
.good { color: var(--green); }
.warn { color: var(--amber); }
details summary { cursor: pointer; color: var(--muted); font-size: 13px; margin-top: 6px; }
a { color: var(--blue); }
footer { margin-top: 36px; border-top: 1px solid var(--line); padding-top: 16px; }
footer p { margin: 0 0 8px; }
</style>
</head>
<body>
<main>
<header>
  <h1>{{.Cluster}}</h1>
  <div class="muted">{{.Details}}</div>
  <div class="summary">
    <div><span>Upgrade to</span><strong>{{.Target}}</strong></div>
    <div><span>Risk</span><strong class="risk-{{.RiskClass}}">{{.Score}}/100 {{.RiskLevel}}</strong></div>
    {{- if .CheckedAt}}<div><span>Scanned</span><strong>{{.CheckedAt}}</strong></div>{{end}}
  </div>
</header>

<section id="breaks">
{{- if .Breaks}}
  <h2>Breaks <span class="count">({{len .Breaks}})</span></h2>
  {{- range .Breaks}}
  <div class="item">
    <div><span class="badge {{.SeverityClass}}">{{.Severity}}</span><strong>{{.Headline}}</strong></div>
    <div class="muted small"><code>{{.RuleID}}</code></div>
    {{- if .Recommendation}}<p>{{.Recommendation}}</p>{{end}}
    {{- if or .Quote .SourceURL .Evidence}}
    <details><summary>Vendor text and evidence</summary>
      {{- if .Quote}}<p class="muted">vendor: “{{.Quote}}”</p>{{end}}
      {{- if .SourceURL}}<p class="small"><a href="{{.SourceURL}}">{{.SourceURL}}</a></p>{{end}}
      {{- if .Evidence}}<ul class="small muted">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul>{{end}}
    </details>
    {{- end}}
  </div>
  {{- end}}
{{- else}}
  <h2>Breaks</h2>
  <p class="good">Nothing found that this upgrade breaks.</p>
  {{- if .ScanIncomplete}}
  <p class="warn">Some checks could not run. Read Could not see below before taking this as a clean result.</p>
  {{- end}}
{{- end}}
</section>

{{- if .Addons}}
<section id="addons">
  <h2>Add-ons <span class="count">({{len .Addons}} detected)</span></h2>
  <table>
    {{- range .Addons}}
    <tr><td class="nowrap"><span class="badge {{.MarkerClass}}">{{.Marker}}</span>{{.Label}}</td><td>{{.Verdict}}</td></tr>
    {{- end}}
  </table>
  {{- if .AddonNotes}}
  <h2>Add-on upgrade notes <span class="count">({{len .AddonNotes}})</span></h2>
  <ul>{{range .AddonNotes}}<li>{{.}}</li>{{end}}</ul>
  {{- end}}
</section>
{{- end}}

{{- if .EndOfLife}}
<section id="end-of-life">
  <h2>End of life <span class="count">({{len .EndOfLife}})</span></h2>
  <table>
    <tr><th>When</th><th>Runtime or service</th><th>Workloads</th><th>Date</th></tr>
    {{- range .EndOfLife}}
    <tr>
      <td class="nowrap"><span class="badge {{.BadgeClass}}">{{.Badge}}</span></td>
      <td><strong>{{.Product}}</strong>
        {{- if .Reason}}<div class="muted small">{{.Reason}}</div>{{end}}</td>
      <td><ul class="plain small">{{range .Workloads}}<li><code>{{.Resource}}</code> runs <code>{{.Images}}</code></li>{{end}}</ul></td>
      <td class="nowrap">{{.When}}{{if .SourceURL}}<div class="small"><a href="{{.SourceURL}}">source</a></div>{{end}}</td>
    </tr>
    {{- end}}
  </table>
  <p class="muted small">{{.EOLSources}}</p>
  {{- if .EOLStale}}<p class="warn small">{{.EOLStale}}</p>{{end}}
</section>
{{- end}}

{{- if .Advisories}}
<section id="worth-reading">
  <h2>Worth reading <span class="count">({{len .Advisories}})</span></h2>
  <p class="muted small">Changes on this path that no API call can check against your cluster.</p>
  {{- range .Advisories}}
  <div class="item">
    <div><strong>{{.Headline}}</strong></div>
    {{- if .VerifyCommand}}<pre>{{.VerifyCommand}}</pre>{{end}}
  </div>
  {{- end}}
</section>
{{- end}}

{{- if .Gaps}}
<section id="could-not-see">
  <h2>Could not see <span class="count">({{len .Gaps}})</span></h2>
  {{- range .Gaps}}
  <div class="item">
    <div><strong>{{.Source}}</strong>{{if .RulesSkipped}} <span class="muted">— {{.RulesSkipped}} rules not checked</span>{{end}}</div>
    <p class="muted">{{.Reason}}</p>
    {{- if .Scopes}}<p class="muted small">affects: {{.Scopes}}</p>{{end}}
    {{- if .Verify}}<pre>{{.Verify}}</pre>{{end}}
  </div>
  {{- end}}
</section>
{{- end}}

<footer>
  <p>{{.Support}}</p>
  {{- if .Patch}}<p>{{.Patch}}</p>{{end}}
  {{- if .ToolVersion}}<p class="muted small">kube-upgrade-check {{.ToolVersion}}</p>{{end}}
  <p class="muted small">Continuous checks across every cluster, with history: <a href="{{.ProductLink}}">{{.ProductLink}}</a></p>
</footer>
</main>
</body>
</html>
`
