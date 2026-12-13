// Package endoflife turns the images running in a cluster into findings about runtimes and data
// services that are past, or close to, their end of life: PostgreSQL 14, Node.js 22, Redis 6.2.
//
// This is a second question asked of the same scan. The upgrade findings say what a Kubernetes
// upgrade breaks; these say what in the cluster no longer gets security fixes. They are always
// advisory, carry no score impact, and score.Compute ignores them.
//
// The only inputs are the inventory the scan already collected, the lifecycle catalog embedded
// in the binary, and a clock from the caller. Nothing here reads the cluster or the network.
package endoflife

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/runtimez-com/kube-upgrade-check/internal/catalog"
	"github.com/runtimez-com/kube-upgrade-check/internal/eol"
	"github.com/runtimez-com/kube-upgrade-check/internal/inventory"
	"github.com/runtimez-com/kube-upgrade-check/internal/report"
)

// StaleAfterDays is how old a product's checkedAt may be before the report says its dates may be
// out of date.
const StaleAfterDays = 180

// NotChecked names what this check does not read. The scan collects no images for CronJobs, Jobs
// or bare pods, and this check uses only what the scan already collects.
var NotChecked = []string{"CronJobs", "Jobs", "bare pods"}

// Result is the findings and what the check covered.
type Result struct {
	Findings []report.Finding
	Summary  report.EOLSummary
}

// Analyze checks every container and init container image of every Deployment, StatefulSet and
// DaemonSet. One finding per product cycle per workload: the same cycle in two containers of one
// workload is one finding listing both images, and the same cycle in ten workloads is ten
// findings, which the terminal report folds into one row.
func Analyze(inv *inventory.Inventory, products []catalog.LifecycleProduct, now time.Time) Result {
	res := Result{Summary: report.EOLSummary{NotChecked: append([]string(nil), NotChecked...)}}
	if !inv.Read(inventory.CollectorWorkloads) {
		res.Summary.Unavailable = "workloads could not be read, so no image was checked for end of life"
		return res
	}

	today := now.UTC().Truncate(24 * time.Hour)
	seen := map[string]bool{}
	unmatched := map[string]bool{}

	for _, w := range inv.Workloads {
		// Keyed by rule id, so a product cycle appears once per workload whatever the number of
		// containers carrying it.
		byRule := map[string]*report.Finding{}
		var order []string

		containers := append(append([]inventory.Container{}, w.Containers...), w.InitContainers...)
		for _, c := range containers {
			image := strings.TrimSpace(c.Image)
			if image == "" {
				continue
			}
			seen[image] = true
			m := eol.MatchImage(image, products)
			if m.Status == eol.NoProduct {
				unmatched[image] = true
				continue
			}
			f, ok := findingFor(m, w, today)
			if !ok {
				continue
			}
			if prev, dup := byRule[f.RuleID]; dup {
				prev.EndOfLife.Images = appendUnique(prev.EndOfLife.Images, image)
				prev.Evidence = append(prev.Evidence, evidenceLine(c, image))
				continue
			}
			f.EndOfLife.Images = []string{image}
			f.Evidence = []string{evidenceLine(c, image)}
			byRule[f.RuleID] = &f
			order = append(order, f.RuleID)
		}
		for _, id := range order {
			res.Findings = append(res.Findings, *byRule[id])
		}
	}

	res.Summary.ImagesChecked = len(seen)
	res.Summary.UnmatchedImages = len(unmatched)
	return res
}

// findingFor builds the finding for one matched image, or reports false when the cycle is
// supported for longer than the report looks ahead (or has no announced end of life).
func findingFor(m eol.Match, w inventory.Workload, today time.Time) (report.Finding, bool) {
	p := m.Product
	detail := &report.EndOfLife{
		Product:     p.ID,
		ProductName: p.Name,
		CheckedAt:   p.CheckedAt,
		Stale:       stale(p.CheckedAt, today),
	}
	f := report.Finding{
		Category:          report.CategoryEOL,
		EnforcementLevel:  "advisory",
		ScoreImpact:       0,
		ResourceName:      w.Ref(),
		ResourceType:      w.Kind,
		AffectedResources: []string{w.Ref()},
		SourceURL:         p.Source,
		EndOfLife:         detail,
	}

	if m.Status == eol.Unknown {
		detail.Window = report.EOLWindowUnknown
		detail.Reason = m.Reason
		f.RuleID = "rtz-eol-" + p.ID + "-version-unknown"
		f.Severity = catalog.SeverityInfo
		f.Title = fmt.Sprintf("%s version could not be told from the image", p.Name)
		f.Description = fmt.Sprintf("%s runs %s, but %s, so whether it still gets security fixes "+
			"could not be checked. This is not a pass.", w.Ref(), p.Name, m.Reason)
		f.Recommendation = fmt.Sprintf("Pin the image to a version tag so its %s release can be checked "+
			"against its end-of-life date.", p.Name)
		f.ID = report.NewID(f.RuleID, f.ResourceName)
		return f, true
	}

	if m.Cycle.EOL == "" {
		return report.Finding{}, false // no end of life announced yet
	}
	eolDate, err := time.Parse(time.DateOnly, m.Cycle.EOL)
	if err != nil {
		// catalog validate rejects this; a hand-loaded catalog that skipped it still must not
		// report a cycle as fine on a date nobody could read.
		detail.Window = report.EOLWindowUnknown
		detail.Cycle = m.Cycle.Cycle
		detail.Reason = fmt.Sprintf("the catalog's end-of-life date %q does not parse", m.Cycle.EOL)
		f.RuleID = "rtz-eol-" + p.ID + "-version-unknown"
		f.Severity = catalog.SeverityInfo
		f.Title = fmt.Sprintf("%s %s end of life could not be read", p.Name, m.Cycle.Cycle)
		f.Description = detail.Reason + "."
		f.ID = report.NewID(f.RuleID, f.ResourceName)
		return f, true
	}

	days := int(eolDate.Sub(today).Hours() / 24)
	window, severity, ok := bucket(days)
	if !ok {
		return report.Finding{}, false
	}
	detail.Cycle, detail.Date, detail.DaysLeft, detail.Window = m.Cycle.Cycle, m.Cycle.EOL, &days, window

	label := p.Name + " " + m.Cycle.Cycle
	f.RuleID = "rtz-eol-" + p.ID + "-" + m.Cycle.Cycle
	f.Severity = severity
	f.AppliesAtVersion = m.Cycle.Cycle
	if window == report.EOLWindowPast {
		f.Title = fmt.Sprintf("%s reached end of life on %s", label, m.Cycle.EOL)
		f.Description = fmt.Sprintf("%s reached end of life on %s and no longer gets security fixes.",
			label, m.Cycle.EOL)
	} else {
		f.Title = fmt.Sprintf("%s reaches end of life on %s", label, m.Cycle.EOL)
		f.Description = fmt.Sprintf("%s reaches end of life on %s, %s from now. After that it gets no "+
			"more security fixes.", label, m.Cycle.EOL, pluralDays(days))
	}
	f.Recommendation = fmt.Sprintf("Plan a move to a supported %s release. Which releases are still "+
		"supported: %s", p.Name, p.Source)
	f.ID = report.NewID(f.RuleID, f.ResourceName)
	return f, true
}

// bucket places days-until-EOL into a report window. Anything more than 180 days out is not a
// finding: it is supported, and listing it would bury the rows that need action.
func bucket(days int) (window string, severity catalog.Severity, ok bool) {
	switch {
	case days <= 0:
		return report.EOLWindowPast, catalog.SeverityHigh, true
	case days <= 30:
		return report.EOLWindow30d, catalog.SeverityMedium, true
	case days <= 90:
		return report.EOLWindow90d, catalog.SeverityLow, true
	case days <= 180:
		return report.EOLWindow180d, catalog.SeverityLow, true
	default:
		return "", "", false
	}
}

// stale reports whether a product's dates were last checked too long ago to rely on. A missing or
// unreadable checkedAt counts as stale: an absent date is not evidence of freshness.
func stale(checkedAt string, today time.Time) bool {
	checked, err := time.Parse(time.DateOnly, strings.TrimSpace(checkedAt))
	return err != nil || today.Sub(checked) > StaleAfterDays*24*time.Hour
}

func evidenceLine(c inventory.Container, image string) string {
	return fmt.Sprintf("container %s runs %s", c.Name, image)
}

func pluralDays(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	list = append(list, v)
	sort.Strings(list)
	return list
}
