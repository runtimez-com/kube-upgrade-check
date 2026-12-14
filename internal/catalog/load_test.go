package catalog

import (
	"testing"
	"time"
)

// The counts here are the catalog as it stands. They are asserted as lower bounds where the
// catalog is expected to grow, and exactly where a change would mean something was lost.
func TestLoadEmbedded(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	checks := []struct {
		name string
		got  int
		min  int
	}{
		{"deprecation rules", len(c.DeprecationRules), 97},
		{"detector table", len(c.DetectorTable), 80},
		{"config breakers", len(c.ConfigBreakers), 449},
		{"volume plugins", len(c.VolumePlugins), 17},
		{"node runtime", len(c.NodeRuntime), 9},
		{"advisories", len(c.Advisories), 36},
		{"addons", len(c.Addons), 7},
		{"adoption", len(c.AdoptionRules), 13},
		{"generated rules", len(c.GeneratedRules), 149},
		{"lifecycle products", len(c.Lifecycles), 22},
	}
	for _, ch := range checks {
		if ch.got < ch.min {
			t.Errorf("%s: loaded %d, want at least %d", ch.name, ch.got, ch.min)
		}
	}

	// Every rule needs the fields the evaluators read; a silently half-parsed rule is worse
	// than a missing one because it still renders.
	for _, r := range c.DeprecationRules {
		if r.RuleID == "" || r.APIVersion == "" || r.Kind == "" || r.RemovedIn == "" {
			t.Errorf("deprecation rule incomplete: %+v", r)
			break
		}
	}
	for _, r := range c.ConfigBreakers {
		if r.RuleID == "" || r.Source == "" || r.Condition == "" || r.AppliesFromVersion == "" {
			t.Errorf("config breaker incomplete: %+v", r)
			break
		}
	}
}

func TestDeprecationLookup(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	r, ok := c.DeprecationFor("extensions/v1beta1", "Ingress")
	if !ok {
		t.Fatal("extensions/v1beta1 Ingress not found")
	}
	if r.RemovedIn != "1.22" || r.Replacement != "networking.k8s.io/v1" {
		t.Errorf("got removedIn=%q replacement=%q", r.RemovedIn, r.Replacement)
	}
	if _, ok := c.DeprecationFor("apps/v1", "Deployment"); ok {
		t.Error("apps/v1 Deployment must not match a removal rule")
	}
}

func TestLifecycleWildcardFallback(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// At least one wildcard row must exist, and it must answer for a kind it never names.
	var wildcardGV string
	for _, l := range c.DetectorTable {
		if l.Kind == "*" {
			wildcardGV = l.APIVersion
			break
		}
	}
	if wildcardGV == "" {
		t.Skip("no wildcard rows in the detector table")
	}
	if _, ok := c.LifecycleFor(wildcardGV, "SomeKindNobodyNamed"); !ok {
		t.Errorf("wildcard row for %s did not answer for an unnamed kind", wildcardGV)
	}
}

func TestVolumePluginBreakInPrefersDisabledByDefault(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, p := range c.VolumePlugins {
		if p.DisabledByDefaultIn == "" {
			continue
		}
		found = true
		if p.BreakIn() != p.DisabledByDefaultIn {
			t.Errorf("%s: BreakIn()=%q, want the disabled-by-default version %q",
				p.VolumeSourceKey, p.BreakIn(), p.DisabledByDefaultIn)
		}
	}
	if !found {
		t.Skip("no plugin currently carries disabledByDefaultIn")
	}
}

func TestStaleAddonsCountsUnknownAgeAsStale(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"karpenter"}
	// Far future: everything is past any horizon.
	if got := c.StaleAddons(ids, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), 180); len(got) != 1 {
		t.Errorf("expected karpenter stale in 2099, got %v", got)
	}
	// A catalog with no lastVerified must report stale, never fresh.
	c2 := &Catalog{Addons: []Addon{{AddonID: "x"}}}
	if got := c2.StaleAddons([]string{"x"}, time.Now(), 180); len(got) != 1 {
		t.Errorf("missing lastVerified must count as stale, got %v", got)
	}
}

func TestIntroducedInIsValidatedAgainstTheFilesLine(t *testing.T) {
	ok := GeneratedRule{RuleID: "r", IntroducedIn: []string{"3.6.24", "3.7.9"}}
	if err := validateIntroducedIn(ok, "3.7"); err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	if err := validateIntroducedIn(GeneratedRule{RuleID: "r"}, "3.7"); err != nil {
		t.Fatalf("absent list rejected: %v", err)
	}
	for _, bad := range [][]string{{}, {"3.7"}, {"3.6.24"}, {"3.7.9", "3.8.1"}, {"3.7.0", "3.7.10"}} {
		if err := validateIntroducedIn(GeneratedRule{RuleID: "r", IntroducedIn: bad}, "3.7"); err == nil {
			t.Errorf("%v must be rejected for a 3.7 file", bad)
		}
	}
}

func TestAtOrPastTreatsAFloatingTagOnTheLatestLineAsCurrent(t *testing.T) {
	cases := []struct {
		latest, installed string
		want              bool
	}{
		{"3.7.13", "v3.7.13", true}, {"3.7.13", "v3.7.14", true}, {"3.7.13", "v3.7.2", false},
		{"3.7.13", "v3.7", true}, {"3.7.13", "v3.6", false}, {"3.7", "v3.7.2", true},
	}
	for _, c := range cases {
		if got := AtOrPast(c.latest, c.installed); got != c.want {
			t.Errorf("AtOrPast(%s, %s) = %v, want %v", c.latest, c.installed, got, c.want)
		}
	}
}

func TestRequiresInstalledSinceIsValidated(t *testing.T) {
	base := GeneratedRule{RuleID: "r", IntroducedIn: []string{"2.11.35", "3.6.7"}}
	ok := base
	ok.RequiresInstalledSince = []string{"2.11.32", "3.6.4"}
	if err := validateRequiresInstalledSince(ok); err != nil {
		t.Fatalf("valid floors rejected: %v", err)
	}
	for _, bad := range [][]string{{}, {"3.6"}, {"3.5.1"}, {"3.6.7"}, {"3.6.9"}, {"3.6.1", "3.6.2"}} {
		r := base
		r.RequiresInstalledSince = bad
		if err := validateRequiresInstalledSince(r); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
	if err := validateRequiresInstalledSince(GeneratedRule{RuleID: "r", RequiresInstalledSince: []string{"3.6.4"}}); err == nil {
		t.Errorf("floors without introducedIn must be rejected")
	}
}

func TestCodedCheckMustNameAnImplementedCheck(t *testing.T) {
	r := GeneratedRule{RuleID: "r", Detection: Detection{Kind: DetectCodedCheck, ObjectKind: "EC2NodeClass", Target: "karpenter-kubelet-fields-unsupported"}}
	if err := r.Validate(); err != nil {
		t.Fatalf("implemented check rejected: %v", err)
	}
	r.Detection.Target = "no-such-check"
	if err := r.Validate(); err == nil {
		t.Errorf("an unknown coded check must be rejected")
	}
}

// The end-of-life catalog must carry every product the feature promises, each with something to
// match and something to date. A product that loads empty would never produce a finding, and
// nothing else would notice.
func TestLifecycleCatalogCoversThePromisedProducts(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]LifecycleProduct{}
	for _, p := range c.Lifecycles {
		byID[p.ID] = p
	}
	for _, id := range []string{
		"nodejs", "python", "eclipse-temurin", "amazon-corretto", "openjdk", "go", "ruby", "php",
		"dotnet", "postgresql", "mysql", "mariadb", "redis", "valkey", "mongodb", "elasticsearch",
		"opensearch", "clickhouse", "kafka", "rabbitmq", "memcached", "cassandra",
	} {
		p, ok := byID[id]
		if !ok {
			t.Errorf("lifecycle/%s.json is missing", id)
			continue
		}
		if p.Name == "" || len(p.ImagePatterns) == 0 || len(p.Cycles) == 0 || p.Source == "" || p.CheckedAt == "" {
			t.Errorf("lifecycle %s is incomplete: %+v", id, p)
		}
	}
}
