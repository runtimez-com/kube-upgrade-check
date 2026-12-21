# kube-upgrade-check

[![ci](https://github.com/runtimez-com/kube-upgrade-check/actions/workflows/ci.yml/badge.svg)](https://github.com/runtimez-com/kube-upgrade-check/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/runtimez-com/kube-upgrade-check)](https://github.com/runtimez-com/kube-upgrade-check/releases)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![go report](https://goreportcard.com/badge/github.com/runtimez-com/kube-upgrade-check)](https://goreportcard.com/report/github.com/runtimez-com/kube-upgrade-check)

**Find what breaks before you upgrade Kubernetes.**

An open-source kubectl plugin by [Runtimez](https://runtimez.io/kube-upgrade-check?utm_source=readme&utm_medium=guide&utm_campaign=brand).
How it compares with Pluto, kubent and KubePug:
[Pluto vs kubent vs KubePug vs kube-upgrade-check](https://runtimez.io/guides/kubernetes-upgrade-check-tools?utm_source=readme&utm_medium=guide&utm_campaign=brand).

Point it at a cluster and it tells you what an upgrade to a given version would break: removed
APIs still in use, control-plane and kubelet settings the new version refuses to start with,
in-tree volume plugins that stop mounting, node-level changes, and whether the add-ons you run
support the version you are moving to.

It reads your cluster and writes nothing. No account, no agent, no data leaves the machine.

**Quick start**

```bash
kubectl krew install upgrade-check
kubectl upgrade-check --target 1.34
```

Or `brew install runtimez-com/tap/kube-upgrade-check`. [All install options](#install) below.

![kube-upgrade-check scanning a cluster](docs/demo.gif)

Installed through krew, the same scan runs as a kubectl plugin:

![kubectl upgrade-check scanning a cluster for 1.38](docs/demo-krew.gif)

> Both recordings are real scans, not mock-ups. Regenerate them any time with `vhs docs/demo.tape`
> and `vhs docs/demo-krew.tape`.

## Install

```bash
brew install runtimez-com/tap/kube-upgrade-check
```

```bash
curl -fsSL https://raw.githubusercontent.com/runtimez-com/kube-upgrade-check/main/install.sh | sh
```

As a kubectl plugin:

```bash
kubectl krew install upgrade-check
```

```bash
kubectl upgrade-check --target 1.34
kubectl upgrade-check --target 1.34 -o json
kubectl upgrade-check --fail-on high --strict
```

Windows: `scoop bucket add runtimez https://github.com/runtimez-com/scoop-bucket && scoop install kube-upgrade-check`

Binaries cover macOS, Linux and Windows on amd64 and arm64. Debian, RPM and Alpine packages are
attached to each release, and the checksum file is signed. Building from source: `make build`.

## Use

```bash
kube-upgrade-check                     # current context, one minor up
kube-upgrade-check --target 1.35       # a specific target
kube-upgrade-check --context staging   # a specific kubeconfig context
kube-upgrade-check -o json | jq .      # machine-readable
kube-upgrade-check --html report.html  # also write a page to share
```

`--html` writes the same report as one self-contained HTML page, alongside whatever `-o` prints.
The page loads nothing (no script, stylesheet, font or image from anywhere), so it can be attached
to a ticket or kept as a CI artifact and opened offline. It is written before `--fail-on` decides
the exit code, so a failing job still has it.

In CI, gate on severity:

```bash
kube-upgrade-check --target 1.34 --fail-on high
kube-upgrade-check --target 1.34 --fail-on high --no-eol   # gate on the upgrade only
```

Exit codes are a contract:

| Code | Meaning |
| --- | --- |
| 0 | The scan ran and nothing reached the threshold |
| 1 | The scan itself failed |
| 2 | The command line was wrong |
| 3 | The cluster refused the credentials |
| 4 | Findings reached `--fail-on`, or `--strict` was set and something could not be checked |

An unknown `--fail-on` value is rejected rather than ignored. A typo that quietly parsed as
"never fail" would turn a gate into a no-op that reports success forever.

## What it checks

| Family | What it finds | Rules |
| --- | --- | --- |
| Removed APIs | Objects still written at an API version the target removes | 97 |
| Config breakers | Control-plane flags and kubelet settings the target refuses to start with, including feature gates locked to their default | 449 |
| Volume plugins | In-tree volume plugins that stop mounting | 17 |
| Node runtime | Container runtime, cgroup version, kubelet and kube-proxy version skew | 9 |
| Add-on compatibility | Whether Karpenter, ingress-nginx, cert-manager, Argo CD, CoreDNS, Istio, Traefik and kube-proxy support the target | 8 catalogs |
| Release-note rules | Rules extracted from each Kubernetes changelog with the sentence they rest on: a deprecated Service field still set, a label or annotation the release stops honouring, an object still written at a retiring apiVersion | 143 |
| Add-on release-note rules | The same, from each add-on's own release notes and migration guides, selected by the add-on's own version range: a Corefile still using `federation`, an Issuer still on a Venafi zone syntax, a Traefik Middleware type that changed shape | 422 across Argo CD, cert-manager, CoreDNS, Istio, Karpenter, kube-proxy and Traefik, plus 5 version-skew rules |
| Node runtime, from the kubelet | cgroup v1 hosts and container runtimes the kubelet itself reports as losing support, read from each kubelet's `/metrics` | 2 |
| Upgrade preflight | What stops the upgrade rather than breaks after it: a skipped minor, nodes not Ready, disruption budgets that block a drain, bare pods, Fail-policy admission and CRD conversion webhooks with no ready backend, unavailable aggregated APIs | 8 checks |
| Advisories | Behaviour changes on the path that no API call can settle | 36 |

## How this differs from Pluto and kubent

[Pluto](https://github.com/FairwindsOps/pluto) and
[kubent](https://github.com/doitintl/kube-no-trouble) are good tools and this one is not a
replacement for them. Both answer one question — *am I using an API version that is going away?* —
and both answer it well. If that is your question, either will serve you.

This tool answers a wider one: *what breaks when I upgrade?* Removed APIs are one of seven
families it checks.

| | Pluto | kubent | kube-upgrade-check |
| --- | :---: | :---: | :---: |
| Removed and deprecated APIs | yes | yes | yes |
| Scans manifests and Helm charts in a repo | **yes** | **yes** | no |
| Helm 2 releases | **yes** | no | no |
| Reads stored Helm 3 release manifests | **yes** | **yes** | no — see below |
| Managed-fields evidence | no | no | **yes** |
| Control-plane and kubelet settings the target rejects | no | no | **449 rules** |
| Feature gates locked to a new default | no | no | **yes** |
| In-tree volume plugins that stop mounting | no | no | **17 rules** |
| Node runtime and version skew | no | no | **yes** |
| Add-on compatibility (Karpenter, ingress-nginx, …) | no | no | **8 catalogs** |
| Add-on release notes settled against your objects | no | no | **422 rules** |
| Vendor support dates and extended-support cost | no | no | **yes** |
| Drain, webhook and aggregated-API preflight | no | no | **yes** |
| Reports what it could **not** check | no | no | **yes** |

Two of those rows deserve explaining, because they are the reasons this exists.

### Managed fields find what a stored manifest cannot

The API server converts objects on read. Ask for a Deployment at `apps/v1` and you get `apps/v1`
back whatever it was written as, so listing objects and reporting their `apiVersion` tells you
what you asked for rather than what is there. Pluto's README makes this point plainly, and it is
why both tools read the manifest a client stored: Helm's release secret, or the
`last-applied-configuration` annotation that client-side `kubectl apply` leaves behind.

That works, and it misses everything applied another way. Server-side apply writes no annotation.
Nor does `kubectl create`, `kubectl edit`, an operator, Flux, or Argo CD.

Kubernetes has recorded the answer on every object since 1.18 regardless of how it was written.
`metadata.managedFields` says which client last wrote each part of an object, **at which API
version, and when**. An entry at a removed version means those fields have not been rewritten
since. Neither Pluto nor kubent reads it — there is no reference to managed fields anywhere in
kubent's source, and Pluto documents repository manifests and Helm releases as its sources.

So a finding here can say *helm wrote this at `flowcontrol.apiserver.k8s.io/v1beta3` on
2024-03-02* — the writer and the date, per object, with no manifest stored anywhere.

Helm is worth being precise about. Because Helm appears as a field manager, objects it applied are
covered by this tier like any other. What this tool does **not** do is read Helm's stored release
manifest, and that is a real gap rather than a redundant one: the stored manifest is what
`helm upgrade` replays, so it can fail on a removed API even when nothing in the live cluster
still carries one. Pluto and kubent both read it. If you manage everything with Helm, run one of
them as well.

### It tells you what it could not check

Every check that could not run is printed, with the reason and a command to run yourself. On EKS,
GKE and AKS the provider runs the control plane out of reach, so a few hundred config rules
genuinely cannot be evaluated, and the report says so with a count rather than quietly returning
a shorter list of findings.

This matters more than it sounds. The failure mode of an upgrade checker is not a wrong finding,
which someone will notice. It is a clean report that was clean because half the checks never ran.
`--strict` turns any gap into a non-zero exit for pipelines that would rather fail than proceed on
partial information.

### Where the other tools are still the better choice

- **Checking a change before it is applied.** Pluto and kubent both scan static manifests and Helm
  charts in a repository. This tool reads a live cluster, so it cannot review a pull request. A
  `--manifests` mode is planned; until it lands, use Pluto in CI.
- **Stored Helm release manifests**, for the reason above.
- **Helm 2.** Pluto supports it. This does not.
- **Maturity.** Both have years of production use behind them. This was released in 2026.

## What it cannot see

The specific gaps, all of them printed at the end of a run with a command to check yourself:

- **Managed control planes.** On EKS, GKE and AKS the provider runs the API server, scheduler and
  controller manager outside your cluster. Their flags cannot be read, so several hundred config
  rules cannot be evaluated. The report names the number.
- **`/metrics`.** Needs `nonResourceURLs: ["/metrics"]`, which is not in the built-in `view` role.
  Without it one evidence tier is missing.
- **Node configuration and kubelet metrics.** Reading each kubelet's live config and its
  `/metrics` (the cgroup version and the container runtime's support horizon) needs
  `nodes/proxy`. Some managed providers block it.
- **Objects written before Kubernetes 1.18** carry no managed-field record. If nothing has
  touched an object since, there may be no evidence to find.
- **Objects written by a client that reset `managedFields`.** Rare, but it erases the record.

A resource type the target no longer serves, or one the API server answers rather than stores
such as `SubjectAccessReview`, cannot hold objects at all. Those are reported as not applicable
rather than as gaps, so the list above stays short enough to act on.

## End of life

The same scan also answers a second question: which runtimes and data services in this cluster
are past, or close to, their end of life? PostgreSQL 14, Node.js 22 or Redis 6.2 inside a container
image stop getting security fixes on a published date. That date is in the image tag, not the
cluster version, so no upgrade plan shows it.

```
  END OF LIFE (3)
    PAST   PostgreSQL 14  StatefulSet/db/orders-pg        ended 2026-11-12
    180d   Node.js 22     Deployment/api/gateway +1 more  ends 2027-04-30
    ??     Redis          Deployment/api/worker           version unknown
           the image uses the "latest" tag, which does not name a version
           source: endoflife.date, checked 2026-12-13
```

**What it checks.** Every container and init container image of every Deployment, StatefulSet
and DaemonSet. The image's repository is matched against 22 products: Node.js, Python, Java
(Eclipse Temurin, Amazon Corretto, OpenJDK), Go, Ruby, PHP, .NET, PostgreSQL, MySQL, MariaDB,
Redis, Valkey, MongoDB, Elasticsearch, OpenSearch, ClickHouse, Kafka, RabbitMQ, Memcached and
Cassandra. The match works with or without a registry prefix and for Bitnami images. The release
cycle comes from the tag: `postgres:14.11-alpine` is PostgreSQL 14. A cycle past its end of life is
HIGH, within 30 days MEDIUM, and within 180 days LOW. Later than that is not reported. A product
whose version cannot be read from the tag (`latest`, no tag, a digest only, or a tag that is not a
version) is listed as unknown, never as fine.

**What it cannot see.** CronJobs, Jobs and bare pods are not checked. Images your team builds
(`registry.example.com/team/api:3f9a2c1`) match no product. The runtime they carry is set by the
base image in their Dockerfile, which the cluster does not record. The report counts these under
COULD NOT SEE.

**Where the dates come from.** [endoflife.date](https://endoflife.date), copied into
[`catalog/lifecycle/`](catalog/lifecycle/) and shipped inside the binary. A scan makes no network
call for them. Every date in the report carries its source URL and the day it was last checked.
Past 180 days the report says the dates may be stale. `scripts/refresh-lifecycle.py` refreshes
the files.

**What it does not change.** End-of-life findings never move the upgrade risk score. They do
count toward `--fail-on`, so `--fail-on high` exits 4 when an image is past its end of life. Pass
`--no-eol` to turn the check off, for a CI job that gates only the upgrade. `-o json` and `-o yaml`
include each finding, one per workload, with an `endOfLife` block, and the `--html` page has the
same END OF LIFE section.

## The catalog

Every rule is data, in [`catalog/`](catalog/). Adding an add-on is a JSON file and no Go code.

Each add-on entry carries the vendor's compatibility table, the source URL it was transcribed
from, and the date someone last checked it. Findings quote the vendor's own words and link to
where they were published, so you can check the claim rather than take our word for it. Past 180
days the report says the data may be stale; it never hides a finding because the source is old.

Verdicts are never collapsed into a tick. An add-on can be supported, too old, too new, or one of
three kinds of unknown: the vendor publishes no matrix, we could not read your installed version,
or your version is not in their table. The last three are reported, because an add-on nobody could
judge is not an add-on that passed.

Each add-on's breaking changes are release-note rules under `catalog/k8s-rules/<addon>/`, one
file per add-on minor, and they run on the add-on's OWN version range rather than the Kubernetes
one. With a vendor matrix that range is from the installed version to the lowest release that
supports the target (the upgrade genuinely forces the move). Without one, an add-on that opts in
(`currencyHop`) is checked from the installed version to the newest catalogued release, and the
report says that move is not required by this upgrade. An add-on that is not installed, or whose
version could not be read, has its rules skipped and the report says so. Rules that read a derived
view of an object (which plugins a Corefile uses, which blocks an Issuer configures, a ConfigMap's
key names) derive it here the same way the runtimez agent does, and never carry values: a
Corefile's upstreams and credentials, a Secret's data and an issuer's server URL stay in the
cluster.

```bash
kube-upgrade-check catalog list        # what the catalog covers
kube-upgrade-check catalog validate    # check your edit before opening a pull request
```

Validation fails if a rule names a check nobody implemented, if a finding has no vendor quote or
source URL, if an add-on has no version anchor, or if a lifecycle file has no source URL, no
`checkedAt`, no image patterns or an end-of-life date that does not parse. The feature-gate and removed-API rules are
additionally checked in CI against ground truth generated from the Kubernetes source, not from
release notes.

## Running it from CI

Scanning with your own kubeconfig needs no setup. To run under a service account that can do
nothing else, apply [`rbac/clusterrole.yaml`](rbac/clusterrole.yaml). It grants reads and the two
extras above; nothing in it can write.

## Going further

- **What your EKS clusters cost on extended support:** the free [EKS extended support calculator](https://runtimez.io/eks-extended-support-calculator?utm_source=readme&utm_medium=guide&utm_campaign=brand) shows today's bill, the Dec 2 change for 1.34, and the next 12 months.
- **Watching a whole fleet:** [Runtimez](https://runtimez.io/?utm_source=readme&utm_medium=guide&utm_campaign=brand) runs the same rules continuously across clusters, adds the add-on and runtime end-of-life dates, and keeps a history of every finding.
- When an exploited CVE has no fix yet: https://runtimez.io/guides/kubernetes-patch-gap?utm_source=readme&utm_medium=guide&utm_campaign=brand
- **Want a second pair of eyes?** [Book a 30-minute readiness check](https://calendly.com/silpa-runtimez/30min) on one of your clusters.

## Licence

Apache 2.0.
