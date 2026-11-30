// Package inventory is what the tool read from the cluster.
//
// Every evaluator takes an Inventory and returns findings; nothing below this package talks
// to Kubernetes. That split is what makes the rules testable from a JSON fixture and what
// lets the same evaluators run against a cluster, a manifest directory, or a recorded scan.
//
// The types here distinguish "we looked and found nothing" from "we could not look" at every
// level, because collapsing those two is the single failure mode this tool exists to avoid.
package inventory

import "sort"

// Inventory is one read-only snapshot of a cluster.
type Inventory struct {
	ClusterName   string
	Provider      string // EKS | GKE | AKS | "" when unidentifiable
	ServerVersion string // as reported, e.g. "v1.33.13-eks-a1b2c3"

	Nodes             []Node
	KubeletConfigs    []KubeletConfig
	KubeletMetrics    []KubeletMetrics
	ControlPlanePods  []ControlPlanePod
	Workloads         []Workload
	StandalonePods    []Pod
	PersistentVolumes []PersistentVolume
	StorageClasses    []StorageClass
	PVCs              []PVC
	CSIDrivers        []string
	CRDs              []CRD
	// CRs is keyed by kind. A kind that could not be read is ABSENT from this map rather than
	// present and empty: an add-on rule must decline on an unread kind, not report it clean.
	CRs map[string][]CustomResource
	// CRUnread names the kinds that are served but could not be listed, with the reason, and
	// CRNotServed the kinds a catalog asked for that this cluster does not serve at all. The
	// difference decides whether a rule declines (a gap to print) or does not apply (nothing to
	// print): both leave the kind absent from CRs, and absence alone cannot say which.
	CRUnread    map[string]string
	CRNotServed map[string]bool
	Ingresses   []Ingress
	CoreDNS     []CoreDNSConfig
	KubeProxy   *KubeProxyConfig
	APIUsage    []APIUsage

	// Operational preflight: what would stop the upgrade itself rather than break after it.
	PDBs        []PDB
	Webhooks    []Webhook
	APIServices []APIService

	// Collected records what each collector managed to read. Evaluators consult it before
	// concluding anything from an empty slice.
	Collected map[string]CollectionState
}

// CollectionState is one collector's outcome.
type CollectionState struct {
	OK     bool
	Reason string // why not, in words a reader can act on
	// VerifyCommand is what the reader can run themselves when we could not.
	VerifyCommand string
	Partial       bool
}

// Read reports whether a named collector produced usable data.
func (i *Inventory) Read(collector string) bool {
	s, ok := i.Collected[collector]
	return ok && s.OK
}

// CoverageRows turns every collector's outcome into a row for the report.
//
// This exists because recording a failure is not the same as reporting one. Each collector
// already stores why it could not read something; without this, that reason sat in a map nobody
// consulted, the scan still called itself complete, and --strict had nothing to catch. A gap the
// tool knows about and does not print is worse than one it never noticed, because the output
// looks authoritative.
func (i *Inventory) CoverageRows() []CollectorOutcome {
	names := make([]string, 0, len(i.Collected))
	for name := range i.Collected {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]CollectorOutcome, 0, len(names))
	for _, name := range names {
		out = append(out, CollectorOutcome{Name: name, State: i.Collected[name]})
	}
	return out
}

// CollectorOutcome pairs a collector with what happened to it.
type CollectorOutcome struct {
	Name  string
	State CollectionState
}

// Node is one cluster node.
type Node struct {
	Name   string
	Labels map[string]string
	// Status is the node's status object, flattened enough for the rules that read it.
	KubeletVersion          string
	ContainerRuntimeVersion string
	KernelVersion           string
	OSImage                 string
	// Conditions is type -> status ("Ready" -> "True") from Node status, for the preflight
	// readiness check; a node that is not Ready cannot take an upgrade's rescheduled pods.
	Conditions map[string]string
	// Status carries every top-level status field, for catalog rules that name one by string.
	Status map[string]any
}

// KubeletConfig is one node's live kubelet configuration, as served by its /configz endpoint.
type KubeletConfig struct {
	NodeName string
	// Reachable is false when the node's kubelet could not be queried. An unreachable kubelet
	// is not a compliant one.
	Reachable bool
	Reason    string
	Config    map[string]any
}

// ControlPlanePod is a static control-plane pod and the flags it was started with. Absent on
// managed control planes, where the provider runs the API server out of sight.
type ControlPlanePod struct {
	Name      string
	Namespace string
	Container string
	Component string // kube-apiserver | kube-scheduler | kube-controller-manager | kube-proxy
	Args      []string
}

// IsControlPlane reports whether the pod is an API server, scheduler or controller manager.
//
// kube-proxy is collected alongside them for its own flag rules, but it runs on the nodes of a
// managed cluster too. Counting it would make an EKS, GKE or AKS cluster read as though its
// control-plane flags had been checked when none were.
func (p ControlPlanePod) IsControlPlane() bool { return p.Component != "kube-proxy" }

// HasControlPlane reports whether any control-plane component's flags were read.
func (inv *Inventory) HasControlPlane() bool {
	for _, p := range inv.ControlPlanePods {
		if p.IsControlPlane() {
			return true
		}
	}
	return false
}

// Container is one container in a pod spec.
type Container struct {
	Name  string
	Image string
}

// Workload is a Deployment, StatefulSet or DaemonSet.
type Workload struct {
	Kind           string
	Namespace      string
	Name           string
	Labels         map[string]string
	Containers     []Container
	InitContainers []Container
	// VolumeKeys are the field names appearing in each pod-template volume, which is how an
	// in-tree volume plugin is recognised.
	VolumeKeys []string
}

// Ref is the "kind/namespace/name" form used in findings.
func (w Workload) Ref() string { return w.Kind + "/" + w.Namespace + "/" + w.Name }

// Pod is a standalone pod: one with no controller owning it.
type Pod struct {
	Namespace  string
	Name       string
	VolumeKeys []string
}

// PersistentVolume carries the top-level spec field names, which name the volume plugin.
type PersistentVolume struct {
	Name     string
	SpecKeys []string
}

// StorageClass is a provisioner binding.
type StorageClass struct {
	Name        string
	Provisioner string
}

// PVC links a claim to its class, so a finding can say how many workloads a class carries.
type PVC struct {
	Namespace        string
	Name             string
	StorageClassName string
}

// CRD is a custom resource definition and the versions it serves.
type CRD struct {
	Name           string
	ServedVersions []string
	// Conversion is filled by the preflight collector from Spec when the CRD converts through a
	// webhook; nil otherwise.
	Conversion *Conversion
	// LastAppliedConfigurationPresent and ClientSideApplyManager record how this CRD was
	// installed. A true value proves client-side apply was used; a false one proves only that
	// this particular signal is absent, which is why rules may only fire on true.
	LastAppliedConfigurationPresent bool
	ClientSideApplyManager          bool
	// BundleVersion is the gateway.networking.k8s.io/bundle-version annotation, for the Gateway
	// API group's CRDs; empty when absent.
	BundleVersion string
	// HelmOwnership, for an Istio CRD (group *.istio.io): the managed-by=Helm label and both
	// meta.helm.sh release annotations are set — what `helm upgrade istio-base` needs to adopt it.
	HelmOwnership bool
	Spec          map[string]any
}

// CustomResource is one instance of a custom kind.
type CustomResource struct {
	Kind           string
	Namespace      string
	Name           string
	Labels         map[string]string
	AnnotationKeys []string
	Spec           map[string]any
	// APIVersion is the version the object was read at. WrittenAt is every apiVersion a
	// manager recorded in metadata.managedFields, which is the version its manifests still
	// speak, and is the evidence a "still in use" rule rests on.
	APIVersion string
	WrittenAt  []string
	Managers   []string // distinct managedFields managers, so evidence can say who wrote it
	// CreatedAt is metadata.creationTimestamp, RFC 3339 UTC; empty when unset. Istio's "oldest wins" rules read it.
	CreatedAt string
	// Status is kept for the kinds whose rules read it. Projected the same way as Spec.
	Status map[string]any
}

// Ref is the "namespace/name" form used in findings.
func (c CustomResource) Ref() string {
	if c.Namespace == "" {
		return c.Name
	}
	return c.Namespace + "/" + c.Name
}

// Ingress carries annotation KEYS only. Snippet annotation values are raw nginx config and
// must never reach a finding's text.
type Ingress struct {
	Namespace      string
	Name           string
	AnnotationKeys []string
}

// CoreDNSConfig is the plugin directives found in a Corefile, names only.
type CoreDNSConfig struct {
	Namespace string
	Name      string
	Plugins   []string
}

// KubeProxyConfig is the proxy mode read from the kube-proxy ConfigMap.
type KubeProxyConfig struct {
	Mode string
}

// APIUsage is one piece of evidence that a removed API version is still in use.
type APIUsage struct {
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	// Tier names which evidence source found this, and Manager who wrote it.
	Tier       string
	Manager    string
	ObservedAt string
	Evidence   string
	// Stale marks evidence superseded by a newer write at the replacement version.
	Stale bool
}
