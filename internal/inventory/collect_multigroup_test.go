package inventory

import (
	"context"
	"sort"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/runtimez-com/kube-upgrade-check/internal/cluster"
)

func inferencePool(apiVersion, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion, "kind": "InferencePool",
		"metadata": map[string]any{"name": name, "namespace": "ai"},
		"spec":     map[string]any{"endpointPickerRef": map[string]any{"name": "epp"}},
	}}
}

func inferenceClient(served []string, objects ...runtime.Object) *cluster.Client {
	scheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{}
	var lists []*metav1.APIResourceList
	for _, gv := range served {
		g, _ := schema.ParseGroupVersion(gv)
		listKinds[g.WithResource("inferencepools")] = "InferencePoolList"
		lists = append(lists, &metav1.APIResourceList{GroupVersion: gv, APIResources: []metav1.APIResource{
			{Name: "inferencepools", Kind: "InferencePool", Namespaced: true, Verbs: []string{"list"}}}})
	}
	return &cluster.Client{
		Discovery: &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{Resources: lists}},
		Dynamic:   dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, objects...),
	}
}

func TestInferencePoolIsListedInBothGroupsThatServeIt(t *testing.T) {
	v1, alpha := "inference.networking.k8s.io/v1", "inference.networking.x-k8s.io/v1alpha2"
	c := inferenceClient([]string{v1, alpha}, inferencePool(v1, "ga-pool"), inferencePool(alpha, "alpha-pool"))
	inv := newInventory()
	CollectRuleObjects(context.Background(), c, inv, map[string]Projection{"InferencePool": {Keep: []string{}}})
	rows := inv.CRs["InferencePool"]
	got := []string{}
	for _, r := range rows {
		got = append(got, r.Name+"@"+r.Spec["apiGroup"].(string))
	}
	sort.Strings(got)
	want := []string{"alpha-pool@inference.networking.x-k8s.io", "ga-pool@inference.networking.k8s.io"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestInferencePoolInOneGroupHasNoAlternate(t *testing.T) {
	alpha := "inference.networking.x-k8s.io/v1alpha2"
	c := inferenceClient([]string{alpha}, inferencePool(alpha, "alpha-pool"))
	primary := schema.GroupVersionResource{Group: "inference.networking.x-k8s.io", Version: "v1alpha2", Resource: "inferencepools"}
	if alt := alternateGroups(c, "InferencePool", primary); len(alt) != 0 {
		t.Fatalf("got %v", alt)
	}
	if alt := alternateGroups(c, "NodePool", primary); alt != nil {
		t.Fatalf("a single-group kind has no alternates: %v", alt)
	}
}
