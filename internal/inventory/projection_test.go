package inventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func obj(kind, ns, name string, body map[string]any) map[string]any {
	out := map[string]any{"kind": kind, "metadata": map[string]any{"namespace": ns, "name": name}}
	for k, v := range body {
		out[k] = v
	}
	return out
}

func leaves(t *testing.T, spec map[string]any, key string) []any {
	t.Helper()
	list, ok := spec[key].([]any)
	if !ok {
		t.Fatalf("%s is not a list: %+v", key, spec[key])
	}
	return list
}

// The Corefile projection is what the CoreDNS rules read: directive names at server-block
// level, and option KEY names per plugin, never the option values (an upstream, a credential).
func TestConfigMapProjectsCorefileNamesNeverValues(t *testing.T) {
	corefile := `.:53 {
    errors
    kubernetes cluster.local in-addr.arpa {
        pods insecure
        resyncperiod 30s
        upstream 8.8.8.8
    }
    route53 example.org.:Z1 {
        aws_access_key AKIAFAKEKEY SECRET
    }
    forward . 1.1.1.1
}
`
	spec := projectSpec("ConfigMap", obj("ConfigMap", "kube-system", "coredns", map[string]any{
		"data": map[string]any{"Corefile": corefile, "extra": "x"},
	}), nil)
	if got := spec["keys"]; len(got.([]any)) != 2 {
		t.Errorf("keys = %v", got)
	}
	plugins := leaves(t, spec, "corednsPlugins")
	if len(plugins) != 4 || plugins[1] != "kubernetes" || plugins[2] != "route53" {
		t.Errorf("plugins = %v", plugins)
	}
	options := spec["corednsPluginOptions"].(map[string]any)
	if k := options["kubernetes"].([]any); len(k) != 3 || k[1] != "resyncperiod" || k[2] != "upstream" {
		t.Errorf("kubernetes options = %v", k)
	}
	if r := options["route53"].([]any); len(r) != 1 || r[0] != "aws_access_key" {
		t.Errorf("route53 options = %v", r)
	}
	if f := options["forward"].([]any); len(f) != 0 {
		t.Errorf("a plugin without a block has an empty entry, got %v", f)
	}
	b, _ := json.Marshal(spec)
	for _, secret := range []string{"AKIAFAKEKEY", "SECRET", "8.8.8.8", "1.1.1.1", "30s"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("a Corefile value leaked into the projection: %s in %s", secret, b)
		}
	}
	// A user ConfigMap that merely mentions coredns, outside kube-system, gets keys only.
	other := projectSpec("ConfigMap", obj("ConfigMap", "apps", "my-coredns", map[string]any{
		"data": map[string]any{"Corefile": corefile}}), nil)
	if _, ok := other["corednsPlugins"]; ok {
		t.Error("the Corefile projection is pinned to kube-system")
	}
}

func TestKubeProxyModeAndSecretKeysOnly(t *testing.T) {
	spec := projectSpec("ConfigMap", obj("ConfigMap", "kube-system", "kube-proxy", map[string]any{
		"data": map[string]any{"config.conf": "apiVersion: kubeproxy.config.k8s.io/v1alpha1\nmode: \"ipvs\"\nipvs:\n  scheduler: rr\n"},
	}), nil)
	if spec["kubeProxyMode"] != "ipvs" {
		t.Errorf("kubeProxyMode = %v", spec["kubeProxyMode"])
	}
	secret := projectSpec("Secret", obj("Secret", "argocd", "cluster-prod", map[string]any{
		"type": "Opaque",
		"data": map[string]any{"config": "eyJ0bHMiOnRydWV9", "server": "aHR0cHM6Ly9r"},
	}), nil)
	b, _ := json.Marshal(secret)
	if strings.Contains(string(b), "eyJ0") || strings.Contains(string(b), "aHR0") {
		t.Fatalf("Secret data leaked: %s", b)
	}
	if keys := secret["keys"].([]any); len(keys) != 2 || keys[0] != "config" || secret["type"] != "Opaque" {
		t.Errorf("secret projection = %s", b)
	}
}

// A workload's pod template is flattened to the agent's shape, on every workload kind.
func TestWorkloadProjectsThePodTemplate(t *testing.T) {
	template := map[string]any{"spec": map[string]any{
		"containers": []any{map[string]any{"name": "coredns", "image": "coredns/coredns:1.4.0",
			"args": []any{"-conf", "/etc/coredns/Corefile", "-cpu", "2"}, "env": []any{map[string]any{"name": "SECRET", "value": "x"}}}},
		"initContainers": []any{
			map[string]any{"name": "init", "image": "busybox"},
			map[string]any{"name": "sidecar", "image": "proxy:1", "restartPolicy": "Always"},
		},
		"volumes":            []any{map[string]any{"name": "cfg", "configMap": map[string]any{"name": "coredns"}}},
		"nodeSelector":       map[string]any{"karpenter.sh/capacity-type": "on-demand"},
		"tolerations":        []any{map[string]any{"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "tolerationSeconds": 30}},
		"resourceClaims":     []any{map[string]any{"name": "gpu"}},
		"serviceAccountName": "coredns",
	}}
	for _, tc := range []struct {
		kind string
		spec map[string]any
	}{
		{"Deployment", map[string]any{"replicas": 2, "template": template}},
		{"DaemonSet", map[string]any{"template": template}},
		{"CronJob", map[string]any{"schedule": "* * * * *", "jobTemplate": map[string]any{"spec": map[string]any{"template": template}}}},
		{"Pod", template["spec"].(map[string]any)},
	} {
		spec := projectSpec(tc.kind, obj(tc.kind, "kube-system", "coredns", map[string]any{"spec": tc.spec}), &Projection{Keep: []string{"containers", "replicas"}})
		containers := leaves(t, spec, "containers")
		c := containers[0].(map[string]any)
		if len(containers) != 1 || c["image"] != "coredns/coredns:1.4.0" || len(c["args"].([]any)) != 4 {
			t.Errorf("%s containers = %v", tc.kind, containers)
		}
		// env is names only — the Istio flag-removal rules read the name, the value never leaves.
		if env := c["env"].([]any); len(env) != 1 || env[0].(map[string]any)["name"] != "SECRET" || env[0].(map[string]any)["value"] != nil {
			t.Errorf("%s: env = %v, want names only", tc.kind, c["env"])
		}
		if side := leaves(t, spec, "initContainers"); len(side) != 1 || side[0].(map[string]any)["name"] != "sidecar" {
			t.Errorf("%s: only native sidecars are kept, got %v", tc.kind, side)
		}
		if v := leaves(t, spec, "volumes")[0].(map[string]any); v["name"] != "cfg" || v["configMap"] != true {
			t.Errorf("%s volumes = %v", tc.kind, v)
		}
		if spec["nodeSelector"].(map[string]any)["karpenter.sh/capacity-type"] != "on-demand" {
			t.Errorf("%s nodeSelector = %v", tc.kind, spec["nodeSelector"])
		}
		if tol := leaves(t, spec, "tolerations")[0].(map[string]any); tol["key"] != "node.kubernetes.io/unschedulable" || tol["tolerationSeconds"] != nil {
			t.Errorf("%s tolerations = %v", tc.kind, tol)
		}
		if spec["hasResourceClaims"] != true || spec["topologySpreadConstraintsPresent"] != false {
			t.Errorf("%s booleans = %v / %v", tc.kind, spec["hasResourceClaims"], spec["topologySpreadConstraintsPresent"])
		}
		// The 1.32–1.37 kubernetes corpus booleans are written on every row, false here: no
		// matchLabelKeys, no seLinuxOptions, and a literal env value is not an API reference.
		for _, key := range []string{"hasTopologySpreadMatchLabelKeys", "hasSeLinuxOptions", "hasEnvApiRefs"} {
			if spec[key] != false {
				t.Errorf("%s %s = %v, want false", tc.kind, key, spec[key])
			}
		}
		if _, raw := spec["template"]; raw {
			t.Errorf("%s: the raw template must not be carried", tc.kind)
		}
		if tc.kind == "Deployment" && spec["replicas"] != 2 {
			t.Errorf("a kept raw key survives: %v", spec["replicas"])
		}
	}
}

func TestWorkloadBooleansForTheKubernetesCorpus(t *testing.T) {
	// One pod per boolean, so a wrong derivation is attributed to its field, not to "some pod".
	spread := map[string]any{"topologySpreadConstraints": []any{map[string]any{"topologyKey": "zone", "matchLabelKeys": []any{"pod-template-hash"}}},
		"containers": []any{map[string]any{"name": "a", "image": "x", "imagePullPolicy": "Never"}}}
	selinux := map[string]any{"containers": []any{map[string]any{"name": "a", "image": "x",
		"securityContext": map[string]any{"seLinuxOptions": map[string]any{"level": "s0:c1,c2"}}}}}
	envRef := map[string]any{"containers": []any{map[string]any{"name": "a", "image": "x",
		"env": []any{map[string]any{"name": "PW", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "db", "key": "pw"}}}}}}}
	envFrom := map[string]any{"initContainers": []any{map[string]any{"name": "i", "image": "x", "envFrom": []any{map[string]any{"configMapRef": map[string]any{"name": "cfg"}}}}},
		"containers": []any{map[string]any{"name": "a", "image": "x"}}}
	for _, tc := range []struct {
		name string
		spec map[string]any
		key  string
	}{
		{"matchLabelKeys", spread, "hasTopologySpreadMatchLabelKeys"},
		{"seLinuxOptions on a container", selinux, "hasSeLinuxOptions"},
		{"env secretKeyRef", envRef, "hasEnvApiRefs"},
		{"envFrom on a plain init container", envFrom, "hasEnvApiRefs"},
	} {
		spec := projectSpec("Pod", obj("Pod", "ns", tc.name, map[string]any{"spec": tc.spec}), &Projection{Keep: []string{"containers"}})
		if spec[tc.key] != true {
			t.Errorf("%s: %s = %v, want true (spec %v)", tc.name, tc.key, spec[tc.key], spec)
		}
		for _, other := range []string{"hasTopologySpreadMatchLabelKeys", "hasSeLinuxOptions", "hasEnvApiRefs"} {
			if other != tc.key && spec[other] != false {
				t.Errorf("%s: %s = %v, want false", tc.name, other, spec[other])
			}
		}
	}
	// imagePullPolicy rides on the container the way image does (the 1.35 credential hint reads it).
	c := leaves(t, projectSpec("Pod", obj("Pod", "ns", "p", map[string]any{"spec": spread}), &Projection{Keep: []string{"containers"}}), "containers")[0].(map[string]any)
	if c["imagePullPolicy"] != "Never" {
		t.Errorf("imagePullPolicy = %v", c["imagePullPolicy"])
	}
	// The two 1.30 reads: hostUsers is carried only when the template set it (false must not be
	// invented for a pod that never asked), and procMount is the one securityContext key kept.
	userns := map[string]any{"hostUsers": false, "containers": []any{map[string]any{"name": "a", "image": "x",
		"securityContext": map[string]any{"procMount": "Unmasked", "privileged": true}}}}
	spec := projectSpec("Deployment", obj("Deployment", "ns", "d", map[string]any{"spec": map[string]any{"template": map[string]any{"spec": userns}}}), &Projection{Keep: []string{"hostUsers", "containers"}})
	if spec["hostUsers"] != false {
		t.Errorf("hostUsers = %v, want false", spec["hostUsers"])
	}
	sc := leaves(t, spec, "containers")[0].(map[string]any)["securityContext"].(map[string]any)
	if sc["procMount"] != "Unmasked" || sc["privileged"] != nil {
		t.Errorf("securityContext = %v, want procMount only", sc)
	}
	if _, set := projectSpec("Pod", obj("Pod", "ns", "p", map[string]any{"spec": spread}), &Projection{Keep: []string{"hostUsers"}})["hostUsers"]; set {
		t.Errorf("hostUsers must be absent when the template never set it")
	}
}

func TestServiceProjectsHasExternalIPsNeverTheAddresses(t *testing.T) {
	spec := projectSpec("Service", obj("Service", "edge", "lb", map[string]any{"spec": map[string]any{
		"type": "ClusterIP", "trafficDistribution": "PreferClose", "externalIPs": []any{"203.0.113.10"}}}),
		&Projection{Keep: []string{"type", "trafficDistribution", "hasExternalIPs"}})
	if spec["hasExternalIPs"] != true || spec["trafficDistribution"] != "PreferClose" {
		t.Errorf("service spec = %v", spec)
	}
	if _, raw := spec["externalIPs"]; raw {
		t.Errorf("the addresses must not be carried: %v", spec)
	}
	plain := projectSpec("Service", obj("Service", "edge", "svc", map[string]any{"spec": map[string]any{"type": "ClusterIP"}}),
		&Projection{Keep: []string{"hasExternalIPs"}})
	if plain["hasExternalIPs"] != false {
		t.Errorf("a Service without externalIPs must say false, got %v", plain["hasExternalIPs"])
	}
}

func TestIssuerAndCertificateProjection(t *testing.T) {
	issuer := projectSpec("ClusterIssuer", obj("ClusterIssuer", "", "letsencrypt", map[string]any{"spec": map[string]any{
		"acme": map[string]any{"server": "https://acme.example/directory", "email": "ops@example.com",
			"solvers": []any{
				map[string]any{"http01": map[string]any{"gatewayHTTPRoute": map[string]any{"parentRefs": []any{}}}},
				map[string]any{"dns01": map[string]any{"route53": map[string]any{"auth": map[string]any{"kubernetes": map[string]any{
					"serviceAccountRef": map[string]any{"name": "cert-manager"}}}}}},
			}},
	}}), nil)
	if types := issuer["types"].([]any); len(types) != 1 || types[0] != "acme" {
		t.Errorf("types = %v", types)
	}
	solvers := issuer["solverTypes"].([]any)
	joined := strings.Join(toStrings(solvers), ",")
	if joined != "http01,gatewayHTTPRoute,dns01" {
		t.Errorf("solverTypes = %v", solvers)
	}
	if refs := issuer["serviceAccountRefs"].([]any); len(refs) != 1 || refs[0] != "cert-manager" {
		t.Errorf("serviceAccountRefs = %v", refs)
	}
	b, _ := json.Marshal(issuer)
	if strings.Contains(string(b), "example") {
		t.Errorf("issuer identity leaked: %s", b)
	}

	cert := projectSpec("Certificate", obj("Certificate", "web", "tls", map[string]any{"spec": map[string]any{
		"dnsNames": []any{"www.example.com"}, "secretName": "tls-secret", "issuerRef": map[string]any{"kind": "ClusterIssuer", "name": "letsencrypt"},
		"privateKey": map[string]any{"algorithm": "RSA", "size": float64(3072)},
	}}), nil)
	if cert["rotationPolicySet"] != false || cert["revisionHistoryLimitSet"] != false || cert["privateKeySize"] != 3072 || cert["privateKeyAlgorithm"] != "RSA" {
		t.Errorf("certificate = %+v", cert)
	}
	b, _ = json.Marshal(cert)
	if strings.Contains(string(b), "example.com") || strings.Contains(string(b), "tls-secret") {
		t.Errorf("certificate identity leaked: %s", b)
	}
	bare := projectSpec("Certificate", obj("Certificate", "web", "bare", map[string]any{"spec": map[string]any{
		"privateKey": map[string]any{"rotationPolicy": "Always"}, "revisionHistoryLimit": 2}}), nil)
	if bare["rotationPolicySet"] != true || bare["revisionHistoryLimitSet"] != true || bare["rotationPolicy"] != "Always" {
		t.Errorf("set flags = %+v", bare)
	}
	if _, ok := bare["privateKeySize"]; ok {
		t.Error("an absent size is omitted, since 0 is a key length")
	}
}

func TestArgoCDProjection(t *testing.T) {
	app := projectSpec("Application", obj("Application", "argocd", "shop", map[string]any{"spec": map[string]any{
		"project": "default",
		"source":  map[string]any{"repoURL": "git@github.com:acme/shop.git", "helm": map[string]any{"version": "v3", "values": "secret: x"}},
		"syncPolicy": map[string]any{"automated": map[string]any{}, "syncOptions": []any{"ApplyOutOfSyncOnly=true", "CreateNamespace=true"},
			"managedNamespaceMetadata": map[string]any{"labels": map[string]any{"a": "b"}}},
		"sourceHydrator": map[string]any{"syncSource": map[string]any{"path": "./"}},
	}}), nil)
	if app["helm"] != true || app["helmVersion"] != "v3" || app["automated"] != true || app["managedNamespaceMetadata"] != true ||
		app["sourceHydrator"] != true || app["hydratorPath"] != "./" || len(app["syncOptions"].([]any)) != 2 {
		t.Errorf("application = %+v", app)
	}
	b, _ := json.Marshal(app)
	if strings.Contains(string(b), "github") || strings.Contains(string(b), "secret") {
		t.Errorf("application source leaked: %s", b)
	}
	plain := projectSpec("Application", obj("Application", "argocd", "plain", map[string]any{"spec": map[string]any{
		"source": map[string]any{"repoURL": "x", "path": "."}}}), nil)
	if plain["helm"] != false || plain["helmVersion"] != "" || plain["sourceHydrator"] != false || len(plain["syncOptions"].([]any)) != 0 {
		t.Errorf("the booleans and helmVersion are written on every Application: %+v", plain)
	}
	if _, ok := plain["hydratorPath"]; ok {
		t.Error("hydratorPath is written with the hydrator only")
	}

	set := projectSpec("ApplicationSet", obj("ApplicationSet", "argocd", "fleet", map[string]any{"spec": map[string]any{
		"generators": []any{map[string]any{"matrix": map[string]any{"generators": []any{
			map[string]any{"clusters": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"argocd.argoproj.io/kubernetes-version": "1.32"}}}},
			map[string]any{"list": map[string]any{}, "selector": map[string]any{"matchLabels": map[string]any{"env": "prod"}}},
		}}}},
	}}), nil)
	if sel := set["clusterGeneratorVersionSelectors"].([]any); len(sel) != 1 || sel[0] != "1.32" {
		t.Errorf("selectors = %v", sel)
	}
	if set["nestedSelectorsPresent"] != true || set["nestedSelectorsUnapplied"] != true {
		t.Errorf("nested selectors = %+v", set)
	}
	project := projectSpec("AppProject", obj("AppProject", "argocd", "default", map[string]any{"spec": map[string]any{
		"signatureKeys": []any{map[string]any{"keyID": "ABCDEF"}}}}), nil)
	if project["signatureKeys"] != true || project["destinationServiceAccounts"] != false || project["sourceIntegrity"] != false {
		t.Errorf("project = %+v", project)
	}
}

func TestTraefikAndKarpenterProjection(t *testing.T) {
	mw := projectSpec("Middleware", obj("Middleware", "web", "auth", map[string]any{"spec": map[string]any{
		"basicAuth": map[string]any{"secret": "users"}, "stripPrefix": map[string]any{"prefixes": []any{"/x"}}}}), nil)
	if types := mw["types"].([]any); len(types) != 2 || types[0] != "basicAuth" || len(mw) != 1 {
		t.Errorf("middleware = %+v", mw)
	}
	route := projectSpec("IngressRoute", obj("IngressRoute", "web", "shop", map[string]any{"spec": map[string]any{
		"entryPoints": []any{"websecure"}, "tls": map[string]any{"secretName": "tls"},
		"routes": []any{map[string]any{"kind": "Rule", "match": "PathPrefix(`/shop`)", "priority": 5,
			"services": []any{map[string]any{"name": "shop", "port": 80}}, "middlewares": []any{map[string]any{"name": "auth"}}}},
	}}), nil)
	r := route["routes"].([]any)[0].(map[string]any)
	if route["tls"] != true || r["match"] != "PathPrefix(`/shop`)" || r["priority"] != nil || len(r["services"].([]any)) != 1 {
		t.Errorf("ingressroute = %+v", route)
	}
	pool := projectSpec("NodePool", obj("NodePool", "", "default", map[string]any{"spec": map[string]any{
		"template": map[string]any{"spec": map[string]any{"nodeClassRef": map[string]any{"name": "default"},
			"resources": map[string]any{"requests": map[string]any{"cpu": "1"}}}}}}), nil)
	if pool["nodeClassRefComplete"] != false || pool["templateResourcesPresent"] != true {
		t.Errorf("nodepool = %+v", pool)
	}
	class := projectSpec("EC2NodeClass", obj("EC2NodeClass", "", "br", map[string]any{"spec": map[string]any{
		"amiFamily": "Bottlerocket", "role": "KarpenterNodeRole", "userData": "#!/bin/bash secret"}}), nil)
	if class["amiFamily"] != "Bottlerocket" || class["instanceStorePolicy"] != "" || class["capacityReservationSelectorTermsPresent"] != false {
		t.Errorf("nodeclass = %+v", class)
	}
	b, _ := json.Marshal(class)
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "Role") {
		t.Errorf("nodeclass leaked: %s", b)
	}
}

func TestCRDSpecCarriesGroupVersionsAndApplyMarkers(t *testing.T) {
	spec := CRDSpec(CRD{Name: "middlewares.traefik.io", LastAppliedConfigurationPresent: true, Spec: map[string]any{
		"group": "traefik.io", "scope": "Namespaced", "names": map[string]any{"kind": "Middleware", "plural": "middlewares"},
		"versions": []any{map[string]any{"name": "v1alpha1", "served": true, "storage": true, "schema": map[string]any{"big": true}}},
	}})
	if spec["group"] != "traefik.io" || spec["kind"] != "Middleware" || spec["lastAppliedConfigurationPresent"] != true || spec["clientSideApplyManager"] != false {
		t.Errorf("crd = %+v", spec)
	}
	v := spec["versions"].([]any)[0].(map[string]any)
	if v["name"] != "v1alpha1" || v["schema"] != nil {
		t.Errorf("versions = %+v", v)
	}
}

func toStrings(list []any) []string {
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, x.(string))
	}
	return out
}

// keys[] is walked by the evaluator as a JSON array; a Go []string would never resolve.
func TestProjectedListsAreJSONArrays(t *testing.T) {
	cm := projectSpec("ConfigMap", obj("ConfigMap", "argocd", "argocd-cm", map[string]any{"data": map[string]any{"repositories": "x"}}), nil)
	if _, ok := cm["keys"].([]any); !ok {
		t.Errorf("ConfigMap keys must be []any, got %T", cm["keys"])
	}
	sec := projectSpec("Secret", obj("Secret", "argocd", "s", map[string]any{"data": map[string]any{"project": "x"}}), nil)
	if _, ok := sec["keys"].([]any); !ok {
		t.Errorf("Secret keys must be []any, got %T", sec["keys"])
	}
}

// A DestinationRule row is the agent's shape: trafficPolicy on every row as block NAMES, tls as
// its mode plus key names, outlierDetection as key names; the CA path, Secret name and SNI never
// leave.
func TestDestinationRuleProjectsKeysNotValues(t *testing.T) {
	spec := projectSpec("DestinationRule", obj("DestinationRule", "prod", "partner", map[string]any{"spec": map[string]any{
		"host": "partner.example.com",
		"trafficPolicy": map[string]any{
			"tls":              map[string]any{"mode": "SIMPLE", "caCertificates": "/etc/certs/ca.pem", "credentialName": "upstream-secret", "sni": "canary.example.com"},
			"outlierDetection": map[string]any{"consecutive5xxErrors": 5, "minHealthPercent": 30},
			"connectionPool":   map[string]any{"tcp": map[string]any{"maxConnections": 7, "connectTimeout": "3s"}},
		},
	}}), &Projection{Keep: []string{"host"}})
	if spec["host"] != "partner.example.com" {
		t.Errorf("host = %v", spec["host"])
	}
	tp := spec["trafficPolicy"].(map[string]any)
	if got := fmt.Sprint(tp["keys"]); got != "[connectionPool outlierDetection tls]" {
		t.Errorf("trafficPolicy.keys = %s", got)
	}
	tls := tp["tls"].(map[string]any)
	if tls["mode"] != "SIMPLE" || fmt.Sprint(tls["keys"]) != "[caCertificates credentialName mode sni]" {
		t.Errorf("tls = %v", tls)
	}
	if fmt.Sprint(tp["outlierDetection"].(map[string]any)["keys"]) != "[consecutive5xxErrors minHealthPercent]" {
		t.Errorf("outlierDetection = %v", tp["outlierDetection"])
	}
	if tp["connectionPool"].(map[string]any)["tcp"].(map[string]any)["connectTimeout"] != "3s" {
		t.Errorf("connectionPool = %v", tp["connectionPool"])
	}
	for _, canary := range []string{"/etc/certs/ca.pem", "upstream-secret", "canary.example.com", "maxConnections"} {
		if strings.Contains(fmt.Sprint(spec), canary) {
			t.Errorf("%q leaked into %v", canary, spec)
		}
	}
	// No trafficPolicy at all still writes the block, empty, so a rule path on it resolves.
	bare := projectSpec("DestinationRule", obj("DestinationRule", "prod", "bare", map[string]any{"spec": map[string]any{"host": "h"}}), &Projection{})
	if keys := bare["trafficPolicy"].(map[string]any)["keys"].([]any); len(keys) != 0 {
		t.Errorf("bare trafficPolicy.keys = %v", keys)
	}
}

// An EnvoyFilter row keeps each patch's applyTo/operation enums and the filter NAMES it matches
// or inserts; the inline Lua in the patch value never leaves.
func TestEnvoyFilterProjectsPatchEnumsAndFilterNames(t *testing.T) {
	spec := projectSpec("EnvoyFilter", obj("EnvoyFilter", "istio-system", "lua", map[string]any{"spec": map[string]any{
		"workloadSelector": map[string]any{"labels": map[string]any{"app": "gateway", "tier": "edge"}},
		"configPatches": []any{
			map[string]any{"applyTo": "HTTP_FILTER",
				"match": map[string]any{"listener": map[string]any{"filterChain": map[string]any{"filter": map[string]any{
					"name":      "envoy.filters.network.http_connection_manager",
					"subFilter": map[string]any{"name": "envoy.filters.http.router"}}}}},
				"patch": map[string]any{"operation": "INSERT_BEFORE", "value": map[string]any{"name": "envoy.lua",
					"typed_config": map[string]any{"inlineCode": "function envoy_on_request(h) h:headers():add('x-canary','1') end"}}}},
			map[string]any{"applyTo": "BOOTSTRAP", "patch": map[string]any{"operation": "MERGE", "value": map[string]any{"tracing": map[string]any{}}}},
		},
	}}), &Projection{})
	patches := spec["configPatches"].([]any)
	if len(patches) != 2 {
		t.Fatalf("configPatches = %v", patches)
	}
	first := patches[0].(map[string]any)
	if first["applyTo"] != "HTTP_FILTER" || first["operation"] != "INSERT_BEFORE" ||
		fmt.Sprint(first["filterNames"]) != "[envoy.filters.network.http_connection_manager envoy.filters.http.router envoy.lua]" {
		t.Errorf("first patch = %v", first)
	}
	second := patches[1].(map[string]any)
	if second["applyTo"] != "BOOTSTRAP" || second["operation"] != "MERGE" || len(second["filterNames"].([]any)) != 0 {
		t.Errorf("second patch = %v", second)
	}
	if fmt.Sprint(spec["workloadSelectorKeys"]) != "[app tier]" {
		t.Errorf("workloadSelectorKeys = %v", spec["workloadSelectorKeys"])
	}
	for _, canary := range []string{"envoy_on_request", "x-canary", "inlineCode", "gateway", "edge"} {
		if strings.Contains(fmt.Sprint(spec), canary) {
			t.Errorf("%q leaked into %v", canary, spec)
		}
	}
}

// A controller's selector is carried as its matchLabels map, the way the agent writes it, so a
// rule on `selector` reads `key=value` leaves. Kept raw, it would read only "matchLabels".
func TestWorkloadSelectorIsFlattenedToMatchLabels(t *testing.T) {
	selector := map[string]any{
		"matchLabels":      map[string]any{"istio.io/gateway-name": "gw"},
		"matchExpressions": []any{map[string]any{"key": "tier", "operator": "Exists"}},
	}
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"} {
		spec := projectSpec(kind, obj(kind, "istio-system", "gw", map[string]any{"spec": map[string]any{
			"selector": selector, "template": map[string]any{"spec": map[string]any{}},
		}}), &Projection{Keep: []string{"selector"}})
		got, ok := spec["selector"].(map[string]any)
		if !ok || len(got) != 1 || got["istio.io/gateway-name"] != "gw" {
			t.Errorf("%s selector = %v, want the matchLabels map", kind, spec["selector"])
		}
	}

	// A selector with expressions only has no labels to carry.
	spec := projectSpec("Deployment", obj("Deployment", "a", "b", map[string]any{"spec": map[string]any{
		"selector": map[string]any{"matchExpressions": []any{}},
	}}), &Projection{Keep: []string{"selector"}})
	if _, ok := spec["selector"]; ok {
		t.Errorf("an expressions-only selector must not be carried, got %v", spec["selector"])
	}
}

// StorageClass carries its fields at the top level (no spec); without a projector the row was empty
// and every "the CSI StorageClasses" hint named nothing (live rtz-eks 2026-10-07).
func TestStorageClassProjectsItsTopLevelFields(t *testing.T) {
	obj := map[string]any{
		"metadata":          map[string]any{"name": "gp3-csi"},
		"provisioner":       "ebs.csi.aws.com",
		"reclaimPolicy":     "Delete",
		"volumeBindingMode": "WaitForFirstConsumer",
		"parameters":        map[string]any{"type": "gp3", "iops": "20000"},
	}
	got := projectSpec("StorageClass", obj, nil)
	if got["provisioner"] != "ebs.csi.aws.com" || got["volumeBindingMode"] != "WaitForFirstConsumer" || got["reclaimPolicy"] != "Delete" {
		t.Fatalf("projected = %v", got)
	}
	if _, ok := got["parameters"]; ok {
		t.Error("parameters are not collected by the agent either; the CLI must not carry them")
	}
}

// The per-app Argo CD facts the 3.0 / 2.13 / 3.1 rules read, derived the way the agent derives
// them: argocd-cm's two settings as Argo's own tokens, the Application's in-cluster destination
// and empty plugin env as booleans, its rendered source types, PDB conditions as
// "type:status:reason", and a route's status parents. No URL, env name or env value leaves here.
func TestArgoCDPerAppProjection(t *testing.T) {
	cm := func(labels map[string]any, data map[string]any) map[string]any {
		o := obj("ConfigMap", "argocd", "argocd-cm", map[string]any{"data": data})
		o["metadata"].(map[string]any)["labels"] = labels
		return projectSpec("ConfigMap", o, nil)
	}
	argo := map[string]any{"app.kubernetes.io/part-of": "argocd"}
	if s := cm(argo, map[string]any{"url": "https://argo"})["argocdSettings"].(map[string]any); s["resourceTrackingMethod"] != "" || s["inClusterEnabled"] != true {
		t.Errorf("absent keys = Argo's defaults: %+v", s)
	}
	if s := cm(argo, map[string]any{argocdTrackingKey: " annotation+label ", argocdInClusterKey: "false"})["argocdSettings"].(map[string]any); s["resourceTrackingMethod"] != "annotation+label" || s["inClusterEnabled"] != false {
		t.Errorf("explicit values = %+v", s)
	}
	s := cm(argo, map[string]any{argocdTrackingKey: "labels", argocdInClusterKey: "no"})["argocdSettings"].(map[string]any)
	if _, ok := s["resourceTrackingMethod"]; ok {
		t.Errorf("an unknown tracking method is omitted, never shipped: %+v", s)
	}
	if s["inClusterEnabled"] != true {
		t.Errorf("anything but the exact string false leaves in-cluster enabled: %+v", s)
	}
	for _, v := range []string{"False", "0", " false", "f"} {
		if got := cm(argo, map[string]any{argocdInClusterKey: v, argocdTrackingKey: ""})["argocdSettings"].(map[string]any); got["inClusterEnabled"] != true || got["resourceTrackingMethod"] != "" {
			t.Errorf("%q: %+v", v, got)
		}
	}
	if _, ok := cm(map[string]any{}, map[string]any{argocdInClusterKey: "false"})["argocdSettings"]; ok {
		t.Error("an argocd-cm without part-of=argocd is not Argo CD's")
	}

	app := func(spec map[string]any) map[string]any {
		return projectSpec("Application", obj("Application", "argocd", "a", map[string]any{"spec": spec}), nil)
	}
	for server, want := range map[string]bool{"https://kubernetes.default.svc": true, "https://kubernetes.default.svc/": true, "https://10.0.0.1": false, "": false} {
		if got := app(map[string]any{"destination": map[string]any{"server": server}})["destinationInCluster"]; got != want {
			t.Errorf("server %q: destinationInCluster = %v", server, got)
		}
	}
	if app(map[string]any{"destination": map[string]any{"name": "in-cluster"}})["destinationInCluster"] != true {
		t.Error("destination.name in-cluster is the in-cluster destination")
	}
	empty := app(map[string]any{"sources": []any{
		map[string]any{"repoURL": "x"},
		map[string]any{"plugin": map[string]any{"env": []any{map[string]any{"name": "TOKEN", "value": "s3cr3t"}, map[string]any{"name": "EMPTY", "value": ""}}}},
	}})
	if empty["pluginEnvEmpty"] != true {
		t.Errorf("an empty plugin env value = %+v", empty)
	}
	if b, _ := json.Marshal(empty); strings.Contains(string(b), "TOKEN") || strings.Contains(string(b), "s3cr3t") || strings.Contains(string(b), "EMPTY") {
		t.Errorf("plugin env leaked: %s", b)
	}
	if app(map[string]any{"source": map[string]any{"plugin": map[string]any{"env": []any{map[string]any{"name": "A", "value": "1"}}}}})["pluginEnvEmpty"] != false {
		t.Error("pluginEnvEmpty is false when every value is set")
	}

	st := projectStatus("Application", map[string]any{"sourceType": "Helm", "sourceTypes": []any{"Kustomize", "Helm", "Bogus"}, "health": map[string]any{}}, &Projection{Keep: []string{"sourceTypes"}})
	if got := fmt.Sprint(st["sourceTypes"]); got != "[Helm Kustomize]" {
		t.Errorf("sourceTypes = %s (enum only, deduplicated)", got)
	}
	if got := fmt.Sprint(projectStatus("Application", map[string]any{}, nil)["sourceTypes"]); got != "[]" {
		t.Errorf("no source type = [], got %s", got)
	}

	pdb := projectStatus("PodDisruptionBudget", map[string]any{"conditions": []any{
		map[string]any{"type": "DisruptionAllowed", "status": "False", "reason": "Sync:Failed"},
		map[string]any{"type": "Other", "status": "True"},
	}}, &Projection{Keep: []string{"conditions"}})
	if got := fmt.Sprint(pdb["conditions"]); got != "[DisruptionAllowed:False:SyncFailed Other:True:]" {
		t.Errorf("pdb conditions = %s", got)
	}

	route := projectSpec("HTTPRoute", obj("HTTPRoute", "web", "r", map[string]any{"spec": map[string]any{}, "status": map[string]any{"parents": []any{
		map[string]any{"controllerName": "c", "parentRef": map[string]any{"name": "gw", "namespace": "infra"}, "conditions": []any{
			map[string]any{"type": "Accepted", "status": "True"},
			map[string]any{"type": "ResolvedRefs", "status": "False"},
		}},
		map[string]any{"controllerName": "c", "parentRef": map[string]any{"name": "gw2"}, "conditions": []any{
			map[string]any{"type": "Accepted", "status": "Unknown"},
			map[string]any{"type": "Programmed", "status": "Unknown"},
		}},
	}}}), nil)
	if route["statusParentsConditioned"] != true {
		t.Errorf("statusParentsConditioned = %v", route["statusParentsConditioned"])
	}
	parents := leaves(t, route, "statusParents")
	if len(parents) != 2 {
		t.Fatalf("statusParents = %+v", parents)
	}
	if p := parents[0].(map[string]any); p["accepted"] != true || p["resolvedRefs"] != false || p["name"] != "gw" || p["namespace"] != "infra" {
		t.Errorf("parent 0 = %+v", p)
	}
	if p := parents[1].(map[string]any); p["accepted"] != nil || p["programmed"] != false {
		t.Errorf("Accepted Unknown stays absent, Programmed Unknown is false: %+v", p)
	}
	if p := parents[0].(map[string]any); p["programmed"] != nil {
		t.Errorf("no Programmed condition stays absent: %+v", p)
	}
	for name, status := range map[string]map[string]any{
		"no status":     {},
		"empty parents": {"parents": []any{}},
		"no conditions": {"parents": []any{map[string]any{"parentRef": map[string]any{"name": "gw"}}, map[string]any{"conditions": []any{}}}},
	} {
		r := projectSpec("GRPCRoute", obj("GRPCRoute", "web", "r", map[string]any{"spec": map[string]any{}, "status": status}), nil)
		if r["statusParentsConditioned"] != false {
			t.Errorf("%s: statusParentsConditioned = %v", name, r["statusParentsConditioned"])
		}
	}
}

// The EC2NodeClass keys the Karpenter 1.15 kubelet check reads: the alias family, the kubelet
// KEY names (never a value) and the clusterDNS count (never an address).
func TestEC2NodeClassProjectsKubeletKeysAndAliasFamily(t *testing.T) {
	spec := projectSpec("EC2NodeClass", obj("EC2NodeClass", "", "br", map[string]any{"spec": map[string]any{
		"amiSelectorTerms": []any{map[string]any{"id": "ami-123"}, map[string]any{"alias": "Bottlerocket@v1.20.0"}},
		"kubelet": map[string]any{"maxPods": 110, "clusterDNS": []any{"10.0.0.10", "10.0.0.11"},
			"systemReserved": map[string]any{"cpu": "100m"}, "unset": nil},
	}}), nil)
	if spec["amiAliasFamily"] != "bottlerocket" || spec["amiFamily"] != "" {
		t.Errorf("family: %+v", spec)
	}
	if got := fmt.Sprint(spec["kubeletKeys"]); got != "[clusterDNS maxPods systemReserved]" {
		t.Errorf("kubelet keys, sorted, null values dropped: %s", got)
	}
	if spec["kubeletClusterDnsCount"] != 2 {
		t.Errorf("clusterDNS count: %v", spec["kubeletClusterDnsCount"])
	}
	if strings.Contains(fmt.Sprint(spec), "10.0.0.10") || strings.Contains(fmt.Sprint(spec), "100m") {
		t.Errorf("a kubelet value leaked into the projection: %+v", spec)
	}
	none := projectSpec("EC2NodeClass", obj("EC2NodeClass", "", "plain", map[string]any{"spec": map[string]any{"amiFamily": "AL2023"}}), nil)
	if fmt.Sprint(none["kubeletKeys"]) != "[]" || none["kubeletClusterDnsCount"] != 0 || none["amiAliasFamily"] != "" {
		t.Errorf("no kubelet block still writes the keys, empty: %+v", none)
	}
}

func TestServiceProjectsLoadBalancerClass(t *testing.T) {
	keep := &Projection{Keep: []string{"loadBalancerClass", "loadBalancerClassDefault"}}
	nlb := projectSpec("Service", obj("Service", "a", "nlb", map[string]any{"spec": map[string]any{
		"type": "LoadBalancer", "loadBalancerClass": "service.k8s.aws/nlb"}}), keep)
	if nlb["loadBalancerClass"] != "service.k8s.aws/nlb" || nlb["loadBalancerClassDefault"] != false {
		t.Errorf("classed LoadBalancer: %+v", nlb)
	}
	def := projectSpec("Service", obj("Service", "a", "elb", map[string]any{"spec": map[string]any{"type": "LoadBalancer"}}), keep)
	if _, ok := def["loadBalancerClass"]; ok || def["loadBalancerClassDefault"] != true {
		t.Errorf("unclassed LoadBalancer: %+v", def)
	}
	ip := projectSpec("Service", obj("Service", "a", "ip", map[string]any{"spec": map[string]any{"type": "ClusterIP"}}), keep)
	if _, ok := ip["loadBalancerClassDefault"]; ok {
		t.Errorf("only LoadBalancer Services carry the default flag: %+v", ip)
	}
}

func TestWebhookConfigurationProjectsHookNames(t *testing.T) {
	spec := projectSpec("MutatingWebhookConfiguration", obj("MutatingWebhookConfiguration", "", "aws-load-balancer-webhook", map[string]any{
		"webhooks": []any{
			map[string]any{"name": "mpod.elbv2.k8s.aws", "clientConfig": map[string]any{"caBundle": "c2VjcmV0"}},
			map[string]any{"name": "mservice.elbv2.k8s.aws"},
		}}), &Projection{Keep: []string{"webhooks"}})
	if fmt.Sprint(spec["webhooks"]) != "[map[name:mpod.elbv2.k8s.aws] map[name:mservice.elbv2.k8s.aws]]" || spec["webhookCount"] != 2 {
		t.Errorf("webhook names only: %+v", spec)
	}
}

func TestCRDSpecCarriesSchemaFieldNamesAndBundleVersion(t *testing.T) {
	versions := []any{
		map[string]any{"name": "v1alpha1", "served": true, "storage": false, "schema": map[string]any{"openAPIV3Schema": map[string]any{
			"properties": map[string]any{"spec": map[string]any{"properties": map[string]any{"old": map[string]any{}}}}}}},
		map[string]any{"name": "v1beta1", "served": true, "storage": true, "schema": map[string]any{"openAPIV3Schema": map[string]any{
			"properties": map[string]any{"spec": map[string]any{"properties": map[string]any{"serviceRef": map[string]any{}, "targetType": map[string]any{}}}}}}},
	}
	spec := CRDSpec(CRD{Name: "targetgroupbindings.elbv2.k8s.aws", Spec: map[string]any{"group": "elbv2.k8s.aws", "versions": versions}})
	if fmt.Sprint(spec["crdSpecFields"]) != "[serviceRef targetType]" {
		t.Errorf("storage version's spec field names: %v", spec["crdSpecFields"])
	}
	if _, ok := spec["bundleVersion"]; ok {
		t.Errorf("bundleVersion is for the Gateway API group only: %+v", spec)
	}
	gw := CRDSpec(CRD{Name: "httproutes.gateway.networking.k8s.io", BundleVersion: "v1.3.0",
		Spec: map[string]any{"group": "gateway.networking.k8s.io", "versions": []any{}}})
	if gw["bundleVersion"] != "v1.3.0" {
		t.Errorf("gateway bundle version: %+v", gw)
	}
	if _, ok := gw["crdSpecFields"]; ok {
		t.Errorf("no storage schema: no field list (not projected, never clean): %+v", gw)
	}
}

// The projection-6 counts the backend's ipBlocks / host-case rules read, and never a CIDR or a host.
func TestAuthorizationPolicyProjectsCountsNotValues(t *testing.T) {
	spec := projectSpec("AuthorizationPolicy", obj("AuthorizationPolicy", "shop", "deny", map[string]any{"spec": map[string]any{
		"action": "DENY",
		"rules": []any{
			map[string]any{"from": []any{
				map[string]any{"source": map[string]any{"ipBlocks": []any{"203.0.113.0/24"}}},
				map[string]any{"source": map[string]any{"notIpBlocks": []any{"10.0.0.0/8"}}},
				map[string]any{"source": map[string]any{"principals": []any{"cluster.local/ns/a/sa/b"}}},
			}},
			map[string]any{"when": []any{
				map[string]any{"key": "source.ip", "values": []any{"198.51.100.7"}},
				map[string]any{"key": "request.headers[:authority]", "values": []any{"Admin.Example.com", "api.example.com"}, "notValues": []any{"X.example.com"}},
				map[string]any{"key": "request.headers[x-user]", "values": []any{"Bob"}},
			}},
		},
	}}), nil)
	if spec["ipMatchCount"] != 3 || spec["hostConditionNonLower"] != 2 || spec["ipMatchRead"] != true {
		t.Fatalf("counts = %v", spec)
	}
	for _, leaked := range []string{"203.0.113", "10.0.0.0", "198.51.100", "Example.com", "Bob"} {
		if strings.Contains(fmt.Sprint(spec), leaked) {
			t.Errorf("%q leaked into %v", leaked, spec)
		}
	}
}

func TestProxyConfigProjectsKeyNamesAndSelectorKeysOnly(t *testing.T) {
	spec := projectSpec("ProxyConfig", obj("ProxyConfig", "istio-system", "pc", map[string]any{"spec": map[string]any{
		"selector":             map[string]any{"matchLabels": map[string]any{"app": "cart"}},
		"concurrency":          2,
		"environmentVariables": map[string]any{"SECRET_TOKEN": "s3cr3t"},
		"image":                map[string]any{"imageType": "distroless"},
	}}), nil)
	if fmt.Sprint(spec["keys"]) != "[concurrency environmentVariables image selector]" || fmt.Sprint(spec["selectorKeys"]) != "[app]" {
		t.Fatalf("spec = %v", spec)
	}
	for _, leaked := range []string{"SECRET_TOKEN", "s3cr3t", "distroless", "cart"} {
		if strings.Contains(fmt.Sprint(spec), leaked) {
			t.Errorf("%q leaked into %v", leaked, spec)
		}
	}
	if fmt.Sprint(projectSpec("ProxyConfig", obj("ProxyConfig", "istio-system", "mesh", map[string]any{"spec": map[string]any{"concurrency": 2}}), nil)["selectorKeys"]) != "[]" {
		t.Error("no selector must project an empty selectorKeys (present-but-empty reads clean)")
	}
}

func TestProjection7IstioCountsNeverCarryTheValues(t *testing.T) {
	tel := projectSpec("Telemetry", obj("Telemetry", "shop", "t", map[string]any{"spec": map[string]any{
		"metrics": []any{map[string]any{"overrides": []any{map[string]any{"tagOverrides": map[string]any{
			"peer": map[string]any{"value": "filter_state['wasm.upstream_peer'] + 'SECRET'"},
			"cls":  map[string]any{"value": "filter_state['wasm.istio_responseClass']"},
			"old":  map[string]any{"value": "istio_responseClass"},
			"id":   map[string]any{"value": "node.id"},
			"ok":   map[string]any{"value": "xds.node.id"},
		}}}}},
		"accessLogging": []any{map[string]any{"filter": map[string]any{"expression": "response.code >= 500"}}},
	}}), nil)
	if tel["celPeerAttrRefs"] != 3 || tel["celPeerAttrRead"] != true {
		t.Fatalf("telemetry = %v", tel)
	}
	ra := projectSpec("RequestAuthentication", obj("RequestAuthentication", "shop", "ra", map[string]any{"spec": map[string]any{
		"jwtRules": []any{
			map[string]any{"jwksUri": "http://169.254.169.254/SECRET/keys"},
			map[string]any{"jwksUri": "http://metadata.google.internal/keys"},
			map[string]any{"jwksUri": "http://[fd00:ec2::254]/keys"},
			map[string]any{"jwksUri": "http://100.100.100.200/keys"},
			map[string]any{"jwksUri": "http://[fe80::1]/keys"},
			map[string]any{"jwksUri": "http://[::ffff:169.254.169.254]/keys"},
			map[string]any{"jwksUri": "https://auth.example.com/jwks.json"},
			map[string]any{"jwksUri": "http://10.0.0.1/keys"},
			map[string]any{"jwks": "{inline}"},
		},
	}}), nil)
	if ra["jwksMetadataHostCount"] != 6 || ra["jwksMetadataHostRead"] != true {
		t.Fatalf("requestauthentication = %v", ra)
	}
	se := projectSpec("ServiceEntry", obj("ServiceEntry", "net", "db", map[string]any{
		"spec":   map[string]any{"resolution": "STATIC", "hosts": []any{"db.ext"}, "addresses": []any{"10.9.0.0/24", "10.9.1.5/32", "10.9.2.7", "2001:db8::/64"}},
		"status": map[string]any{"addresses": []any{map[string]any{"value": "240.240.0.1"}}},
	}), &Projection{Keep: []string{"resolution", "hosts"}})
	if se["addressCount"] != 4 || se["addressCidrCount"] != 2 || se["statusAddressCount"] != 1 || se["addressRead"] != true || se["resolution"] != "STATIC" {
		t.Fatalf("serviceentry = %v", se)
	}
	for _, leaked := range []string{"SECRET", "169.254", "10.9", "240.240", "2001:db8", "response.code"} {
		if strings.Contains(fmt.Sprint(tel, ra, se), leaked) {
			t.Errorf("%q leaked", leaked)
		}
	}
	crd := CRDSpec(CRD{HelmOwnership: true, Spec: map[string]any{"group": "networking.istio.io"}})
	if crd["helmOwnership"] != true {
		t.Fatalf("istio crd = %v", crd)
	}
	if _, ok := CRDSpec(CRD{Spec: map[string]any{"group": "gateway.networking.k8s.io"}})["helmOwnership"]; ok {
		t.Fatal("helmOwnership is for Istio CRDs only")
	}
}

// The AWS LBC 3.8 security-group rule reads which spec fields are set, never what they hold.
func TestProjectAwsLbcLoadBalancerConfigurationSpecKeys(t *testing.T) {
	raw := map[string]any{"spec": map[string]any{
		"sourceRanges":          []any{"203.0.113.0/24"},
		"scheme":                "internet-facing",
		"securityGroupPrefixes": []any{"pl-0123456789abcdef0"},
		"tags":                  map[string]any{"owner": "billing-team"},
	}}
	// With the caller's raw keys kept (a nil projection keeps the whole spec) and without: the
	// values never reach the row either way.
	for name, projection := range map[string]*Projection{"whole spec": nil, "no key": {Keep: []string{}},
		"a named key": {Keep: []string{"sourceRanges"}}} {
		spec := projectSpec("LoadBalancerConfiguration", obj("LoadBalancerConfiguration", "edge", "pub", raw), projection)
		if got := strings.Join(toStrings(leaves(t, spec, "specKeys")), ","); got != "scheme,securityGroupPrefixes,sourceRanges,tags" {
			t.Errorf("%s: specKeys = %s", name, got)
		}
		b, _ := json.Marshal(spec)
		for _, value := range []string{"203.0.113.0/24", "internet-facing", "pl-0123456789abcdef0", "billing-team"} {
			if strings.Contains(string(b), value) {
				t.Errorf("%s: a value leaked into the projection: %s in %s", name, value, b)
			}
		}
	}

	// Always written: an empty or missing spec is "nothing set", not "not projected".
	for name, body := range map[string]map[string]any{"empty spec": {"spec": map[string]any{}}, "no spec": {}} {
		spec := projectSpec("LoadBalancerConfiguration", obj("LoadBalancerConfiguration", "edge", "none", body), nil)
		if b, _ := json.Marshal(spec); string(b) != `{"specKeys":[]}` {
			t.Errorf("%s: %s", name, b)
		}
	}

	many := map[string]any{}
	for i := 0; i < maxAwsLbcSpecKeys+5; i++ {
		many[fmt.Sprintf("field%02d", i)] = "x"
	}
	spec := projectSpec("LoadBalancerConfiguration", obj("LoadBalancerConfiguration", "edge", "many", map[string]any{"spec": many}), nil)
	if got := len(leaves(t, spec, "specKeys")); got != maxAwsLbcSpecKeys {
		t.Errorf("specKeys must be capped at %d, got %d", maxAwsLbcSpecKeys, got)
	}
}
