// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/scan"
)

const service = "apiVersion: v1\nkind: Service\nmetadata: {name: s, namespace: a}\n"

func text(docs ...string) scan.Input {
	var in scan.Input
	for i, d := range docs {
		in.Manifests = append(in.Manifests, scan.Manifest{Name: fmt.Sprintf("m%d.yaml", i+1), Data: []byte(d)})
	}
	return in
}

func dirOf(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLargestLimitsReadEverything(t *testing.T) {
	dir := dirOf(t, map[string]string{"p.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\nspec: {hostIPC: true, containers: [{name: c}]}\n"})
	in := scan.Input{Dir: dir, Manifests: []scan.Manifest{{Name: "s", Data: []byte(service)}}}
	for _, o := range []scan.Options{
		{MaxBytes: math.MaxInt64}, {MaxBytes: math.MaxInt64 - 1}, {MaxObjects: math.MaxInt},
		{MaxBytes: math.MaxInt64, MaxObjects: math.MaxInt},
	} {
		o.Rules = []string{"GPW-001"}
		r, err := scan.Run(context.Background(), in, o)
		if err != nil || r.Objects != 2 || len(r.Findings) != 1 {
			t.Errorf("%d bytes, %d objects: %+v, %v", o.MaxBytes, o.MaxObjects, r, err)
		}
	}
}

// stopsInTime runs a scan with a short deadline. It has to end soon after it,
// with or without a result.
func stopsInTime(t *testing.T, in scan.Input, o scan.Options) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	r, err := scan.Run(ctx, in, o)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Run needed %s with a deadline of 200ms", d)
	}
	if err == nil && !r.Complete {
		t.Error("incomplete without an error")
	}
}

func manyKeys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, " k%x: \n", i)
	}
	return b.String()
}

// The YAML parser compares every key of a map with every other one.
func TestMapWithManyKeys(t *testing.T) {
	big := "apiVersion: v1\nkind: Service\nmetadata: {name: s, namespace: a}\ndata:\n" + manyKeys(100000)
	stopsInTime(t, text(big), scan.Options{})
	stopsInTime(t, scan.Input{Dir: dirOf(t, map[string]string{"x.yaml": big})}, scan.Options{})

	// One such file is a gap. The rest is still checked.
	r, err := scan.Run(context.Background(), text(service, big), scan.Options{})
	if !errors.Is(err, scan.ErrIncomplete) || r.Objects != 1 || !strings.Contains(r.Gaps[0].String(), "m2.yaml") {
		t.Errorf("%+v, %v", r, err)
	}
	// A map of an ordinary size is fine.
	mustRun(t, text(service+"data:\n"+manyKeys(900)), scan.Options{})

	config := "sharing: {timeSlicing: {resources: []}}\nx:\n" + manyKeys(100000)
	stopsInTime(t, scan.Input{Objects: []map[string]any{
		{"apiVersion": "nvidia.com/v1", "kind": "ClusterPolicy", "metadata": map[string]any{"name": "p"},
			"spec": map[string]any{"devicePlugin": map[string]any{"config": map[string]any{"name": "c"}}}},
		{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "c", "namespace": "gpu-operator"},
			"data": map[string]any{"a": config}},
	}}, scan.Options{})
}

// Every kind the rules combine with another one, many times over.
func TestManyObjectsOfEveryKind(t *testing.T) {
	const n = 1500
	shapes := map[string]func(i int) string{
		"sharing config": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: nvidia.com/v1, kind: ClusterPolicy, metadata: {name: c%d}, spec: {devicePlugin: {config: {name: x}}}}
---
{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: gpu-operator}, data: {a: 'sharing: {timeSlicing: {resources: []}}'}}
---
{apiVersion: v1, kind: Node, metadata: {name: n%d, labels: {nvidia.com/device-plugin.config: a}}}
`, i, i)
		},
		"namespaces and claims": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: v1, kind: Namespace, metadata: {name: n%d}}
---
{apiVersion: resource.k8s.io/v1, kind: ResourceClaim, metadata: {name: c, namespace: m%d}, spec: {devices: {requests: [{name: g, exactly: {deviceClassName: other}}]}}}
---
{apiVersion: resource.k8s.io/v1, kind: DeviceClass, metadata: {name: gpu.nvidia.com-%d}}
`, i, i, i)
		},
		"cilium": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: v1, kind: Namespace, metadata: {name: n%d}}
---
{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: c%d}, spec: {endpointSelector: {matchLabels: {a: b}}, ingress: []}}
`, i, i)
		},
		"queues": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: kueue.x-k8s.io/v1beta1, kind: LocalQueue, metadata: {name: q%d, namespace: a}, spec: {clusterQueue: q}}
---
{apiVersion: v1, kind: Pod, metadata: {name: p%d, namespace: a, labels: {kueue.x-k8s.io/queue-name: none}}, spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}
`, i, i)
		},
		"security context constraints": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: security.openshift.io/v1, kind: SecurityContextConstraints, metadata: {name: s%d}, allowPrivilegedContainer: true, runAsUser: {type: RunAsAny}}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, metadata: {name: r%d}, rules: []}
---
{apiVersion: rbac.authorization.k8s.io/v1, kind: RoleBinding, metadata: {name: b%d, namespace: a}, roleRef: {kind: ClusterRole, name: r%d}, subjects: [{kind: ServiceAccount, name: s, namespace: a}]}
---
{apiVersion: apps/v1, kind: Deployment, metadata: {name: d%d, namespace: a}, spec: {template: {spec: {containers: [{name: c}]}}}}
`, i, i, i, i, i)
		},
		"confidential workloads": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: node.k8s.io/v1, kind: RuntimeClass, metadata: {name: r%d}, handler: kata-qemu-nvidia-gpu-snp}
---
{apiVersion: apps/v1, kind: Deployment, metadata: {name: d%d, namespace: a}, spec: {template: {spec: {runtimeClassName: r%d, containers: [{name: c}]}}}}
---
{apiVersion: apps/v1, kind: ReplicaSet, metadata: {name: s, namespace: a}, spec: {template: {spec: {containers: [{name: c}]}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: p%d, namespace: a, ownerReferences: [{controller: true, kind: ReplicaSet, name: s}]}, spec: {runtimeClassName: r%d, containers: [{name: c}]}}
`, i, i, i, i, i)
		},
		"webhooks": func(i int) string {
			return fmt.Sprintf(`---
{apiVersion: v1, kind: Namespace, metadata: {name: n%d, labels: {a: b}}}
---
{apiVersion: admissionregistration.k8s.io/v1, kind: ValidatingWebhookConfiguration, metadata: {name: w%d}, webhooks: [{name: w, namespaceSelector: {matchLabels: {a: b}}, rules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]}]}
`, i, i)
		},
	}
	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			var b strings.Builder
			for i := 0; i < n; i++ {
				b.WriteString(shape(i))
			}
			in := text(b.String())
			// The deadline only ends a run that would not end by itself.
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			var err error
			costtest.Within(t, "Run", 20*time.Second, func() { _, err = scan.Run(ctx, in, scan.Options{}) })
			t.Logf("%d KiB: %.80v", b.Len()>>10, err)
			stopsInTime(t, in, scan.Options{})
		})
	}
}

// Objects can share values, so a few of them can stand for very many.
func TestObjectsThatShareValues(t *testing.T) {
	var v any = "x"
	for i := 0; i < 25; i++ {
		v = []any{v, v}
	}
	shared := map[string]any{"apiVersion": "v1", "kind": "Service", "metadata": map[string]any{"name": "s"}, "x": v}
	stopsInTime(t, scan.Input{Objects: []map[string]any{shared}}, scan.Options{})
	r, err := scan.Run(context.Background(), scan.Input{Objects: []map[string]any{pod("p", "a", map[string]any{"containers": []any{map[string]any{"name": "c"}}}), shared}}, scan.Options{})
	if !errors.Is(err, scan.ErrIncomplete) || r.Objects != 1 {
		t.Errorf("%+v, %v", r, err)
	}

	list := map[string]any{"kind": "List", "items": []any{}}
	for i := 0; i < 25; i++ {
		list = map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{list, list}}
	}
	stopsInTime(t, scan.Input{Objects: []map[string]any{list}}, scan.Options{})
}
