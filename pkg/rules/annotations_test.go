// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// notPodAnnotations are the names with a domain, in the rules and the model,
// that are not annotations a rule reads from a pod: resources, labels, API
// groups, images and annotations of other objects.
var notPodAnnotations = []string{
	// Kinds of CDI devices, the values of annotations.
	managementKind, "runtime.nvidia.com/gpu", "k8s.device-plugin.nvidia.com/gpu", "k8s.gpu.nvidia.com/device",
	"k8s.gpu.nvidia.com/claim", "nvidia.com/imex-channel", "k8s.device-plugin.nvidia.com/imex-channel",
	// The prefix of the extended resources of DeviceClasses.
	"deviceclass.resource.kubernetes.io/",
	// The taint key slurm-bridge puts on a node (GPW-081).
	bridgeTaint,
	// Registry hosts inside OpenShift, and the labels of control-plane nodes
	// (GPW-091).
	"image-registry.openshift-image-registry.", "docker-registry.default.",
	"node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master",
	// Labels of slurm-bridge (GPW-081).
	bridgeExternalNode, bridgeJobLabel,
	// Resource names of the Intel device plugin (GPW-081).
	"gpu.intel.com/i915", "gpu.intel.com/xe", "gpu.intel.com/dxg",
	// The API group of the KubeVirt object.
	"kubevirt.io/",
	// Annotations of NetworkAttachmentDefinitions, policies, StorageClasses,
	// claims, nodes and namespaces.
	annPolicyFor, annResourceName, annIBPartitionKey, claimClassAnnotation, hamiNodeAnnotation,
	"storageclass.beta.kubernetes.io/is-default-class", "storageclass.kubernetes.io/is-default-class",
	"openshift.io/sa.scc.uid-range", "openshift.io/sa.scc.mcs", "openshift.io/sa.scc.supplemental-groups", "nvidia.com/cc.mode.state", "nvidia.com/cc.ready.state",
	// Labels, all of which count.
	"app.kubernetes.io/name", "app.kubernetes.io/instance", "app.kubernetes.io/component", "app.kubernetes.io/managed-by",
	"slurm.nebius.ai/controller-type",
	// API groups of the Slurm operators.
	"slinky.slurm.net/", "slurm.nebius.ai/",
	"app.kubernetes.io/part-of", "apps.kubernetes.io/pod-index", "batch.kubernetes.io/controller-uid",
	completionIndexKey, "batch.kubernetes.io/job-name", "statefulset.kubernetes.io/pod-name",
	"io.cilium.k8s.namespace.labels.", "kubernetes.io/metadata.name", "node-role.kubernetes.io/",
	"nvidia.com/cc.mode", "nvidia.com/cuda.driver.major", "nvidia.com/cuda.driver.minor", "nvidia.com/cuda.driver.rev",
	"nvidia.com/cuda.driver-version.full", "nvidia.com/cuda.driver-version.major", "nvidia.com/cuda.driver-version.minor",
	"nvidia.com/cuda.driver-version.revision", "nvidia.com/device-plugin.config", "nvidia.com/gpu.",
	"nvidia.com/gpu.count", "nvidia.com/gpu.present", "nvidia.com/gpu.product", "nvidia.com/gpu.replicas",
	// Labels about the vGPU Manager (GPW-056).
	"nvidia.com/gpu.deploy.vgpu-manager", "nvidia.com/gpu.workload.config",
	"nvidia.com/vgpu.host-driver-version", "nvidia.com/vgpu.present",
	"nvidia.com/gpu.sharing-strategy", "nvidia.com/mig.config", "nvidia.com/mig.config.state", "nvidia.com/mig.strategy",
	"pod-security.kubernetes.io/enforce", "ray.io/cluster", capsuleLabel, capsuleAPIGroup,
	// Keys of volume attributes and node selectors, a CSIDriver label and an
	// API group of the shared storage rules.
	"csi.storage.k8s.io/pvc/name", "csi.storage.k8s.io/pvc/namespace", "csi.storage.k8s.io/pv/name", "csi.storage.k8s.io/ephemeral", "csi.ibm.com/",
	"kubernetes.io/hostname", "security.openshift.io/csi-ephemeral-volume-profile",
	// Resources and provisioners.
	"amd.com/gpu", "gpu.intel.com/", "microsoft.com/smb", "nvidia.com/gpu", "nvidia.com/gpucores", "nvidia.com/gpumem",
	"nvidia.com/gpumem-percentage", "nvidia.com/mig-", "nvidia.com/pgpu", "rancher.io/local-path",
	"resource.kubernetes.io/admin-access", "volcano.sh/vgpu-cores", "volcano.sh/vgpu-memory", "volcano.sh/vgpu-number",
	// API groups, taints, prefixes of them, images and address ranges.
	"confidentialcontainers.org/", "config.openshift.io/", "k8s.cni.cncf.io/", "kueue.x-k8s.io/", "networking.k8s.io/",
	"node.k8s.io/", "node.kubernetes.io/", "node.kubernetes.io/not-ready", "node.kubernetes.io/unreachable",
	"nvidia.com/", "operator.openshift.io/", "ray.io/", "scheduling.volcano.sh/",
	"ghcr.io/confidential-containers/key-broker-service", "ghcr.io/confidential-containers/staged-images/kbs",
	"10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16",
}

var domainName = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+(/.*|\.)$`)

// A pod that differs from its template in an annotation a rule reads may not
// merge. So every name a rule could read has to be in the set, or be listed
// here as something else.
func TestEveryAnnotationARuleReadsIsKnown(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("../model/*.go")
	if err != nil {
		t.Fatal(err)
	}
	known := func(name string) bool {
		return slices.Contains(readAnnotationKeys, name) || slices.Contains(notPodAnnotations, name) || slices.Contains(writtenAnnotations, name) || slices.Contains(addressAnnotations, name) ||
			slices.Contains(controllerAnnotations["DeploymentConfig"], name) ||
			slices.ContainsFunc(append(slices.Clone(readAnnotationPrefixes), runtimeAnnotationPrefixes...), func(p string) bool { return strings.HasPrefix(name, p) })
	}
	var parsed []*ast.File
	for _, file := range append(files, more...) {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
	}
	for _, key := range annotationReads(parsed) {
		if !known(key) {
			t.Errorf("%q is read from annotations and is in neither list", key)
		}
	}
	for _, f := range parsed {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.BasicLit:
				if text, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil && domainName.MatchString(text) && !known(text) {
					t.Errorf("%q: add it to readAnnotationKeys if a rule reads it from a pod, else to notPodAnnotations", text)
				}
			}
			return true
		})
	}
}

// The scan has to see every way the rules read an annotation.
func TestAnnotationReadsAreSeen(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", `package x
const named = "j"
func f() {
	_ = ann["a"]
	_ = annotations["b"]
	_ = w.annotations["c"]
	_ = podAnnotations(res)["d"]
	_ = templateAnnotations(res)["e"]
	_ = model.Str(res, "metadata", "annotations", "f")
	_ = model.Str(w.annotations, "g")
	_ = model.Map(res, "metadata", "annotations")["h"]
	_, _ = model.Map(res, "metadata", "annotations")["i"].(string)
	_ = ann[named]
	_ = labels["no"]
	_ = model.Str(res, "metadata", "labels", "no")
}`, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := annotationReads([]*ast.File{f})
	slices.Sort(got)
	if want := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}; !slices.Equal(got, want) {
		t.Errorf("seen %v", got)
	}
}

// annotationReads lists the annotation names that the files read by name: by
// index into a map of annotations, however it is reached, or as a part of a
// path given to a function. A name held in a variable is not seen; the check of
// every domain-like literal covers the names with a domain.
func annotationReads(files []*ast.File) []string {
	// constants maps a name to its text, for keys read through a constant.
	constants := map[string]string{}
	for _, f := range files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, item := range gen.Specs {
				spec, ok := item.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range spec.Names {
					if i < len(spec.Values) {
						if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							constants[name.Name], _ = strconv.Unquote(lit.Value)
						}
					}
				}
			}
		}
	}
	text := func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.BasicLit:
			s, _ := strconv.Unquote(e.Value)
			return s
		case *ast.Ident:
			return constants[e.Name]
		}
		return ""
	}
	// holds reports whether an expression is a map of annotations.
	var holds func(ast.Expr) bool
	holds = func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.Ident:
			return e.Name == "ann" || strings.Contains(strings.ToLower(e.Name), "annotations")
		case *ast.SelectorExpr:
			return holds(e.Sel)
		case *ast.CallExpr:
			return holds(e.Fun) || len(e.Args) > 0 && text(e.Args[len(e.Args)-1]) == "annotations"
		}
		return false
	}
	var out []string
	add := func(e ast.Expr) {
		if key := text(e); key != "" {
			out = append(out, key)
		}
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.IndexExpr:
				if holds(n.X) {
					add(n.Index)
				}
			case *ast.CallExpr:
				for i := range max(len(n.Args)-1, 0) {
					if text(n.Args[i]) == "annotations" || i == 0 && holds(n.Args[0]) {
						add(n.Args[i+1])
					}
				}
			}
			return true
		})
	}
	return out
}
