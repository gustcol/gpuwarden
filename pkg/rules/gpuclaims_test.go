// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// GPW-047 takes a claim for a GPU only when the container is certain to get an
// NVIDIA GPU from it: a tenant writes the claim.
func TestClaimedGPUForGPW047(t *testing.T) {
	const (
		gpu = "exactly: {deviceClassName: gpu.nvidia.com}"
		nic = "exactly: {deviceClassName: nic.example.com}"
	)
	template := func(name, requests string) string {
		return "apiVersion: resource.k8s.io/v1\nkind: ResourceClaimTemplate\nmetadata: {name: " + name +
			", namespace: tenant-a}\nspec: {spec: {devices: {requests: [" + requests + "]}}}\n---\n"
	}
	claim := func(name, requests string) string {
		return "apiVersion: resource.k8s.io/v1\nkind: ResourceClaim\nmetadata: {name: " + name +
			", namespace: tenant-a}\nspec: {devices: {requests: [" + requests + "]}}\n---\n"
	}
	req := func(name, body string) string { return "{name: " + name + ", " + body + "}" }
	first := func(classes ...string) string {
		var alts []string
		for i, c := range classes {
			alts = append(alts, "{name: s"+string(rune('a'+i))+", deviceClassName: "+c+"}")
		}
		return "firstAvailable: [" + strings.Join(alts, ", ") + "]"
	}
	// pod has one claim entry, "g", on the template "t". Each argument is the
	// resources of one container.
	pod := func(status string, resources ...string) string {
		var cs []string
		for i, r := range resources {
			cs = append(cs, "{name: c"+string(rune('0'+i))+", image: nvidia/cuda, resources: "+r+"}")
		}
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  runtimeClassName: nvidia\n" +
			"  resourceClaims: [{name: g, resourceClaimTemplateName: t}]\n  containers: [" + strings.Join(cs, ", ") + "]\n" +
			status + "---\n"
	}
	const (
		uses  = "{claims: [{name: g}]}"
		limit = "{limits: {nvidia.com/gpu: 1}}"
		none  = "{}"
		made  = "status: {resourceClaimStatuses: [{name: g, resourceClaimName: a-g}]}\n"
	)
	only := func(request string) string { return "{claims: [{name: g, request: " + request + "}]}" }
	custom := func(expression string) string {
		return "apiVersion: resource.k8s.io/v1\nkind: DeviceClass\nmetadata: {name: big}\n" +
			"spec: {selectors: [{cel: {expression: \"" + expression + "\"}}]}\n---\n"
	}
	gpuT := template("t", req("gpu", gpu))
	nicT := template("t", req("nic", nic))
	both := template("t", req("gpu", gpu)+", "+req("nic", nic))
	live := rules.Options{FromCluster: true}

	tests := []struct {
		name, manifest string
		o              rules.Options
		want           string // severity, empty for no finding
	}{
		{"claim only", pod("", uses) + gpuT, rules.Options{}, ""},
		{"claim by name", strings.Replace(pod("", uses), "resourceClaimTemplateName", "resourceClaimName", 1) + claim("t", req("gpu", gpu)), rules.Options{}, ""},
		{"v1beta1 request", pod("", uses) + template("t", req("gpu", "deviceClassName: mig.nvidia.com")), rules.Options{}, ""},
		{"every alternative is a GPU", pod("", uses) + template("t", req("gpu", first("gpu.nvidia.com", "mig.nvidia.com"))), rules.Options{}, ""},
		{"mixed alternatives", pod("", uses) + template("t", req("gpu", first("gpu.nvidia.com", "nic.example.com"))), rules.Options{}, "high"},
		{"alternative without a class", pod("", uses) + template("t", req("gpu", "firstAvailable: [{name: sa, deviceClassName: gpu.nvidia.com}, {name: sb}]")), rules.Options{}, "high"},
		{"subrequest named", pod("", only("gpu/sa")) + template("t", req("gpu", first("gpu.nvidia.com", "mig.nvidia.com"))), rules.Options{}, "high"},
		{"GPU and NIC in one claim", pod("", uses) + both, rules.Options{}, ""},
		{"container takes the GPU request", pod("", only("gpu")) + both, rules.Options{}, ""},
		{"container takes the NIC request", pod("", only("nic")) + both, rules.Options{}, "high"},
		{"template missing", pod("", uses), rules.Options{}, "high"},
		{"claim of another namespace", pod("", uses) + strings.Replace(gpuT, "tenant-a", "tenant-b", 1), rules.Options{}, "high"},
		{"unknown class", pod("", uses) + template("t", req("gpu", "exactly: {deviceClassName: big}")), rules.Options{}, "high"},
		{"unread class named like the driver", pod("", uses) + template("t", req("gpu", "exactly: {deviceClassName: x.gpu.nvidia.com}")), rules.Options{}, "high"},
		{"collected class of the driver", pod("", uses) + template("t", req("gpu", "exactly: {deviceClassName: big}")) + custom("device.driver == 'gpu.nvidia.com'"), rules.Options{}, ""},
		{"two objects with one name", pod("", uses) + nicT + gpuT, rules.Options{}, "high"},
		{"claim not used by the container", pod("", none) + gpuT, rules.Options{}, "high"},
		{"two containers, one claim", pod("", uses, none) + gpuT, rules.Options{}, "low"},
		{"two containers, one limit", pod("", limit, none) + gpuT, rules.Options{}, "low"},
		{"two containers, both claim", pod("", uses, uses) + gpuT, rules.Options{}, ""},
		{"live pod, claim made from the template", pod(made, uses) + claim("a-g", req("gpu", gpu)) + nicT, live, ""},
		{"live pod, template replaced", pod(made, uses) + claim("a-g", req("nic", nic)) + gpuT, live, "high"},
		{"live pod, made claim not read", pod(made, uses) + gpuT, live, "high"},
		{"file, status says nothing", pod(made, uses) + gpuT, rules.Options{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, "GPW-047", tt.manifest+nvidiaRC, tt.o)
			switch {
			case tt.want == "" && len(got) != 0:
				t.Fatalf("want no finding, got %+v", got)
			case tt.want != "" && (len(got) != 1 || got[0].Severity != tt.want):
				t.Fatalf("want one %s finding, got %+v", tt.want, got)
			}
		})
	}
}

// The same claim excuses NVIDIA_VISIBLE_DEVICES for GPW-009, or it does not.
func TestClaimedGPUForGPW009(t *testing.T) {
	const classes = "apiVersion: resource.k8s.io/v1\nkind: ResourceClaimTemplate\nmetadata: {name: t, namespace: tenant-a}\n" +
		"spec: {spec: {devices: {requests: [REQUESTS]}}}\n---\n"
	pod := func(uses, requests string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n" +
			"  resourceClaims: [{name: g, resourceClaimTemplateName: t}]\n" +
			"  containers: [{name: c, image: x, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {claims: [" + uses + "]}}]\n---\n" +
			strings.Replace(classes, "REQUESTS", requests, 1)
	}
	const (
		both  = "{name: gpu, exactly: {deviceClassName: gpu.nvidia.com}}, {name: nic, exactly: {deviceClassName: nic.example.com}}"
		mixed = "{name: dev, firstAvailable: [{name: a, deviceClassName: gpu.nvidia.com}, {name: b, deviceClassName: nic.example.com}]}"
		gpus  = "{name: dev, firstAvailable: [{name: a, deviceClassName: gpu.nvidia.com}, {name: b, deviceClassName: mig.nvidia.com}]}"
		amd   = "{name: gpu, exactly: {deviceClassName: gpu.amd.com}}"
	)
	for _, tt := range []struct {
		name, manifest string
		o              rules.Options
		want           int
	}{
		{"the GPU request", pod("{name: g, request: gpu}", both), rules.Options{}, 0},
		{"every alternative a GPU", pod("{name: g}", gpus), rules.Options{}, 0},
		{"takes only the NIC request", pod("{name: g, request: nic}", both), rules.Options{}, 1},
		{"GPU or NIC", pod("{name: g}", mixed), rules.Options{}, 1},
		{"another vendor's driver from the config", pod("{name: g}", amd), rules.Options{GPUDrivers: []string{"gpu.amd.com"}}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := run(t, "GPW-009", tt.manifest, tt.o); len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
		})
	}
}

// Claim kinds that could not be read leave GPW-047 and GPW-009 in the same state.
func TestClaimKindsSkipBothRulesAlike(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"", "DeviceClass", "ResourceClaim", "ResourceClaimTemplate", "ResourceSlice"} {
		said := map[string]string{}
		for _, s := range rules.Skips(rs, rules.Options{FromCluster: true, NotCollected: map[string]bool{kind: true}}) {
			said[s.RuleID] += s.Reason
		}
		want := ""
		if kind != "" {
			want = rules.SkipNotCollected
		}
		if said["GPW-009"] != want || said["GPW-047"] != want {
			t.Errorf("%q not read: GPW-009 %q, GPW-047 %q, want %q for both", kind, said["GPW-009"], said["GPW-047"], want)
		}
	}
}

// Claims that look like they give an NVIDIA GPU and may give none. Each leaves
// the finding in place, the ones with no finding show where the line is.
func TestClaimedGPUNeedsADevice(t *testing.T) {
	object := func(apiVersion, kind, name, rest string) string {
		return "apiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata: {name: " + name +
			", namespace: tenant-a}\n" + rest + "\n---\n"
	}
	template := func(request string) string {
		return object("resource.k8s.io/v1", "ResourceClaimTemplate", "t", "spec: {spec: {devices: {requests: [{name: gpu, "+request+"}]}}}")
	}
	claim := func(request, status string) string {
		return object("resource.k8s.io/v1", "ResourceClaim", "t", "spec: {devices: {requests: [{name: gpu, "+request+"}]}}\n"+status)
	}
	class := func(name string, expressions ...string) string {
		var selectors []string
		for _, e := range expressions {
			selectors = append(selectors, "{cel: {expression: "+strconv.Quote(e)+"}}")
		}
		return object("resource.k8s.io/v1", "DeviceClass", name, "spec: {selectors: ["+strings.Join(selectors, ", ")+"]}")
	}
	allocated := func(request, driver string) string {
		return "status: {allocation: {devices: {results: [{request: " + request + ", driver: " + driver + ", pool: p, device: d0}]}}}"
	}
	pod := func(entries string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  runtimeClassName: nvidia\n" +
			"  resourceClaims: [" + entries + "]\n  containers: [{name: c, image: x, resources: {claims: [{name: g}]}}]\n---\n"
	}
	var (
		byTemplate = pod("{name: g, resourceClaimTemplateName: t}")
		byClaim    = pod("{name: g, resourceClaimName: t}")
	)
	const (
		nvidia = "gpu.nvidia.com"
		plain  = "device.driver == 'gpu.nvidia.com'"
		gpuEx  = "exactly: {deviceClassName: gpu.nvidia.com}"
		all    = "exactly: {deviceClassName: gpu.nvidia.com, allocationMode: All}"
		big    = "exactly: {deviceClassName: big}"
		sub    = "firstAvailable: [{name: sa, deviceClassName: gpu.nvidia.com, allocationMode: All}]"
		driver = "device.driver == 'nic.example.com'"
		gpuTyp = plain + " && device.attributes['gpu.nvidia.com'].type == 'gpu'"
	)

	const note = "a claim status is only believed in a live scan"
	live := func(manifest string) string { return "live\n" + manifest }

	for _, tt := range []struct {
		name, manifest string
		finding        bool
	}{
		{"All", byTemplate + template(all), true},
		{"All, v1beta1", byTemplate + template("deviceClassName: gpu.nvidia.com, allocationMode: All"), true},
		{"All, firstAvailable", byTemplate + template(sub), true},
		{"All, nothing allocated", live(byClaim + claim(all, "status: {allocation: {devices: {}}}")), true},
		{"All, device of another driver", live(byClaim + claim(all, allocated("gpu", "nic.example.com"))), true},
		{"All, device of another request", live(byClaim + claim(all, allocated("nic", nvidia))), true},
		{"All, allocated", live(byClaim + claim(all, allocated("gpu", nvidia))), false},
		{"All, allocated in a file", byClaim + claim(all, allocated("gpu", nvidia)), true},
		{"All, subrequest allocated", live(byClaim + claim(sub, allocated("gpu/sa", nvidia))), false},
		{"count of two", byTemplate + template("exactly: {deviceClassName: gpu.nvidia.com, count: 2}"), false},
		{"count of zero", byTemplate + template("exactly: {deviceClassName: gpu.nvidia.com, count: 0}"), true},
		{"count that is no number", byTemplate + template("exactly: {deviceClassName: gpu.nvidia.com, count: many}"), true},
		{"unknown allocation mode", byTemplate + template("exactly: {deviceClassName: gpu.nvidia.com, allocationMode: Some}"), true},

		{"class of every other driver", byTemplate + template(big) + class("big", "device.driver != 'gpu.nvidia.com'"), true},
		{"class of either driver", byTemplate + template(big) + class("big", plain+" || "+driver), true},
		{"custom class that narrows the comparison", byTemplate + template(big) + class("big", gpuTyp), false},
		{"comparison last, brackets around an or", byTemplate + template(big) + class("big", "(1 == 1 || 2 == 2) && "+plain), false},
		{"or after the chain", byTemplate + template(big) + class("big", plain+" && 1 == 1 || "+driver), true},
		{"or before the chain", byTemplate + template(big) + class("big", driver+" || 1 == 1 && "+plain), true},
		{"or inside brackets", byTemplate + template(big) + class("big", "("+plain+" || "+driver+") && 1 == 1"), true},
		{"negated comparison", byTemplate + template(big) + class("big", "!("+plain+")"), true},
		{"conditional", byTemplate + template(big) + class("big", "1 == 2 ? "+plain+" && 1 == 1 : true"), true},
		{"comparison in a comment", byTemplate + template(big) + class("big", "true // && "+plain), true},
		{"comparison in a string", byTemplate + template(big) + class("big", `"x && `+plain+` && y" != ""`), true},
		{"escaped quote", byTemplate + template(big) + class("big", `"\" && `+plain+` && \"" != ""`), true},
		{"comparison in double quotes", byTemplate + template(big) + class("big", `device.driver == "gpu.nvidia.com"`), false},
		{"two classes, the other first", byTemplate + template(big) + class("big", driver) + class("big", plain), true},
		{"two classes, the other last", byTemplate + template(big) + class("big", plain) + class("big", driver), true},
		{"known name, another driver", byTemplate + template(gpuEx) + class(nvidia, driver), true},
		{"known name, no selector", byTemplate + template(gpuEx) + class(nvidia), true},
		{"driver and type in two selectors", byTemplate + template(big) + class("big", plain, "device.attributes['gpu.nvidia.com'].type == 'gpu'"), false},
		{"driver in the second selector", byTemplate + template(big) + class("big", "1 == 1", plain), false},
		{"no selector names the driver", byTemplate + template(big) + class("big", "1 == 1", driver), true},
		{"known name, as the chart ships it", byTemplate + template(gpuEx) + class(nvidia, gpuTyp), false},

		{"template of another API", byTemplate + strings.Replace(template(gpuEx), "resource.k8s.io/v1", "example.com/v1", 1), true},
		{"class of another API", byTemplate + template(big) + strings.Replace(class("big", plain), "resource.k8s.io/v1", "example.com/v1", 1), true},
		{"two pod entries with one name", pod("{name: g, resourceClaimTemplateName: t}, {name: g, resourceClaimTemplateName: none}") + template(gpuEx), true},
		{"alternative that is no object", byTemplate + template("firstAvailable: [{name: sa, deviceClassName: gpu.nvidia.com}, nic]"), true},
		{"request that is no object", byTemplate + strings.Replace(template(gpuEx), "requests: [", "requests: [nic, ", 1), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			manifest, isLive := strings.CutPrefix(tt.manifest, "live\n")
			got := run(t, "GPW-047", manifest+nvidiaRC, rules.Options{FromCluster: isLive})
			if (len(got) == 1) != tt.finding || len(got) > 1 {
				t.Fatalf("want finding %v, got %+v", tt.finding, got)
			}
			if tt.name == "All, allocated in a file" && !strings.Contains(got[0].Message, note) {
				t.Fatalf("the finding does not say why: %s", got[0].Message)
			}
		})
	}
}

// GPW-009 believes a claim status in a live scan only, and saying why does not
// change the fingerprint.
func TestClaimStatusInAFileForGPW009(t *testing.T) {
	const manifest = "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n" +
		"  resourceClaims: [{name: g, resourceClaimName: t}]\n" +
		"  containers: [{name: c, image: x, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {claims: [{name: g}]}}]\n---\n" +
		"apiVersion: resource.k8s.io/v1\nkind: ResourceClaim\nmetadata: {name: t, namespace: tenant-a}\n" +
		"spec: {devices: {requests: [{name: gpu, exactly: {deviceClassName: gpu.nvidia.com, allocationMode: All}}]}}\n"
	const status = "status: {allocation: {devices: {results: [{request: gpu, driver: gpu.nvidia.com, pool: p, device: d0}]}}}\n"

	if got := run(t, "GPW-009", manifest+status, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Fatalf("live: %+v", got)
	}
	faked, without := run(t, "GPW-009", manifest+status, rules.Options{}), run(t, "GPW-009", manifest, rules.Options{})
	if len(faked) != 1 || len(without) != 1 {
		t.Fatalf("file: %+v and %+v", faked, without)
	}
	if !strings.Contains(faked[0].Message, "only believed in a live scan") || faked[0].Key != without[0].Message {
		t.Fatalf("want the reason, under the key of the message without it: %+v and %+v", faked[0], without[0])
	}
}
