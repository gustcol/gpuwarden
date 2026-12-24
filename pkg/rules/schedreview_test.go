// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// ---- GPW-063: inline CSI and flexVolume ----

func TestInlineDriverVolumeFires(t *testing.T) {
	csi := func(d string) string { return vol("tenant-a", "{name: v, csi: {driver: "+d+"}}") }
	flex := func(d string) string { return vol("tenant-a", "{name: v, flexVolume: {driver: "+d+"}}") }
	checkFires(t, "GPW-063", map[string]wantFinding{
		"NFS CSI":   {csi("nfs.csi.k8s.io"), "high", "nfs.csi.k8s.io"},
		"SMB CSI":   {csi("smb.csi.k8s.io"), "medium", "smb.csi.k8s.io"},
		"Azure":     {csi("file.csi.azure.com"), "medium", "file.csi.azure.com"},
		"Blob":      {csi("blob.csi.azure.com"), "medium", "blob.csi.azure.com"},
		"GCS FUSE":  {csi("gcsfuse.csi.storage.gke.io"), "medium", "gcsfuse.csi.storage.gke.io"},
		"flex cifs": {flex("fstab/cifs"), "medium", "fstab/cifs"},
		"flex smb":  {flex("microsoft.com/smb"), "medium", "microsoft.com/smb"},
	})
}

func TestUnknownVolumeDriverIsNotJudged(t *testing.T) {
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	manifest := vol("tenant-a", "{name: v, csi: {driver: example.csi}}, {name: w, flexVolume: {driver: example/fs}}") +
		gpod("tenant-b", "q", "", "", ", volumes: [{name: v, csi: {driver: example.csi}}]") +
		vol("kube-system", "{name: v, csi: {driver: hidden.csi}}")
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	if got := run(t, "GPW-063", manifest, rules.Options{}); len(got) != 0 {
		t.Errorf("findings for unknown drivers: %+v", got)
	}
	var notes []string
	for _, s := range rules.VolumeNotes(all, res, rules.Options{}) {
		if s.RuleID != "GPW-063" || s.Reason != rules.SkipNotJudged || !s.Partial {
			t.Errorf("bad note %+v", s)
		}
		notes = append(notes, s.Detail)
	}
	got := strings.Join(notes, "\n")
	if len(notes) != 2 || !strings.Contains(got, "CSI driver example.csi not judged (tenant-a/Pod/p, tenant-b/Pod/q)") ||
		!strings.Contains(got, "flexVolume driver example/fs not judged") || strings.Contains(got, "hidden.csi") {
		t.Errorf("notes: %q", got)
	}
}

// ---- GPW-056: a tenant cannot drive a cluster wide scheduler finding ----

func TestSchedulerImageScope(t *testing.T) {
	const image = "quay.io/argoproj/workflow-controller:v3.7.14"
	found, _ := versions(t, workload("Deployment", "tenant-a", "d", image), rules.Options{})
	if len(found) != 1 || found[0].ClusterWide || found[0].AffectedNamespace != "tenant-a" || found[0].Severity == "critical" ||
		!strings.Contains(found[0].Message, "--platform-namespaces") {
		t.Errorf("tenant namespace: %+v", found)
	}
	for name, c := range map[string]struct {
		ns   string
		opts rules.Options
	}{
		"system":   {"kube-system", rules.Options{}},
		"declared": {"argo", rules.Options{PlatformNamespaces: []string{"argo"}}},
	} {
		found, _ := versions(t, workload("Deployment", c.ns, "d", image), c.opts)
		if len(found) != 1 || !found[0].ClusterWide || found[0].AffectedNamespace != "" {
			t.Errorf("%s: %+v", name, found)
		}
	}
	// The same version in both places stays two findings.
	found, _ = versions(t, workload("Deployment", "kube-system", "d", image)+workload("Deployment", "tenant-a", "d", image), rules.Options{})
	wide := 0
	for _, f := range found {
		if f.ClusterWide {
			wide++
			if strings.Contains(f.Message, "tenant-a") {
				t.Errorf("merged: %+v", f)
			}
		}
	}
	if len(found) != 2 || wide != 1 {
		t.Errorf("both: %+v", found)
	}
}

// ---- GPW-064: quotes inside a shell line ----

func TestShellQuotedOptions(t *testing.T) {
	line := func(s string) string {
		return srv("tenant-a", ", command: [sh, -c, "+yamlQuote(s)+"]")
	}
	lora := envs(`{name: VLLM_ALLOW_RUNTIME_LORA_UPDATING, value: "1"}`)
	fires := map[string]wantFinding{}
	quiet := map[string]string{
		"commented out": line("# don't use tritonserver --model-control-mode=explicit\nsleep 1"),
	}
	for _, q := range []string{`'`, `"`} {
		w := func(s string) string { return q + s + q }
		on := "tritonserver --model-control-mode=" + w("explicit")
		restrict := " --http-restricted-api=" + w("model-repository:k=v") + " --grpc-restricted-protocol=" + w("model-repository:k=v")
		fires["mode "+q] = wantFinding{line(on), "medium", "HTTP and gRPC"}
		fires["separate word "+q] = wantFinding{line("tritonserver --model-control-mode " + w("explicit")), "medium", "HTTP and gRPC"}
		fires["quoted option "+q] = wantFinding{line(w("tritonserver") + " " + w("--model-control-mode=explicit")), "medium", "HTTP and gRPC"}
		fires["http off "+q] = wantFinding{line(on + " --allow-http=" + w("false")), "medium", "on gRPC"}
		fires["grpc off "+q] = wantFinding{line(on + " --allow-grpc=" + w("0")), "medium", "on HTTP"}
		fires["http restricted "+q] = wantFinding{line(on + " --http-restricted-api=" + w("model-repository:k=v")), "medium", "on gRPC"}
		fires["grpc restricted "+q] = wantFinding{line(on + " --grpc-restricted-protocol=" + w("model-repository:k=v")), "medium", "on HTTP"}
		fires["continued line "+q] = wantFinding{line("tritonserver \\\n  --model-control-mode=" + w("explicit") + ";"), "medium", "HTTP and gRPC"}
		fires["lora "+q] = wantFinding{srv("tenant-a", ", command: [sh, -c, "+yamlQuote("vllm serve m "+w("--enable-lora"))+"]"+lora), "medium", "LoRA"}
		quiet["both restricted "+q] = line(on + restrict)
		quiet["both off "+q] = line(on + " --allow-http=" + w("false") + " --allow-grpc=" + w("false"))
	}
	checkFires(t, "GPW-064", fires)
	checkQuiet(t, "GPW-064", quiet)
}

// yamlQuote writes s as a double quoted YAML scalar.
func yamlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// nest wraps script in one more shell, quoting it the way a shell expects.
func nest(prefix, script string) string {
	return prefix + " '" + strings.ReplaceAll(script, "'", `'\''`) + "'"
}

const tritonLine = `tritonserver --model-control-mode="explicit"`

func shellPod(script string) string {
	return srv("tenant-a", ", command: [sh, -c, "+yamlQuote(script)+"]")
}

func TestNestedShellCommandIsRead(t *testing.T) {
	cases := map[string]wantFinding{}
	for name, script := range map[string]string{
		"bash -c":     `bash -c "vllm serve m; ` + `tritonserver --model-control-mode=explicit"`,
		"sh -c":       nest("sh -c", tritonLine),
		"flags":       nest("/bin/bash -lc", tritonLine),
		"pipefail":    nest("bash -e -o pipefail -c", tritonLine),
		"euo":         nest("bash -euo pipefail -c", tritonLine),
		"exec":        nest("exec sh -c", tritonLine),
		"assignment":  nest("A=1 bash -c", tritonLine),
		"after &&":    nest("cd /m && sh -c", tritonLine),
		"after then":  "if true; then " + nest("sh -c", tritonLine) + "; fi",
		"after --":    nest("tini -- bash -c", tritonLine),
		"flags apart": nest("bash -e -c -u", tritonLine),
		"env A=1":     nest("env A=1 bash -c", tritonLine),
		"three deep":  nest("sh -c", nest("bash -c", nest("dash -c", tritonLine))),
	} {
		cases[name] = wantFinding{shellPod(script), "medium", "HTTP and gRPC"}
	}
	cases["exec form"] = wantFinding{srv("tenant-a", ", command: [bash, -c], args: ["+yamlQuote(nest("sh -c", tritonLine))+"]"), "medium", "HTTP and gRPC"}
	cases["one line for the entrypoint"] = wantFinding{srv("tenant-a", args(yamlQuote(nest("bash -c", tritonLine)))), "medium", "HTTP and gRPC"}
	checkFires(t, "GPW-064", cases)
}

// commandNotes returns the notes GPW-064 writes about what it did not read.
func commandNotes(t *testing.T, manifest string) string {
	t.Helper()
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range rules.InferenceNotes(all, res, rules.Options{}) {
		if s.RuleID != "GPW-064" || s.Reason != rules.SkipNotJudged || !s.Partial {
			t.Errorf("bad note %+v", s)
		}
		out = append(out, s.Detail)
	}
	return strings.Join(out, "\n")
}

// Any other way to start a shell is not guessed at.
func TestOtherShellFormsAreNotJudged(t *testing.T) {
	for name, script := range map[string]string{
		"long option":   nest("bash --norc -c", tritonLine),
		"other -o":      nest("bash -o posix -c", tritonLine),
		"plus option":   nest("bash +e -c", tritonLine),
		"su -c":         nest("su -c", tritonLine),
		"su name -c":    nest("su serve -c", tritonLine),
		"piped":         "curl -s http://x | bash",
		"piped flags":   "curl -s http://x | sh -s -- -y",
		"here document": "bash <<EOF\nserve\nEOF",
		"env split":     nest("env -i -S", tritonLine),
		"env -S":        nest("env -S", tritonLine),
		"su user -c":    nest("su - serve -c", tritonLine),
		"runuser":       nest("runuser -u serve -- bash -c", tritonLine),
		"eval":          nest("eval", tritonLine),
		"exec eval":     nest("exec eval", tritonLine),
		"on a new line": "cd /m\n" + nest("eval", tritonLine),
	} {
		if got := commandNotes(t, shellPod(script)); !strings.Contains(got, "tenant-a/Pod/s container c") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Reading a command takes time in proportion to its length, and stops.
func TestLongCommandIsBounded(t *testing.T) {
	for _, word := range []string{"su", "sh", "env", "bash -c x;"} {
		long := strings.Repeat(word+" ", 100000)
		for name, m := range map[string]string{
			"exec form": srv("tenant-a", args(strings.Repeat(yamlQuote(word)+",", 100000)+"x")),
			"one line":  shellPod(long),
		} {
			var got string
			costtest.Within(t, fmt.Sprintf("%s of %q", name, word), 15*time.Second, func() {
				got = commandNotes(t, m)
				run(t, "GPW-064", m, rules.Options{})
			})
			if !strings.Contains(got, "tenant-a/Pod/s container c") {
				t.Errorf("%s of %q: %q", name, word, got)
			}
		}
	}
}

// Only the argument of -c is read again: other quoted values stay one word.
func TestQuotedValuesAreNotReadAgain(t *testing.T) {
	cases := map[string]string{}
	for name, script := range map[string]string{
		"echo":        `echo 'tritonserver --model-control-mode=explicit'`,
		"description": `serve --description "run tritonserver --model-control-mode=explicit"`,
		"not a shell": nest("python -c", tritonLine),
		"fish":        nest("fish -c", tritonLine),
		"flock":       nest("flock /tmp/l -c", tritonLine),
		"trap":        nest("trap", tritonLine) + " EXIT",
		"script file": nest("bash start.sh -c", tritonLine),
		"echoed line": nest("sh -c", "echo "+`"`+"sh -c 'tritonserver --model-control-mode=explicit'"+`"`),
	} {
		cases[name] = shellPod(script)
	}
	checkQuiet(t, "GPW-064", cases)
}

func TestUnreadCommandIsNotJudged(t *testing.T) {
	notes := func(manifest string) string { return commandNotes(t, manifest) }
	deep := nest("sh -c", nest("sh -c", nest("sh -c", nest("sh -c", tritonLine))))
	for name, script := range map[string]string{
		"too deep":          deep,
		"open quote":        `tritonserver --model-control-mode="explicit`,
		"open quote inside": nest("bash -c", `vllm serve "m`),
	} {
		if got := notes(shellPod(script)); !strings.Contains(got, "tenant-a/Pod/s container c") {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, m := range map[string]string{
		"readable":           shellPod(nest("bash -c", tritonLine)),
		"bare shell":         srv("tenant-a", ", command: [bash]"),
		"bare shell, args":   srv("tenant-a", args("bash")),
		"login":              shellPod("su - serve; su -l serve"),
		"script with flags":  shellPod("bash -e /scripts/start.sh"),
		"script after --":    shellPod("bash -- /scripts/start.sh"),
		"plain env":          shellPod("env; env A=1 ./serve"),
		"shell not started":  shellPod("command -v bash; echo $(which sh)"),
		"path in a variable": shellPod("SHELL=/bin/bash ./serve -x"),
		"eval as a value":    srv("tenant-a", args("--mode, eval")),
		"script file":        shellPod("bash /scripts/start.sh"),
		"script file, args":  srv("tenant-a", args("bash, /clean-logs")),
		"end of options":     srv("tenant-a", ", command: [/bin/bash, -c, --], args: ['mount | grep x || mount -t bpf bpf /sys/fs/bpf']"),
		"env as a value":     srv("tenant-a", args("--profile, env, su")),
		"quote in a value":   srv("tenant-a", args(`"--chat-template", "it's"`)),
		"quote in comment":   shellPod("# don't\nsleep 1"),
		"platform namespace": gpod("kube-system", "s", "", ", command: [sh, -c, "+yamlQuote(deep)+"]", ""),
	} {
		if got := notes(m); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// ---- GPW-064: the rest of the second review ----

func TestTritonOptionSpellings(t *testing.T) {
	const on = "--model-control-mode=explicit"
	flags := func(f ...string) string { return srv("tenant-a", triton+args(`"`+strings.Join(f, `", "`)+`"`)) }
	fires := map[string]wantFinding{
		"mode in capitals": {flags("--model-control-mode=Explicit"), "medium", "HTTP and gRPC"},
		"short mode":       {flags("--model-cont=explicit"), "medium", "HTTP and gRPC"},
		"ambiguous name":   {flags(on, "--allow=false"), "medium", "HTTP and gRPC"},
	}
	for _, off := range []string{"off", "OFF", "False", "0"} {
		fires["http "+off] = wantFinding{flags(on, "--allow-http="+off), "medium", "on gRPC"}
		fires["short grpc "+off] = wantFinding{flags(on, "--allow-gr="+off), "medium", "on HTTP"}
	}
	fires["short restrictions"] = wantFinding{flags(on, "--http-r=model-repository:k=v"), "medium", "on gRPC"}
	checkFires(t, "GPW-064", fires)
	checkQuiet(t, "GPW-064", map[string]string{
		"both short": flags(on, "--allow-h=off", "--grpc-re", "model-repository:k=v"),
	})
}

func TestDynamoAdminHostFromTheNetwork(t *testing.T) {
	const on = `{name: DYN_ENABLE_FRONTEND_ADMIN_API, value: "1"}, `
	ref := func(name, path string) string {
		return "{name: " + name + ", valueFrom: {fieldRef: {fieldPath: " + path + "}}}"
	}
	checkFires(t, "GPW-064", map[string]wantFinding{
		"pod IP":             {srv("tenant-a", envs(on+ref("DYN_FRONTEND_ADMIN_HOST", "status.podIP"))), "medium", "status.podIP"},
		"host IP":            {srv("tenant-a", envs(on+ref("DYN_FRONTEND_ADMIN_HOST", "status.hostIP"))), "medium", "status.hostIP"},
		"through a variable": {srv("tenant-a", envs(ref("IP", "status.podIP")+", "+on+`{name: DYN_FRONTEND_ADMIN_HOST, value: "$(IP)"}`)), "medium", "status.podIP"},
	})
	for name, host := range map[string]string{
		"config map":       "{name: DYN_FRONTEND_ADMIN_HOST, valueFrom: {configMapKeyRef: {name: a, key: b}}}",
		"unknown variable": `{name: DYN_FRONTEND_ADMIN_HOST, value: "$(ELSEWHERE)"}`,
	} {
		m := srv("tenant-a", envs(on+host))
		if got := commandNotes(t, m); !strings.Contains(got, "DYN_FRONTEND_ADMIN_HOST") {
			t.Errorf("%s: %q", name, got)
		}
		checkQuiet(t, "GPW-064", map[string]string{name: m})
	}
}

// ---- GPW-062: limits the pod writes for itself ----

func TestVGPULimitVariables(t *testing.T) {
	v := func(name, value string) string { return `{name: ` + name + `, value: "` + value + `"}` }
	pod := func(res, env string) string { return gpod("tenant-a", "p", "", limits(res)+envs(env), "") }
	checkFires(t, "GPW-062", map[string]wantFinding{
		"memory of device 0":       {pod(hamiMem, v("CUDA_DEVICE_MEMORY_LIMIT_0", "0")), "high", "CUDA_DEVICE_MEMORY_LIMIT_0"},
		"core limit":               {pod(hamiCore, v("CUDA_DEVICE_SM_LIMIT", "0")), "high", "limitDelivery: env"},
		"Volcano":                  {pod(vcMem, v("CUDA_DEVICE_MEMORY_LIMIT_1", "0")), "high", "CUDA_DEVICE_MEMORY_LIMIT_1"},
		"from a reference":         {pod(hamiMem, "{name: CUDA_DEVICE_MEMORY_LIMIT_0, valueFrom: {configMapKeyRef: {name: a, key: b}}}"), "high", "CUDA_DEVICE_MEMORY_LIMIT_0"},
		"not indexed memory":       {pod(hamiMem, v("CUDA_DEVICE_MEMORY_LIMIT", "0")), "medium", "CUDA_DEVICE_MEMORY_LIMIT"},
		"indexed core":             {pod(hamiCore, v("CUDA_DEVICE_SM_LIMIT_0", "100")), "high", "CUDA_DEVICE_SM_LIMIT_0"},
		"overrideEnv mounted over": {gpod("tenant-a", "p", "", limits(hamiMem)+", volumeMounts: [{name: v, mountPath: overrideEnv}]", ""), "high", "not tried on a node"},
		"env delivery": {gpod("tenant-a", "p", ", annotations: {hami.io/limit-delivery: env}", limits(hamiMem)+envs(v("CUDA_DEVICE_MEMORY_LIMIT_0", "0")), ""),
			"high", "hami.io/limit-delivery"},
		"preload mounted over": {gpod("tenant-a", "p", "", limits(hamiMem)+", volumeMounts: [{name: v, mountPath: /etc/ld.so.preload}]", ""), "high", "/etc/ld.so.preload"},
	})
	checkQuiet(t, "GPW-062", map[string]string{
		"other variable":      pod(hamiMem, v("CUDA_DEVICE_MEMORY_SHARED_CACHE", "/tmp/x")),
		"no vGPU":             pod("cpu: 1", v("CUDA_DEVICE_MEMORY_LIMIT_0", "0")),
		"Volcano overrideEnv": gpod("tenant-a", "p", "", limits(vcMem)+", volumeMounts: [{name: v, mountPath: /overrideEnv}]", ""),
		"other mount":         gpod("tenant-a", "p", "", limits(hamiMem)+", volumeMounts: [{name: v, mountPath: /etc/app}]", ""),
		"Disable is not read": pod(hamiCore, v("GPU_CORE_UTILIZATION_POLICY", "Disable")),
	})
}

// HAMi 2.11 writes the unindexed core limit to /overrideEnv, not the indexed
// one, so it replaces nothing of the latter.
func TestVGPUIndexedCoreLimitIsNotReplaced(t *testing.T) {
	found := run(t, "GPW-062", gpod("tenant-a", "p", "", limits(hamiCore)+envs(`{name: CUDA_DEVICE_SM_LIMIT_0, value: "100"}`), ""), rules.Options{})
	if len(found) != 1 || strings.Contains(found[0].Message, "2.11") {
		t.Errorf("%+v", found)
	}
}

// ---- GPW-065: KAI ----

func TestKAIContainerAndNvFractions(t *testing.T) {
	two := func(ns, ann string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: " + ns + ", annotations: {" + ann + "}}\n" +
			"spec: {schedulerName: kai-scheduler, containers: [{name: first}, {name: worker}]}\n---\n"
	}
	for name, c := range map[string]struct{ ann, say string }{
		"named container":   {`gpu-fraction: "0.5", gpu-fraction-container-name: worker`, "container worker"},
		"NvFractions":       {`nvidia.com/container.worker.gpu-memory.request: 4096Mi`, "container worker"},
		"NvFractions limit": {`nvidia.com/container.worker.gpu-memory.limit: 8Gi`, "NvFractions"},
	} {
		got := run(t, "GPW-065", two("tenant-a", c.ann)+two("tenant-b", c.ann), rules.Options{})
		if len(got) != 2 || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	const zero = `nvidia.com/container.worker.gpu-memory.request: "0"`
	checkQuiet(t, "GPW-065", map[string]string{"zero": two("tenant-a", zero) + two("tenant-b", zero)})
}

// ---- GPW-063: drivers that stay on the node ----

func TestKnownLocalDriversAreQuiet(t *testing.T) {
	m := vol("tenant-a", "{name: v, csi: {driver: csi.cert-manager.io}}, {name: w, csi: {driver: secrets-store.csi.k8s.io}}")
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(m))
	if err != nil {
		t.Fatal(err)
	}
	if notes := rules.VolumeNotes(all, res, rules.Options{}); len(notes) != 0 {
		t.Errorf("notes: %+v", notes)
	}
	checkQuiet(t, "GPW-063", map[string]string{"local": m})
}

// ---- GPW-056 ----

func TestYuniKornSeverityIsTheSources(t *testing.T) {
	found, _ := versions(t, workload("Deployment", "yk", "d", "apache/yunikorn:scheduler-1.9.0"), rules.Options{PlatformNamespaces: []string{"yk"}})
	if len(found) != 1 || found[0].Severity != "medium" {
		t.Errorf("%+v", found)
	}
}

// ---- GPW-064: launchers and subshells ----

func TestShellBehindALauncherIsRead(t *testing.T) {
	cases := map[string]wantFinding{}
	for _, launcher := range []string{"timeout 60", "nice -n 5", "ionice -c 2", "setsid", "stdbuf -oL", "sudo", "gosu serve",
		"su-exec serve", "/usr/bin/tini --", "dumb-init", "xargs -0", "chroot /mnt", "exec timeout 60"} {
		cases["script, "+launcher] = wantFinding{shellPod(nest(launcher+" bash -c", tritonLine)), "medium", "HTTP and gRPC"}
		var exec []string
		for _, w := range append(strings.Fields(launcher), "bash", "-c", tritonLine) {
			exec = append(exec, yamlQuote(w))
		}
		cases["exec form, "+launcher] = wantFinding{srv("tenant-a", ", command: ["+strings.Join(exec, ", ")+"]"), "medium", "HTTP and gRPC"}
	}
	for name, script := range map[string]string{
		"subshell":     "(" + nest("sh -c", tritonLine) + ")",
		"substitution": "echo $(" + nest("bash -c", tritonLine) + ")",
		"assigned":     "X=$(" + nest("bash -c", tritonLine) + ")",
		"backticks":    "echo `" + nest("bash -c", tritonLine) + "`",
	} {
		cases[name] = wantFinding{shellPod(script), "medium", "HTTP and gRPC"}
	}
	checkFires(t, "GPW-064", cases)
}

func TestShellAnywhereInTheContainerCommand(t *testing.T) {
	for name, argv := range map[string]string{
		"shell and option": `--shell, sh, --port, "1"`,
		"long option":      `timeout, "60", bash, --norc, -c, x`,
		"su with a user":   `sudo, su, serve, -c, x`,
		"runuser":          `wrapper, runuser, -u, serve, -c, x`,
		"unknown launcher": `my-init, bash, -e, -o, posix, -c, x`,
	} {
		if got := commandNotes(t, srv("tenant-a", ", command: ["+argv+"]")); !strings.Contains(got, "container c") {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, m := range map[string]string{
		"words as values":        srv("tenant-a", args("--profile, env, su, eval")),
		"a sentence":             srv("tenant-a", args(`--description, "run bash --norc -c x"`)),
		"launcher without shell": shellPod("sudo -u serve ./start.sh -c x"),
		"subshell without shell": shellPod("(cd /m && ./serve -c x)"),
	} {
		if got := commandNotes(t, m); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// ---- GPW-065: a container name that is not in the pod ----

func TestKAIContainerNameMustExist(t *testing.T) {
	two := func(ns, ann string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: " + ns + ", annotations: {" + ann + "}}\n" +
			"spec: {schedulerName: kai-scheduler, containers: [{name: first}, {name: worker}]}\n---\n"
	}
	for name, c := range map[string]struct{ ann, say string }{
		"empty name in a key":   {`nvidia.com/container..gpu-memory.request: 4Gi`, "container first"},
		"made up name in a key": {`nvidia.com/container.nope.gpu-memory.request: 4Gi`, "container first"},
		"empty annotation":      {`gpu-fraction: "0.5", gpu-fraction-container-name: ""`, "container first"},
		"made up annotation":    {`gpu-fraction: "0.5", gpu-fraction-container-name: nope`, "container first"},
		"next source":           {`nvidia.com/container.nope.gpu-memory.request: 4Gi, gpu-fraction: "0.5", gpu-fraction-container-name: worker`, "container worker"},
	} {
		got := run(t, "GPW-065", two("tenant-a", c.ann)+two("tenant-b", c.ann), rules.Options{})
		if len(got) != 2 || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// ---- GPW-062: relative mount paths ----

func TestPreloadMountSpellings(t *testing.T) {
	cases := map[string]wantFinding{}
	for _, p := range []string{"etc/ld.so.preload", "./etc/ld.so.preload", "//etc/./ld.so.preload", "../etc/ld.so.preload"} {
		cases[p] = wantFinding{gpod("tenant-a", "p", "", limits(hamiMem)+", volumeMounts: [{name: v, mountPath: '"+p+"'}]", ""), "high", "/etc/ld.so.preload"}
	}
	checkFires(t, "GPW-062", cases)
}

// ---- GPW-064: the last three silent forms ----

func TestLastCommandFormsAreNotJudged(t *testing.T) {
	for name, script := range map[string]string{
		"env -C":            "env -C /m ./serve",
		"env --chdir":       "env --chdir=/m ./serve",
		"env --unset":       "env --unset=A ./serve",
		"env -S":            "env -S 'x y'",
		"env -iS":           "env -iS 'x y'",
		"env --split":       "env --split-string='x y'",
		"env other":         "env -0",
		"env after -u":      "env -i -u A B=1 -C /m ./serve",
		"bare after exec":   "cat s | exec bash",
		"bare after word":   "cat s | sudo bash",
		"bare assigned":     "cat s | A=1 sh",
		"redirect both":     "bash 2>&1",
		"redirect out":      nest("bash >/log -c", tritonLine),
		"here document":     "sudo bash 0<<EOF\nserve\nEOF",
		"redirect after -c": nest("bash -c 2>/log", tritonLine),
		"redirect after --": nest("bash -c -- >/log", tritonLine),
		"redirect file":     "bash </s.sh",
	} {
		if got := commandNotes(t, shellPod(script)); !strings.Contains(got, "tenant-a/Pod/s container c") {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, script := range map[string]string{
		"env plain":          "env",
		"env -i":             "env -i ./serve -C x",
		"env -u":             "env -u A -u B C=1 ./serve",
		"env assignment":     "env A=--chdir ./serve",
		"command -v":         "command -v bash >/dev/null 2>&1 || exit 1",
		"which":              "which bash",
		"type":               "type sh >/dev/null",
		"redirect in script": `bash -c 'echo ok > /tmp/x'`,
		"redirect after":     "bash /s.sh >/log 2>&1",
		"script then >":      "sh -c 'sleep 1' >/log",
	} {
		if got := commandNotes(t, shellPod(script)); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// ---- GPW-062: limit switches the scan cannot read ----

func notesOf(t *testing.T, id, manifest string) string {
	t.Helper()
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range rules.AllSkips(all, res, rules.Options{Platform: "kubernetes"}) {
		if s.RuleID == id && s.Reason == rules.SkipNotJudged {
			out = append(out, s.Detail)
		}
	}
	return strings.Join(out, "\n")
}

func TestVGPUSwitchesFromElsewhereAreNoted(t *testing.T) {
	pod := func(res, extra string) string { return gpod("tenant-a", "p", "", limits(res)+extra, "") }
	ref := func(name string) string {
		return envs("{name: " + name + ", valueFrom: {configMapKeyRef: {name: a, key: b}}}")
	}
	for name, m := range map[string]string{
		"envFrom ConfigMap":  pod(hamiMem, ", envFrom: [{configMapRef: {name: a}}]"),
		"envFrom Secret":     pod(vcMem, ", envFrom: [{secretRef: {name: a}}]"),
		"envFrom prefix":     pod(hamiMem, ", envFrom: [{prefix: CUDA_, configMapRef: {name: a}}]"),
		"disable by ref":     pod(hamiMem, ref("CUDA_DISABLE_CONTROL")),
		"core policy by ref": pod(hamiCore, ref("GPU_CORE_UTILIZATION_POLICY")),
		"expanded value":     pod(hamiMem, envs(`{name: CUDA_DISABLE_CONTROL, value: "$(X)"}`)),
	} {
		if got := notesOf(t, "GPW-062", m); !strings.Contains(got, "tenant-a/Pod/p container c") {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, m := range map[string]string{
		"other prefix":    pod(hamiMem, ", envFrom: [{prefix: APP_, configMapRef: {name: a}}]"),
		"no vGPU":         pod("cpu: 1", ", envFrom: [{configMapRef: {name: a}}]"),
		"other variable":  pod(hamiMem, ref("HF_TOKEN")),
		"platform":        gpod("kube-system", "p", "", limits(hamiMem)+", envFrom: [{configMapRef: {name: a}}]", ""),
		"nothing to read": pod(hamiMem, ""),
	} {
		if got := notesOf(t, "GPW-062", m); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// ---- GPW-064: VLLM_SERVER_DEV_MODE as Python's int reads it ----

func TestVLLMDevModeIsReadAsPythonDoes(t *testing.T) {
	pod := func(entry string) string { return srv("tenant-a", envs("{name: VLLM_SERVER_DEV_MODE"+entry+"}")) }
	value := func(v string) string { return pod(`, value: "` + v + `"`) }
	on := map[string]wantFinding{}
	for _, v := range []string{"1", " 1 ", "+1", "1_0", "-1", "007", `\t1\n`} {
		on[v] = wantFinding{value(v), "medium", "VLLM_SERVER_DEV_MODE"}
	}
	checkFires(t, "GPW-064", on)
	for _, v := range []string{"0", " 0 ", "0_0", "-0", "+0"} {
		if got := run(t, "GPW-064", value(v), rules.Options{}); len(got) != 0 {
			t.Errorf("%q: %+v", v, got)
		}
		if got := notesOf(t, "GPW-064", value(v)); got != "" {
			t.Errorf("%q: %q", v, got)
		}
	}
	for name, m := range map[string]string{
		"word": value("true"), "double underscore": value("1__0"), "leading underscore": value("_1"), "empty": value(""),
		"no value": pod(""), "reference": pod(", valueFrom: {configMapKeyRef: {name: a, key: b}}"), "expanded": value("$(X)"),
	} {
		if got := notesOf(t, "GPW-064", m); !strings.Contains(got, "VLLM_SERVER_DEV_MODE") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// vLLM has released versions with four numbers. Two of them in one namespace
// are two problems.
func TestFourPartVersionsAreNotMerged(t *testing.T) {
	found, _ := versions(t, workload("Deployment", "tenant-a", "one", "vllm/vllm-openai:v0.10.1.1")+
		workload("Deployment", "tenant-a", "two", "vllm/vllm-openai:v0.6.4.1"), rules.Options{})
	if len(found) != 2 {
		t.Fatalf("want a finding per version, got %+v", found)
	}
	text := found[0].Message + found[1].Message
	for _, want := range []string{"0.10.1.1", "0.6.4.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("%s is not named: %s", want, text)
		}
	}
}
