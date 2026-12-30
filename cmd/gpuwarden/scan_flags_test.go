// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Every flag of scan, against every source: it changes what the scan does, or
// the scan refuses it with exit 2. A new flag fails this test until it has a
// line in the table below.

// refusal is how scan words "this flag is not read here".
var refusal = regexp.MustCompile(`does not apply|do not apply|only works? with|needs --slurm-dir|needs --live|works with --dir only|goes with --dir|can't be combined|give exactly one|does not take|are about Kubernetes`)

func isKubernetesScanFlag(arg string) bool {
	return slices.Contains(kubernetesScanFlags, strings.TrimPrefix(arg, "--"))
}

// flagFolder holds everything a run of the test writes, so that two runs print
// the same paths.
type flagFolder struct{ t *testing.T }

var runTimes = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)|(?m)^.*(timestamp|duration|"time|_time).*$`)

// outcome is all a run shows: exit code, both streams and the files it wrote.
func (f flagFolder) outcome(out string, args []string) (string, int, string) {
	t := f.t
	if err := os.RemoveAll(out); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := capture(t, func() int { return scan(args) })
	// The live Slurm collector warns in no fixed order.
	lines := strings.Split(stderr, "\n")
	sort.Strings(lines)
	all := []string{"exit " + string(rune('0'+code)), stdout, strings.Join(lines, "\n")}
	err := filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		all = append(all, p, string(data))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return runTimes.ReplaceAllString(strings.Join(all, "\n"), "T"), code, stderr
}

const flagPrivilegedPod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"NS"},"spec":{"hostPID":true,"containers":[{"name":"c","image":"x","securityContext":{"privileged":true}}]}}`

// flagTools makes a kubectl and a scontrol the only programs on PATH. FAKE_PARTIAL leaves the
// pods and the findings out, and one input unread.
func flagTools(t *testing.T, slurmBad string) {
	t.Helper()
	pod := func(ns string) string { return strings.Replace(flagPrivilegedPod, "NS", ns, 1) }
	ns := func(name string) string {
		return `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"` + name + `","labels":{"tenant":"a","pod-security.kubernetes.io/enforce":"restricted"}}}`
	}
	kubectl := `#!/bin/sh
case "$*" in
*--raw=/version*) echo '{"gitVersion":"v1.33.1"}'; exit 0 ;;
*--raw=/apis/security.openshift.io*) echo 'Error from server (NotFound): the server could not find the requested resource' >&2; exit 1 ;;
esac
if [ -n "$FAKE_PARTIAL" ]; then
  case "$*" in "get networkpolicies"*) echo 'Error from server (Forbidden): forbidden' >&2; exit 1 ;; esac
  echo '{"kind":"List","items":[]}'; exit 0
fi
case "$*" in
"get securitycontextconstraints"*) echo 'error: the server doesn'"'"'t have a resource type' >&2; exit 1 ;;
"get namespaces "*) echo '{"kind":"List","items":[` + ns("team-a") + `,` + ns("team-b") + `,` + ns("kube-system") + `]}' ;;
"get pods "*) echo '{"kind":"List","items":[` + pod("team-a") + `,` + pod("kube-system") + `]}' ;;
*) echo '{"kind":"List","items":[]}' ;;
esac
`
	scontrol := `#!/bin/sh
if [ -n "$FAKE_PARTIAL" ]; then exit 1; fi
case "$2" in
config) /bin/cat '` + slurmBad + `/scontrol-show-config.txt' ;;
partition) /bin/cat '` + slurmBad + `/scontrol-show-partition.txt' ;;
node) /bin/cat '` + slurmBad + `/scontrol-show-node.txt' ;;
esac
`
	// One command of the three has to answer, or the scan is an error.
	scontrol = strings.Replace(scontrol, `then exit 1; fi`, `then [ "$2" = node ] && exit 0; exit 1; fi`, 1)
	bin := t.TempDir()
	for name, script := range map[string]string{"kubectl": kubectl, "scontrol": scontrol} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Nothing else: an oc or kubectl of this machine must not be asked.
	t.Setenv("PATH", bin)
}

func flagFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestEveryScanFlagIsReadOrRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	abs := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	fixtures := abs("../../test/fixtures")
	flagTools(t, fixtures+"/slurm/bad")

	manifests := flagFiles(t, map[string]string{
		"ns.json": `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"team-a","labels":{"tenant":"a"}}}`,
		"a.json":  strings.Replace(flagPrivilegedPod, "NS", "team-a", 1),
		"s.json":  strings.Replace(flagPrivilegedPod, "NS", "kube-system", 1),
	})
	unrendered := flagFiles(t, map[string]string{
		"ok.yaml": "apiVersion: v1\nkind: Namespace\nmetadata: {name: team-a, labels: {pod-security.kubernetes.io/enforce: restricted}}\n",
		"t.yaml":  "apiVersion: v1\nkind: Pod\nmetadata: {name: {{ .Values.name }}}\n",
	})
	nvlink := flagFiles(t, map[string]string{
		"tenants.yaml": "tenants:\n  a:\n    - location: \"1.1.1.1\"\n  b:\n    - location: \"1.1.1.2\"\n",
		"partitions.txt": "ID Name Num of GPUs Health Resiliency mode Multicast groups limit Partition type\n-- --\n" +
			"1 p 2 healthy adaptive_bandwidth 0 gpuuid_based\n",
		"partition-1.txt": "name p\nnum-gpus 2\n\nlocations\n====\n GPU Location UUID\n ---- ----\n 1.1.1.1 5\n 1.1.1.2 6\n",
	})
	// wheel may log in without a job: --ssh-admins wheel changes GPW-120.
	sshFolder := flagFiles(t, map[string]string{
		"sshd_config": "UsePAM yes\nPasswordAuthentication no\n",
		"pam.d/sshd":  "account required pam_access.so\nsession required pam_unix.so\n",
		"access.conf": "+:(wheel):ALL\n-:ALL:ALL\n",
	})

	type source struct {
		args, partial []string // partial: an incomplete scan with nothing to report
	}
	saved := func(name, dir string) source {
		return source{[]string{"--" + name, dir}, []string{"--" + name, t.TempDir()}}
	}
	sources := map[string]source{
		"dir":           {[]string{"--dir", manifests}, []string{"--dir", unrendered, "--fail-on", "critical"}},
		"live":          {[]string{"--live"}, []string{"--live"}},
		"slurm":         {[]string{"--slurm"}, []string{"--slurm"}},
		"slurm-dir":     saved("slurm-dir", fixtures+"/slurm/bad"),
		"fabric-dir":    saved("fabric-dir", fixtures+"/fabric/bad"),
		"ufm-dir":       saved("ufm-dir", fixtures+"/ufm/bad"),
		"nfs-dir":       saved("nfs-dir", fixtures+"/nfs/bad"),
		"lustre-dir":    saved("lustre-dir", fixtures+"/lustre/bad"),
		"nvlink-dir":    saved("nvlink-dir", nvlink),
		"libvirt-dir":   saved("libvirt-dir", fixtures+"/libvirt/bad"),
		"proxmox-dir":   saved("proxmox-dir", fixtures+"/proxmox/bad"),
		"bluefield-dir": saved("bluefield-dir", fixtures+"/bluefield/bad"),
	}
	every := []string{}
	for name := range sources {
		every = append(every, name)
	}
	sort.Strings(every)

	f := flagFolder{t}
	out := filepath.Join(t.TempDir(), "out")
	file := func(name string) string { return filepath.Join(out, name) }
	missing := filepath.Join(t.TempDir(), "missing") // read where the flag is read: an error
	kube := []string{"dir", "live"}

	type entry struct {
		value   []string // what follows the source; the flag itself comes first
		on      []string // the sources that read it; the others refuse it
		base    []string // given with and without the flag
		partial bool     // shows only on an incomplete scan
		source  string   // a folder of its own for this source
	}
	v := func(on []string, value ...string) entry { return entry{value: value, on: on} }
	with := func(e entry, base ...string) entry { e.base = base; return e }
	table := map[string]entry{
		// The sources: each goes with itself and with no other.
		"dir":           v([]string{"dir"}, "--dir", manifests),
		"live":          v([]string{"live"}, "--live"),
		"slurm":         v([]string{"slurm"}, "--slurm"),
		"slurm-dir":     v([]string{"slurm-dir"}, "--slurm-dir", fixtures+"/slurm/good"),
		"fabric-dir":    v([]string{"fabric-dir"}, "--fabric-dir", fixtures+"/fabric/good"),
		"ufm-dir":       v([]string{"ufm-dir"}, "--ufm-dir", fixtures+"/ufm/good"),
		"nfs-dir":       v([]string{"nfs-dir"}, "--nfs-dir", fixtures+"/nfs/good"),
		"lustre-dir":    v([]string{"lustre-dir"}, "--lustre-dir", fixtures+"/lustre/good"),
		"nvlink-dir":    v([]string{"nvlink-dir"}, "--nvlink-dir", missing),
		"libvirt-dir":   v([]string{"libvirt-dir"}, "--libvirt-dir", fixtures+"/libvirt/good"),
		"proxmox-dir":   v([]string{"proxmox-dir"}, "--proxmox-dir", fixtures+"/proxmox/good"),
		"bluefield-dir": v([]string{"bluefield-dir"}, "--bluefield-dir", fixtures+"/bluefield/good"),

		// Read by every scan.
		"rules":             v(every, "--rules", missing),
		"config":            v(every, "--config", missing),
		"json":              v(every, "--json", file("r.json")),
		"html":              v(every, "--html", file("r.html")),
		"fail-on":           v(every, "--fail-on", "bogus"),
		"ocsf":              v(every, "--ocsf", file("e.jsonl")),
		"metrics":           v(every, "--metrics", file("m.prom")),
		"defectdojo":        v(every, "--defectdojo", file("d.json")),
		"accept-not-judged": with(v(every, "--accept-not-judged", "GPW-0000"), "--defectdojo", file("d.json")),
		"defectdojo-partial": {value: []string{"--defectdojo-partial"}, on: every, partial: true,
			base: []string{"--defectdojo", file("d.json")}},
		"allow-skipped": {value: []string{"--allow-skipped"}, on: every, partial: true},

		// Kubernetes only.
		"sarif":          v([]string{"dir"}, "--sarif", file("s.sarif")),
		"cli":            v([]string{"live"}, "--cli", "no-such-cli"),
		"kubeconfig":     v([]string{"live"}, "--kubeconfig", missing),
		"context":        v([]string{"live"}, "--context", "other"),
		"kubelet-config": v(kube, "--kubelet-config", missing),
		"namespace":      v(kube, "--namespace", "team-a"),
		// It also undoes --system-namespaces, the only thing a --dir scan leaves out.
		"include-system":      with(v(kube, "--include-system"), "--system-namespaces", "kube-system"),
		"platform":            v(kube, "--platform", "openshift"),
		"openshift":           v(kube, "--openshift"),
		"platform-namespaces": v(kube, "--platform-namespaces", "team-a"),
		"platform-subjects":   v(kube, "--platform-subjects", "User:ops"),
		"slurm-namespaces":    v(kube, "--slurm-namespaces", "team-a"),
		"system-namespaces":   v(kube, "--system-namespaces", "team-a"),
		"profile":             v(kube, "--profile", "soperator"),
		"tenant-label":        v(kube, "--tenant-label", "tenant"),
		"tenant-map":          v(kube, "--tenant-map", missing),
		"openreports":         v(kube, "--openreports", file("o.yaml")),
		"policyreport":        v(kube, "--policyreport", file("p.yaml")),
		"metrics-namespaces":  with(v(kube, "--metrics-namespaces"), "--metrics", file("m.prom")),

		// One source.
		"ssh-admins": {value: []string{"--ssh-admins", "wheel"}, on: []string{"slurm-dir"}, source: sshFolder},
	}

	var flags []string
	seeScanFlags = func(set *flag.FlagSet) {
		flags = nil
		set.VisitAll(func(f *flag.Flag) { flags = append(flags, f.Name) })
	}
	defer func() { seeScanFlags = func(*flag.FlagSet) {} }()
	f.outcome(out, []string{"--dir", manifests})
	if len(flags) == 0 {
		t.Fatal("no flags seen")
	}
	for _, name := range flags {
		if _, ok := table[name]; !ok {
			t.Errorf("--%s has no line in the table: say which sources read it", name)
		}
	}
	for name := range table {
		if !slices.Contains(flags, name) {
			t.Errorf("the table has --%s, scan has no such flag", name)
		}
	}

	for _, name := range flags {
		e, ok := table[name]
		if !ok {
			continue
		}
		for _, src := range every {
			t.Run(name+"/"+src, func(t *testing.T) {
				f := flagFolder{t}
				args := sources[src].args
				if e.partial {
					args = sources[src].partial
					t.Setenv("FAKE_PARTIAL", "1")
				}
				if e.source != "" && slices.Contains(e.on, src) {
					args = []string{"--" + src, e.source}
				}
				if applies := slices.Contains(e.on, src); applies || !slices.ContainsFunc(e.base, isKubernetesScanFlag) {
					args = slices.Concat(args, e.base)
				}
				applies := slices.Contains(e.on, src)
				// A source flag next to its own source is that source.
				if name == src {
					return
				}
				before, _, _ := f.outcome(out, args)
				if again, _, _ := f.outcome(out, args); again != before {
					t.Fatalf("two runs without the flag differ, so a difference would show nothing:\n%s\n---\n%s", before, again)
				}
				after, code, stderr := f.outcome(out, slices.Concat(args, e.value))
				switch {
				case !applies && (code != 2 || !refusal.MatchString(stderr)):
					t.Errorf("not read here, so it has to be refused: exit %d, %q", code, stderr)
				case applies && refusal.MatchString(stderr):
					t.Errorf("refused: exit %d, %q", code, stderr)
				case applies && after == before:
					t.Errorf("no effect, and not refused:\n%s", after)
				}
			})
		}
	}
}

// A flag left at its default asks for nothing: a script that always passes it
// keeps working.
func TestScanFlagsAtTheirDefault(t *testing.T) {
	code, _, stderr := capture(t, func() int {
		return scan([]string{"--slurm-dir", "../../test/fixtures/slurm/good", "--platform", "auto",
			"--namespace", "", "--include-system=false", "--ssh-admins", ""})
	})
	if code == 2 {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

// The table above always gives --defectdojo-partial its --defectdojo.
func TestScanDefectDojoPartialAlone(t *testing.T) {
	code, _, stderr := capture(t, func() int {
		return scan([]string{"--slurm-dir", "../../test/fixtures/slurm/good", "--defectdojo-partial"})
	})
	if code != 2 || !strings.Contains(stderr, "--defectdojo-partial needs --defectdojo") {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

// verify has two modes, on a cluster and with --docker. Nothing runs here: a
// flag of the other mode stops the command first.
func TestEveryVerifyFlagHasAMode(t *testing.T) {
	// Should a refusal stop working, the probe finds no docker and no kubectl.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "none"))
	var flags []string
	seeVerifyFlags = func(set *flag.FlagSet) {
		set.VisitAll(func(f *flag.Flag) { flags = append(flags, f.Name) })
	}
	defer func() { seeVerifyFlags = func(*flag.FlagSet) {} }()
	capture(t, func() int { return verifyCmd([]string{"b0"}) }) // no such probe
	// Read by both modes, or refused by a rule of its own.
	both := []string{"allow-busy-gpu", "allow-fault", "cap-mib", "docker", "image-cuda", "json", "keep"}
	for _, name := range flags {
		n := 0
		for _, list := range [][]string{both, dockerOnlyVerifyFlags, clusterOnlyVerifyFlags} {
			if slices.Contains(list, name) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("--%s is in %d of the lists of modes, want 1", name, n)
		}
	}
	if len(flags) != len(both)+len(dockerOnlyVerifyFlags)+len(clusterOnlyVerifyFlags) {
		t.Errorf("flags %v: the lists name a flag that verify does not have", flags)
	}
	values := map[string]string{"cli": "kubectl", "context": "c", "gpu": "1", "gpu-resource": "a/b",
		"image-base": "x", "image-net": "x", "kubeconfig": "k", "metrics-target": "192.0.2.1:9400", "node": "n",
		"reader-tries": "9", "runtime-class": "x", "timeout": "1m", "toleration": "k:NoSchedule"}
	refused := func(name string, mode ...string) {
		arg := "--" + name
		if v, ok := values[name]; ok {
			arg += "=" + v
		}
		code, _, stderr := capture(t, func() int { return verifyCmd(slices.Concat(mode, []string{arg})) })
		if code != 2 || !strings.Contains(stderr, arg[:len(name)+2]) || !strings.Contains(stderr, "--docker") {
			t.Errorf("%v %s: exit %d, %q", mode, arg, code, stderr)
		}
	}
	for _, name := range dockerOnlyVerifyFlags {
		refused(name, "b1")
	}
	for _, name := range clusterOnlyVerifyFlags {
		refused(name, "b1", "--docker")
	}
}
