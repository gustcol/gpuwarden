// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

const plugin = "nvidia-device-plugin-daemonset-x7k2p"

// daemon is a pod of a DaemonSet (or of owner) that holds the device and
// requests no GPU.
func daemon(w *world, ns, pod, owner string) {
	from := len(w.recs)
	w.pod(0, 20, "n1", ns, pod, 0)
	for i := from; i < len(w.recs); i++ {
		w.recs[i].OwnerKind = owner
	}
	w.proc(0, 20, "n1", ns, pod, "nvidia-device-p")
}

func analyzeDeclared(t *testing.T, w *world, ns ...string) Report {
	t.Helper()
	cfg := DefaultConfig()
	cfg.PlatformNamespaces = ns
	return Analyze(w.ds(t), cfg)
}

func outsideText(rep Report) string {
	var out []string
	for _, r := range rep.Rules {
		if r.ID == IDOutsideJob {
			out = append(out, r.Notes...)
		}
	}
	for _, f := range findings(rep, IDOutsideJob) {
		out = append(out, f.Notes...)
	}
	return strings.Join(out, "\n")
}

func TestDeclaredPlatformPodIsNotedNotReported(t *testing.T) {
	w := base()
	daemon(w, "kube-system", plugin, "DaemonSet")

	plain := analyzeDeclared(t, w)
	f := one(t, plain, IDOutsideJob)
	if !strings.Contains(strings.Join(f.Notes, "\n"), "--platform-namespaces") {
		t.Errorf("finding does not name the option: %+v", f.Notes)
	}

	rep := analyzeDeclared(t, w, "kube-system")
	none(t, rep, IDOutsideJob)
	if text := outsideText(rep); !strings.Contains(text, "kube-system/"+plugin) || !strings.Contains(text, "declared") {
		t.Errorf("no note: %q", text)
	}
	if status(rep, IDOutsideJob).Status != status(plain, IDOutsideJob).Status || rep.Incomplete() != plain.Incomplete() {
		t.Error("the declaration changed the rule status")
	}
}

func TestPlatformDeclarationIsNarrow(t *testing.T) {
	for _, owner := range []string{"", "None", "Deployment"} {
		w := base()
		daemon(w, "kube-system", plugin, owner)
		one(t, analyzeDeclared(t, w, "kube-system"), IDOutsideJob)
	}
	// A tenant pod of the same shape in another namespace.
	w := base()
	daemon(w, "team-a", plugin, "DaemonSet")
	one(t, analyzeDeclared(t, w, "kube-system"), IDOutsideJob)

	// GPU use attributed to a declared pod is still reported.
	w = base()
	daemon(w, "kube-system", plugin, "DaemonSet")
	w.usage(0, 20, "n1", "kube-system", plugin, flat(50))
	f := one(t, analyzeDeclared(t, w, "kube-system"), IDOutsideJob)
	for _, e := range f.Evidence {
		if e.Layer == Host {
			t.Errorf("declared process is still evidence: %+v", e)
		}
	}
}

func TestPlatformHintOnlyForPlatformShapes(t *testing.T) {
	w := base()
	daemon(w, "team-a", "miner", "DaemonSet")
	f := one(t, analyzeDeclared(t, w), IDOutsideJob)
	if strings.Contains(strings.Join(f.Notes, "\n"), "--platform-namespaces") {
		t.Errorf("hint on an ordinary pod: %v", f.Notes)
	}
}

// A note names only some pods. The report has all of them.
func TestReportListsEveryDeclaredPod(t *testing.T) {
	w := base()
	for i := range 15 {
		daemon(w, "kube-system", fmt.Sprintf("plugin-%02d", i), "DaemonSet")
	}
	rep := analyzeDeclared(t, w, "kube-system")
	got := status(rep, IDOutsideJob).DeclaredPlatformPods
	if len(got) != 15 || got[0].Pod != "plugin-00" || got[14].Pod != "plugin-14" || got[14].Node != "n1" {
		t.Errorf("declared pods = %+v", got)
	}
	if status(analyzeDeclared(t, w), IDOutsideJob).DeclaredPlatformPods != nil {
		t.Error("pods listed without a declaration")
	}
}

// One record that says DaemonSet must not speak for the others.
func TestEveryRecordMustSayDaemonSet(t *testing.T) {
	for _, other := range []string{"", "None", "Deployment"} {
		for _, at := range []int{0, 10, -1} {
			w := base()
			daemon(w, "kube-system", plugin, "DaemonSet")
			var pods []int
			for i := range w.recs {
				if w.recs[i].Type == telemetry.TypePod && w.recs[i].Pod == plugin {
					pods = append(pods, i)
				}
			}
			if at < 0 { // all but the last
				for _, i := range pods[:len(pods)-1] {
					w.recs[i].OwnerKind = other
				}
			} else {
				w.recs[pods[at]].OwnerKind = other
			}
			rep := analyzeDeclared(t, w, "kube-system")
			one(t, rep, IDOutsideJob)
			if n := len(status(rep, IDOutsideJob).DeclaredPlatformPods); n != 0 {
				t.Errorf("owner %q at %d: %d pods listed", other, at, n)
			}
		}
	}
}

func TestHintSaysWhenOwnerIsMissing(t *testing.T) {
	w := base()
	daemon(w, "kube-system", plugin, "")
	text := strings.Join(one(t, analyzeDeclared(t, w), IDOutsideJob).Notes, "\n")
	if !strings.Contains(text, "no ownerKind") || strings.Contains(text, "declare it with") {
		t.Errorf("hint: %q", text)
	}
}
