// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package anomaly finds odd GPU use in recorded telemetry. It has no machine
// learning in it. Three kinds of checks run:
//
//   - rules, which compare usage with what the pod asked for (a pod that
//     requests no GPU should not use one);
//   - a robust baseline per (node, namespace, metric): median and MAD over a
//     sliding window, plus an EWMA to catch slow rises;
//   - reports, which are not about misuse: GPUs held and left idle, and
//     driver faults.
//
// Every finding carries a severity, a score from 0 to 100 and a reason in
// plain language. The same input always gives the same output.
package anomaly

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Severity of a finding.
type Severity string

// Severities, lowest first.
const (
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
)

// Rank orders severities. Unknown values rank 0.
func (s Severity) Rank() int {
	switch s {
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	}
	return 0
}

// Finding IDs.
const (
	IDUsageNoRequest   = "ANM-001" // GPU memory or utilization in a pod that requests no GPU
	IDProcessNoRequest = "ANM-002" // process holds /dev/nvidia* in a pod that requests no GPU
	IDSpike            = "ANM-003" // sudden spike over the baseline
	IDRise             = "ANM-004" // sustained rise over the baseline (EWMA)
	IDOtherNode        = "ANM-005" // usage on a node where the tenant has no GPU pod
	IDUnknownHolder    = "ANM-006" // process holds an NVIDIA device but maps to no pod in the inventory
	IDUnresolvedClaims = "ANM-007" // GPU use by a pod that requests no GPU but has DRA claims that may or may not give it one
)

// Finding is one anomaly. Repeats of the same condition (same ID, node,
// namespace, pod, subject and metric) are merged: Count says how many rounds fired.
type Finding struct {
	ID        string    `json:"id"`
	Severity  Severity  `json:"severity"`
	Score     float64   `json:"score"`
	Reason    string    `json:"reason"`
	Node      string    `json:"node"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod,omitempty"`
	Subject   string    `json:"subject,omitempty"` // what an ANM-006 finding is about: pod UID or host process
	Metric    string    `json:"metric,omitempty"`
	Value     float64   `json:"value,omitempty"`
	Median    *float64  `json:"median,omitempty"`
	MAD       *float64  `json:"mad,omitempty"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Count     int       `json:"count"`
	unread    bool      // Reason names something that was not read
}

// Config tunes the model. Use DefaultConfig and change fields.
type Config struct {
	Window     int     // samples kept per series
	MinSamples int     // no statistical finding before this many samples
	K          float64 // spike threshold, in robust standard deviations
	Alpha      float64 // EWMA weight of the newest sample
	Sustain    int     // consecutive rounds the EWMA must stay high for ANM-004
	// IgnoreNamespaces are skipped by every rule (not by the baselines). Empty
	// by default. A tenant who can create a namespace with one of these names
	// can hide its GPU use, so only list namespaces that tenants cannot create.
	IgnoreNamespaces []string
	// PlatformNamespaces are namespaces the operator declares to be platform
	// components, as for a scan. A DaemonSet pod in one of them that holds a
	// device without a request is listed by AnalyzeDeclared and is not ANM-002.
	// Every other rule still runs for it.
	PlatformNamespaces []string
	// Exemptions suppress ANM-001 for known platform pods, which hold a GPU
	// without a request. ANM-002 and ANM-005 still evaluate them.
	Exemptions []Exemption
	// HostAllow lists comm names or exe paths of host processes that may hold
	// an NVIDIA device (for example nvidia-persistenced). Empty by default.
	HostAllow []string
	// MinFBMiB and MinUtil are the smallest usage the rules count as use.
	MinFBMiB float64
	MinUtil  float64
	// IdleAfter is how much sampled idle time makes a pod with a GPU request
	// idle (ANM-008), and IdleUtil the utilization below which a sample is
	// idle.
	IdleAfter time.Duration
	IdleUtil  float64
}

// DefaultConfig returns the defaults documented in docs/TELEMETRY.md.
func DefaultConfig() Config {
	return Config{
		Window:     60,
		MinSamples: 12,
		K:          8,
		Alpha:      0.3,
		Sustain:    4,
		Exemptions: DefaultExemptions(),
		MinFBMiB:   1,
		MinUtil:    1,
		IdleAfter:  time.Hour,
		IdleUtil:   1,
	}
}

// Exemption lets pods in Namespace whose name starts with PodPrefix use a GPU
// without a request (ANM-001 only). If the inventory records the pod's owner
// kind, the pod must be owned by a DaemonSet.
type Exemption struct {
	Namespace string
	PodPrefix string
}

// platformPrefixes are the pod name prefixes of the NVIDIA platform DaemonSets.
var platformPrefixes = []string{
	"nvidia-dcgm-exporter-", "nvidia-device-plugin-", "nvidia-container-toolkit-",
	"nvidia-driver-daemonset-", "gpu-feature-discovery-", "nvidia-operator-validator-",
	"nvidia-mig-manager-",
}

// DefaultExemptions is the GPU Operator's DaemonSets in the namespaces it is
// normally installed in. A tenant who can create these namespaces and a
// DaemonSet in them can still use the exemption, so reserve them.
func DefaultExemptions() []Exemption {
	var out []Exemption
	for _, ns := range []string{"gpu-operator", "nvidia-gpu-operator"} {
		for _, p := range platformPrefixes {
			out = append(out, Exemption{Namespace: ns, PodPrefix: p})
		}
	}
	return out
}

const madScale = 1.4826 // makes MAD comparable to a standard deviation for normal data

// Analyze runs the model over records in time order. Records may come from
// several nodes and may be unsorted.
func Analyze(recs []telemetry.Record, cfg Config) []Finding {
	findings, _ := AnalyzeDeclared(recs, cfg)
	return findings
}

// AnalyzeDeclared is Analyze that also returns the pods it did not report
// because of Config.PlatformNamespaces.
func AnalyzeDeclared(recs []telemetry.Record, cfg Config) ([]Finding, []PlatformPod) {
	recs = withPods(recs)
	d := DefaultConfig()
	if cfg.Window <= 0 {
		cfg.Window = d.Window
	}
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = d.MinSamples
	}
	if cfg.K <= 0 {
		cfg.K = d.K
	}
	if cfg.Alpha <= 0 || cfg.Alpha > 1 {
		cfg.Alpha = d.Alpha
	}
	if cfg.Sustain <= 0 {
		cfg.Sustain = d.Sustain
	}
	cfg = cfg.withIdleDefaults()
	e := &engine{cfg: cfg, series: map[string]*series{}, found: map[string]*Finding{},
		idle: newIdleTracker(cfg), longestIdle: map[*Finding]time.Duration{}}
	e.hostAllow = map[string]bool{}
	for _, h := range cfg.HostAllow {
		e.hostAllow[h] = true
	}
	e.ignore = map[string]bool{}
	for _, ns := range cfg.IgnoreNamespaces {
		e.ignore[ns] = true
	}

	rounds, cut := byRound(recs), cutRounds(recs)
	fillCut(rounds, cut)
	for _, r := range rounds {
		e.listCut = cut[nodeAt{r.node, r.t.UnixNano()}]
		e.tick(r.t, r.node, r.recs)
		e.idleRound(r.t, r.node, r.recs)
		e.xidRound(r.t, r.node, r.recs)
	}
	return noteSharedLoad(e.results(), recs), SortPlatformPods(e.declared)
}

// noteSharedLoad says on a finding from GPU usage that the load may belong to
// another pod of a shared GPU, see telemetry.Sharers.
func noteSharedLoad(findings []Finding, recs []telemetry.Record) []Finding {
	var sharers *telemetry.Sharers
	for i := range findings {
		f := &findings[i]
		if f.Pod == "" || f.ID != IDUsageNoRequest {
			continue
		}
		if sharers == nil {
			sharers = telemetry.NewSharers()
			for j := range recs {
				sharers.Add(&recs[j])
			}
		}
		if note := sharers.Note(f.Node, f.Namespace, f.Pod, f.FirstSeen, f.LastSeen); note != "" {
			f.Reason += " " + note + "."
		}
	}
	return findings
}

func (cfg Config) withIdleDefaults() Config {
	d := DefaultConfig()
	if cfg.IdleAfter <= 0 {
		cfg.IdleAfter = d.IdleAfter
	}
	if !(cfg.IdleUtil > 0) {
		cfg.IdleUtil = d.IdleUtil
	}
	return cfg
}

// round is the records of one node at one time.
type round struct {
	t    time.Time
	node string
	recs []telemetry.Record
}

// byRound groups records into rounds, in time order.
func byRound(recs []telemetry.Record) []round {
	type key struct {
		t    time.Time
		node string
	}
	at := map[key]int{}
	var out []round
	for _, r := range recs {
		// A heartbeat says that the agent ran, not what the node did.
		if r.Type == telemetry.TypeHeartbeat {
			continue
		}
		k := key{r.Time, r.Node}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, round{t: r.Time, node: r.Node})
		}
		out[i].recs = append(out[i].recs, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].t.Equal(out[j].t) {
			return out[i].t.Before(out[j].t)
		}
		return out[i].node < out[j].node
	})
	return out
}

type podKey struct{ ns, pod string }

type podEntry struct {
	req        int
	owner      string
	unresolved int // DRA claims the agent could not resolve to a DeviceClass
	// notDaemonSet is the owner of the first record of the pod in this round
	// that does not say DaemonSet, or nil when all do.
	notDaemonSet *string
	lost         int    // claims removed or replaced while the pod ran
	unread       string // what of the pod was not read, see unreadNote
}

// platformOwner is the owner that decides whether a declaration covers the pod.
func (p podEntry) platformOwner() string {
	if p.notDaemonSet != nil {
		return *p.notDaemonSet
	}
	return p.owner
}

type engine struct {
	listCut   bool // the round being looked at has a part of the pod list
	cfg       Config
	ignore    map[string]bool
	hostAllow map[string]bool
	series    map[string]*series
	found     map[string]*Finding
	order     []string
	declared  []PlatformPod
	idle      *idleTracker
	// longestIdle is the idle time an ANM-008 finding tells of.
	longestIdle map[*Finding]time.Duration
	xid         xidTracker
}

func (e *engine) tick(t time.Time, node string, recs []telemetry.Record) {
	inv := map[podKey]podEntry{}
	nsHasGPUPod, nsUnread := map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		if r.Type != telemetry.TypePod || r.GPURequest == nil {
			continue
		}
		k := podKey{r.Namespace, r.Pod}
		ent := podEntry{req: *r.GPURequest, owner: r.OwnerKind, unresolved: r.UnresolvedClaims, lost: r.LostClaims, unread: unreadNote(r)}
		if prev, ok := inv[k]; ok && prev.notDaemonSet != nil {
			ent.notDaemonSet = prev.notDaemonSet
		} else if r.OwnerKind != "DaemonSet" {
			ent.notDaemonSet = &r.OwnerKind
		}
		inv[k] = ent
		if r.PodNotRead != "" {
			nsUnread[r.Namespace] = true
		}
		if *r.GPURequest > 0 {
			nsHasGPUPod[r.Namespace] = true
		}
	}
	haveInv := len(inv) > 0

	type agg struct{ fb, util float64 }
	perNS := map[string]*agg{}
	for _, r := range recs {
		switch r.Type {
		case telemetry.TypeGPUUsage:
			// Nothing was measured: it is no sample of 0 for the baselines.
			if r.ZeroUnknown && r.FBUsedMiB == nil && r.GPUUtilPercent == nil {
				continue
			}
			fb, util := val(r.FBUsedMiB), val(r.GPUUtilPercent)
			a := perNS[r.Namespace]
			if a == nil {
				a = &agg{}
				perNS[r.Namespace] = a
			}
			a.fb += fb
			a.util = math.Max(a.util, util)
			if !haveInv || e.ignore[r.Namespace] || (fb < e.cfg.MinFBMiB && util < e.cfg.MinUtil) {
				continue
			}
			ent, known := inv[podKey{r.Namespace, r.Pod}]
			req := ent.req
			switch {
			case known && req == 0 && e.exempt(r.Namespace, r.Pod, ent.owner):
				// a platform DaemonSet, see Config.Exemptions
			case known && req == 0 && ent.unresolved > 0:
				e.add(e.unresolvedFinding(node, r.Namespace, r.Pod, ent,
					fmt.Sprintf("uses %.0f MiB of GPU memory and %.0f%% GPU utilization", fb, util), "gpu_fb_used_mib", fb), t)
			case known && req == 0:
				e.add(Finding{
					ID: IDUsageNoRequest, Severity: High, Score: 100,
					Reason: fmt.Sprintf("Pod %s/%s uses %.0f MiB of GPU memory and %.0f%% GPU utilization on node %s, but it requests no GPU. "+
						"It is getting GPU time that the scheduler and quotas do not account for.", r.Namespace, r.Pod, fb, util, node) + lostNote(ent.lost),
					Node: node, Namespace: r.Namespace, Pod: r.Pod, Metric: "gpu_fb_used_mib", Value: fb,
				}, t)
			case !known && e.listCut:
				// A pod that a cut list does not have, see fillCut.
			case !known && !nsHasGPUPod[r.Namespace] && nsUnread[r.Namespace]:
				e.add(Finding{
					ID: IDOtherNode, Severity: Medium, Score: 50,
					Reason: fmt.Sprintf("Namespace %s uses %.0f MiB of GPU memory on node %s, attributed to pod %q, which is not on this node's pod list. "+
						"A pod of the namespace there was not read, so it is not known whether the namespace has a GPU request on the node. "+
						"The severity can be lower than it should be for that reason. Check the node by hand.", r.Namespace, fb, node, r.Pod),
					Node: node, Namespace: r.Namespace, Pod: r.Pod, Metric: "gpu_fb_used_mib", Value: fb,
				}, t)
			case !known && !nsHasGPUPod[r.Namespace]:
				e.add(Finding{
					ID: IDOtherNode, Severity: High, Score: 90,
					Reason: fmt.Sprintf("Namespace %s uses %.0f MiB of GPU memory on node %s, but it has no pod with a GPU request scheduled there "+
						"(usage is attributed to pod %q, which is not on this node's pod list). Its GPU use is not backed by a schedule on this node.",
						r.Namespace, fb, node, r.Pod),
					Node: node, Namespace: r.Namespace, Pod: r.Pod, Metric: "gpu_fb_used_mib", Value: fb,
				}, t)
			}
		case telemetry.TypeGPUProcess:
			if r.Pod == "" {
				e.unmatched(t, node, r)
				continue
			}
			if !haveInv || e.ignore[r.Namespace] {
				continue
			}
			ent, ok := inv[podKey{r.Namespace, r.Pod}]
			if ok && ent.req == 0 && ent.unresolved > 0 {
				e.add(e.unresolvedFinding(node, r.Namespace, r.Pod, ent,
					"has a process holding "+quoteList(r.Devices)+" open", "", 0), t)
			} else if ok && ent.req == 0 {
				if DeclaredPlatformPod(e.cfg.PlatformNamespaces, r.Namespace, ent.platformOwner()) {
					e.declared = append(e.declared, PlatformPod{Node: node, Namespace: r.Namespace, Pod: r.Pod})
					continue
				}
				pid := 0
				if r.PID != nil {
					pid = *r.PID
				}
				reason := fmt.Sprintf("A process (pid %d) in pod %s/%s on node %s has %s open, but the pod requests no GPU. "+
					"It reaches the device without going through the device plugin.",
					pid, r.Namespace, r.Pod, node, quoteList(r.Devices))
				reason += lostNote(ent.lost)
				if hint := PlatformHint(e.cfg.PlatformNamespaces, r.Namespace, r.Pod, ent.platformOwner()); hint != "" {
					reason += " " + hint
				}
				e.add(Finding{
					ID: IDProcessNoRequest, Severity: High, Score: 100,
					Reason: reason,
					Node:   node, Namespace: r.Namespace, Pod: r.Pod,
				}, t)
			}
		}
	}

	names := make([]string, 0, len(perNS))
	for ns := range perNS {
		names = append(names, ns)
	}
	sort.Strings(names)
	for _, ns := range names {
		a := perNS[ns]
		e.observe(t, node, ns, "gpu_fb_used_mib", a.fb)
		e.observe(t, node, ns, "gpu_util_percent", a.util)
	}
}

// lostNote says in a finding that the pod's claims were taken away.
func lostNote(claims int) string {
	if claims == 0 {
		return ""
	}
	return fmt.Sprintf(" %d DRA claim(s) of the pod were removed or replaced while it ran, so they give it nothing.", claims)
}

// unresolvedFinding is ANM-007: the pod uses a GPU and requests none, but it
// has DRA claims that may or may not give it one, so the use may be backed by a
// GPU claim or may not be. It is not ANM-001 (a certain violation) and not
// silence either.
func (e *engine) unresolvedFinding(node, ns, pod string, ent podEntry, what, metric string, value float64) Finding {
	why := fmt.Sprintf("It requests no GPU, but it has %d DRA claim(s) that may or may not give it one "+
		"(not readable, not allocated, not taken by a container, or taken in part), so the use may or may not be backed by a GPU claim.", ent.unresolved)
	if ent.unread != "" {
		why = ent.unread
	}
	return Finding{
		ID: IDUnresolvedClaims, Severity: Medium, Score: 60,
		Reason: fmt.Sprintf("Pod %s/%s %s on node %s. %s", ns, pod, what, node, why),
		Node:   node, Namespace: ns, Pod: pod, Metric: metric, Value: value,
		unread: ent.unread != "",
	}
}

// unreadNote says what of a pod was not read, "" when all of it was. The
// finding is only medium because of that, so it names what to look at.
func unreadNote(r telemetry.Record) string {
	const lower = " The severity can be lower than it should be for that reason."
	if r.PodNotRead != "" {
		why := "it is too large"
		if r.PodNotRead != "too large" {
			why = "it was not reached"
		}
		return "The pod was not read because " + why + ", so it is not known whether it requests a GPU." + lower + " Check the pod by hand."
	}
	var parts []string
	for _, g := range []struct {
		claims []string
		why    string
	}{{r.LargeClaims, "too large to read"}, {r.UnreadClaims, "not reached in this round"}} {
		if n := len(g.claims); n > 0 {
			names := strings.Join(g.claims[:min(n, 4)], ", ")
			if n > 4 {
				names += fmt.Sprintf(" and %d more", n-4)
			}
			parts = append(parts, names+" ("+g.why+")")
		}
	}
	if parts == nil {
		return ""
	}
	return "It requests no GPU, and it is not known whether a DRA claim gives it one, because these were not read: " +
		strings.Join(parts, "; ") + "." + lower + " Check them by hand."
}

// exempt reports whether the pod is a platform pod that may use a GPU without
// a request. A pod whose inventory record names an owner must be owned by a
// DaemonSet. Records from older agents carry no owner and match on name alone.
func (e *engine) exempt(ns, pod, owner string) bool {
	if owner != "" && owner != "DaemonSet" {
		return false
	}
	for _, x := range e.cfg.Exemptions {
		if x.Namespace == ns && x.PodPrefix != "" && strings.HasPrefix(pod, x.PodPrefix) {
			return true
		}
	}
	return false
}

// unmatched handles a gpu_process record that the agent could not map to a
// pod in the inventory: a static pod, a pod created after the inventory was
// read, a forged cgroup, or a host process.
func (e *engine) unmatched(t time.Time, node string, r telemetry.Record) {
	pid := 0
	if r.PID != nil {
		pid = *r.PID
	}
	kubepods := r.PodUID != "" || r.ContainerID != "" || r.Cgroup == telemetry.CgroupKubepods
	if kubepods {
		uid := r.PodUID
		if uid == "" {
			uid = "unknown"
		}
		if e.listCut {
			return // the pod may just not have been reached, see fillCut
		}
		e.add(Finding{
			ID: IDUnknownHolder, Severity: Medium, Score: 70, Subject: "pod-uid:" + uid,
			Reason: fmt.Sprintf("GPU device held by a process in an unknown pod (uid %s): pid %d on node %s has %s open, and no pod with that UID is in the node's inventory. "+
				"It may be a static pod, a pod created after the inventory was read, or a forged cgroup.",
				uid, pid, node, quoteList(r.Devices)),
			Node: node,
		}, t)
		return
	}
	if r.Cgroup == telemetry.CgroupUnjudged {
		// Not allowlisted and not rated low: whoever made the name must not
		// gain by it.
		e.add(Finding{
			ID: IDUnknownHolder, Severity: Medium, Score: 70, Subject: "unjudged:" + r.Comm + ":" + r.Exe,
			Reason: fmt.Sprintf("GPU device held by a process whose cgroup names a pod where no kubelet puts pods (comm %q, exe %q, pid %d) on node %s. "+
				"It was not judged whether this is a pod's process or a host process; it may be a cluster run inside a container, or a made-up name.", r.Comm, r.Exe, pid, node),
			Node: node,
		}, t)
		return
	}
	if e.hostAllow[r.Comm] || (r.Exe != "" && e.hostAllow[r.Exe]) {
		return
	}
	who := r.Comm
	if who == "" {
		who = "unknown"
	}
	e.add(Finding{
		ID: IDUnknownHolder, Severity: Low, Score: 30, Subject: "host:" + who + ":" + r.Exe,
		Reason: fmt.Sprintf("GPU device held by a host process (comm %q, exe %q, pid %d) on node %s, outside any pod cgroup. "+
			"If this is expected, add it to the host allowlist.", r.Comm, r.Exe, pid, node),
		Node: node,
	}, t)
}

func val(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

// series is the baseline for one (node, namespace, metric).
type series struct {
	win     []float64
	ewma    float64
	started bool
	high    int // consecutive rounds the EWMA was high
}

func (e *engine) observe(t time.Time, node, ns, metric string, x float64) {
	key := node + "\x00" + ns + "\x00" + metric
	s := e.series[key]
	if s == nil {
		s = &series{}
		e.series[key] = s
	}
	defer func() {
		s.win = append(s.win, x)
		if len(s.win) > e.cfg.Window {
			s.win = s.win[len(s.win)-e.cfg.Window:]
		}
	}()
	if len(s.win) < e.cfg.MinSamples {
		if !s.started {
			s.ewma, s.started = x, true
		} else {
			s.ewma = e.cfg.Alpha*x + (1-e.cfg.Alpha)*s.ewma
		}
		return
	}
	med, mad := medianMAD(s.win)
	sigma := madScale * math.Max(mad, math.Max(0.01*math.Abs(med), 1))
	z := (x - med) / sigma
	if z >= e.cfg.K {
		sev := Low
		if z >= 2*e.cfg.K {
			sev = Medium // statistics alone never rate high
		}
		m, d := med, mad
		e.add(Finding{
			ID: IDSpike, Severity: sev, Score: math.Min(100, 50*z/e.cfg.K),
			Reason: fmt.Sprintf("%s in namespace %s on node %s is %.4g, far above its usual %.4g (median of the last %d samples; %.1f robust standard deviations).",
				metricLabel(metric), ns, node, x, med, len(s.win), z),
			Node: node, Namespace: ns, Metric: metric, Value: x, Median: &m, MAD: &d,
		}, t)
	}
	// EWMA on a clamped value, so one spike does not drag it along.
	clamped := math.Min(x, med+e.cfg.K*sigma)
	s.ewma = e.cfg.Alpha*clamped + (1-e.cfg.Alpha)*s.ewma
	ez := (s.ewma - med) / sigma
	if ez >= e.cfg.K/2 && z < e.cfg.K {
		s.high++
	} else {
		s.high = 0
	}
	if s.high >= e.cfg.Sustain {
		m, d := med, mad
		e.add(Finding{
			ID: IDRise, Severity: Low, Score: math.Min(100, 50*ez/e.cfg.K),
			Reason: fmt.Sprintf("%s in namespace %s on node %s has stayed above its baseline for %d samples in a row (smoothed value %.4g, median %.4g). "+
				"This is a slow rise, not a spike.", metricLabel(metric), ns, node, s.high, s.ewma, med),
			Node: node, Namespace: ns, Metric: metric, Value: s.ewma, Median: &m, MAD: &d,
		}, t)
	}
}

func metricLabel(m string) string {
	switch m {
	case "gpu_fb_used_mib":
		return "GPU memory (MiB)"
	case "gpu_util_percent":
		return "GPU utilization (%)"
	}
	return m
}

// add merges f into the finding of the same condition and returns that.
func (e *engine) add(f Finding, t time.Time) *Finding {
	k := strings.Join([]string{f.ID, f.Node, f.Namespace, f.Pod, f.Subject, f.Metric}, "\x00")
	if cur, ok := e.found[k]; ok {
		cur.Count++
		cur.LastSeen = t
		// What was not read in any round stays said.
		if f.unread && !cur.unread {
			cur.Reason, cur.unread = f.Reason, true
		}
		if f.Score > cur.Score {
			cur.Score, cur.Reason, cur.Value, cur.Median, cur.MAD = f.Score, f.Reason, f.Value, f.Median, f.MAD
			if f.Severity.Rank() > cur.Severity.Rank() {
				cur.Severity = f.Severity
			}
		}
		return cur
	}
	f.FirstSeen, f.LastSeen, f.Count = t, t, 1
	e.found[k] = &f
	e.order = append(e.order, k)
	return &f
}

func (e *engine) results() []Finding {
	out := make([]Finding, 0, len(e.order))
	for _, k := range e.order {
		out = append(out, *e.found[k])
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.FirstSeen.Before(b.FirstSeen)
	})
	return out
}

func medianMAD(xs []float64) (median, mad float64) {
	s := append([]float64(nil), xs...)
	median = medianOf(s)
	for i := range s {
		s[i] = math.Abs(s[i] - median)
	}
	return median, medianOf(s)
}

func medianOf(s []float64) float64 {
	sort.Float64s(s)
	n := len(s)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// quoteList quotes each entry so a crafted device path cannot inject
// newlines or other control characters into a reason.
func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = strconv.Quote(x)
	}
	return strings.Join(q, ", ")
}
