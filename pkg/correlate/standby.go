// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// NVIDIA's daemons hold every GPU. On a Slurm node whose GPU load is recorded,
// load that nobody was given is a finding of its own, and a daemon beside it is
// named as present, never as the cause.

// lastingLoad returns the samples with no pod of Slurm nodes whose use lasted
// as long as use outside a job has to. Shorter use, such as a health check,
// says nothing about a daemon that holds the GPU.
func (ix *index) lastingLoad() map[*TRec]bool {
	if ix.lasting != nil {
		return ix.lasting
	}
	var recs []*TRec
	for i := range ix.ds.Telemetry {
		if r := &ix.ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage && r.NoPod && !ix.inventory(r.Node) {
			recs = append(recs, r)
		}
	}
	keep := map[*TRec]bool{}
	for k, rs := range ix.busyByGPU(recs) {
		ix.inWindows(ix.series(k), rs, unnamedMinSpan-unnamedMinSpan/50, nil, keep)
		ix.addUp(ix.series(k), rs, unnamedMinSpan-unnamedMinSpan/50, nil, keep)
	}
	ix.lasting = keep
	return keep
}

// uncheck notes the GPUs of a daemon that was left out without their load.
func (h *hostGPU) uncheck(r *TRec, gpus []int) {
	for _, g := range gpus {
		h.allowed[pathNode{r.Node, r.Exe}].unchecked[g] = true
	}
}

// stays reports whether r is of a daemon that may be left out beside a job: it
// was there from the start, or its path is enough and its load was recorded.
func (h *hostGPU) stays(r *TRec) bool {
	if h.fromStart(r) {
		return true
	}
	ok, _ := h.standsBy(r)
	return ok
}

// standby finds the records of NVIDIA's daemons. The path of a process is no
// proof of what it is, so a finding says that one held the GPU of its load.
type standby struct {
	ix    *index
	is    func(*TRec) bool
	procs map[string][]*TRec // by node
	minor map[gpuID]int      // the device number of a GPU of the exporter
}

func (s *standby) build() {
	if s.procs != nil {
		return
	}
	s.procs, s.minor = map[string][]*TRec{}, map[gpuID]int{}
	for i := range s.ix.ds.Telemetry {
		r := &s.ix.ds.Telemetry[i]
		switch {
		case r.Type == telemetry.TypeGPUUsage && r.NoPod:
			if n, ok := gpuNumber(r); ok {
				s.minor[gpuID{r.Node, r.GPU}] = n
			}
		case r.Type == telemetry.TypeGPUProcess && s.is(r):
			s.procs[r.Node] = append(s.procs[r.Node], r)
		}
	}
}

// note says which daemons held a GPU of gpus on node between from and to, ""
// if none did.
func (s *standby) note(node string, gpus []string, from, to time.Time) string {
	s.build()
	held := map[int]bool{}
	for _, g := range gpus {
		if n, ok := s.minor[gpuID{node, g}]; ok {
			held[n] = true
		}
	}
	var paths []string
	for _, p := range s.procs[node] {
		if p.Time.Before(from) || p.Time.After(to) || contains(paths, p.Exe) {
			continue
		}
		if minors, _ := deviceGPUs(p); slices.ContainsFunc(minors, func(g int) bool { return held[g] }) {
			paths = append(paths, p.Exe)
		}
	}
	if len(paths) == 0 {
		return ""
	}
	slices.Sort(paths)
	taken := " also held the GPU. It is taken for NVIDIA's daemon by its path, which is no proof, so it is not named as the cause"
	if len(paths) > 1 {
		taken = " also held the GPU. They are taken for NVIDIA's daemons by their paths, which is no proof, so they are not named as the cause"
	}
	return strings.Join(paths, ", ") + taken
}

// idleBlank is how long a GPU of a node with nothing to judge may be without a
// utilization value before that counts, such as while a driver is restarted.
const idleBlank = 10 * time.Minute

// blankUse says where use outside a job could not be judged for want of a
// utilization value: a GPU without one for unnamedMinSpan, in --min-rounds
// records in a row, while no job held it or a process outside every job did.
// Where no such process held the GPU and every process could be read, it takes more than idleBlank, or a GPU with no value
// at all. A shorter or single hole, or one on a GPU that a job held and nothing
// else, is only a note.
func (ix *index) blankUse(out *ruleOut, daemon func(*TRec) bool) {
	type gpuRound struct {
		node string
		gpu  int
		at   int64
	}
	// Who held each GPU in each round. NVIDIA's daemons and allowed processes
	// hold every GPU or load none, so they say nothing here.
	owned, foreign := map[gpuRound]bool{}, map[gpuRound]bool{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUProcess || r.PodUID != "" || r.Pod != "" {
			continue
		}
		var into map[gpuRound]bool
		switch {
		case r.SlurmJob != "":
			// A job that was given no GPU, or one that cannot be told, is
			// something to judge like a process outside every job.
			into = foreign
			if slices.ContainsFunc(ix.slurmAt(r.Node, r.Time, r.Time), func(j *Job) bool { return j.ID == r.SlurmJob && j.GPUs > 0 }) {
				into = owned
			}
		case !daemon(r):
			if ok, _ := ix.hostAllowed(r); !ok {
				into = foreign
			}
		}
		if into == nil {
			continue
		}
		minors, _ := deviceGPUs(r)
		for _, g := range minors {
			into[gpuRound{r.Node, g, r.Time.Unix()}] = true
		}
	}
	type nodeRound struct {
		node string
		at   int64
	}
	unread := map[nodeRound]bool{}
	for i := range ix.ds.States {
		if r := &ix.ds.States[i]; procUnread(r) {
			unread[nodeRound{r.Node, r.Time.Unix()}] = true
		}
	}
	// something says that there was something to judge on the GPU of r then.
	something := func(r *TRec) bool {
		g, ok := gpuNumber(r)
		return r.MIG || !ok || foreign[gpuRound{r.Node, g, r.Time.Unix()}] || unread[nodeRound{r.Node, r.Time.Unix()}]
	}
	records := map[gpuID][]*TRec{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type == telemetry.TypeGPUUsage && r.NoPod && r.Namespace == "" && r.Pod == "" && !ix.inventory(r.Node) {
			k := gpuID{r.Node, r.GPU}
			records[k] = append(records[k], r)
		}
	}
	keys := slices.SortedFunc(maps.Keys(records), func(a, b gpuID) int {
		return cmp.Or(strings.Compare(a.node, b.node), strings.Compare(a.gpu, b.gpu))
	})
	var stretches, mig, short []string
	blank := 0
	for _, k := range keys {
		rs := records[k]
		slices.SortStableFunc(rs, func(a, b *TRec) int { return a.Time.Compare(b.Time) })
		pause := runPause
		if n := ix.nodes[k.node]; n != nil {
			pause = max(pause, 2*n.Interval)
		}
		open := func(r *TRec) bool {
			if r.GPUUtilPercent != nil {
				return false
			}
			g, ok := gpuNumber(r)
			at := gpuRound{r.Node, g, r.Time.Unix()}
			return !ok || !owned[at] || foreign[at]
		}
		for i := 0; i < len(rs); i++ {
			if rs[i].GPUUtilPercent == nil {
				blank++
			}
			if !open(rs[i]) {
				continue
			}
			j := i
			for j+1 < len(rs) && open(rs[j+1]) && rs[j+1].Time.Sub(rs[j].Time) <= pause {
				j++
				blank++
			}
			// The stretch reaches from the record before it to the one after
			// it, where there is one close by.
			from, to := rs[i].Time, rs[j].Time
			if i > 0 && from.Sub(rs[i-1].Time) <= pause {
				from = rs[i-1].Time
			}
			if j+1 < len(rs) && rs[j+1].Time.Sub(to) <= pause {
				to = rs[j+1].Time
			}
			if j-i+1 >= max(ix.cfg.MinRounds, 1) && to.Sub(from) >= unnamedMinSpan {
				text := fmt.Sprintf("GPU %s of %s from %s to %s", SafeText(k.gpu), SafeText(k.node), stamp(from), stamp(to))
				switch {
				case slices.ContainsFunc(rs[i:j+1], func(r *TRec) bool { return r.MIG }):
					mig = append(mig, text)
				case to.Sub(from) <= idleBlank && j-i+1 < len(rs) && !slices.ContainsFunc(rs[i:j+1], something):
					short = append(short, text)
				default:
					stretches = append(stretches, text)
				}
			}
			i = j
		}
	}
	if len(stretches) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("use outside a job was not judged where the utilization value is missing and no job held the GPU, or a process outside every job did (%s)", some(stretches)))
	}
	if len(mig) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("use outside a job was not judged on GPUs cut into MIG instances, which give no utilization value (%s)", some(mig)))
	}
	if blank > 0 && len(stretches)+len(mig) == 0 {
		note := fmt.Sprintf("%d GPU sample(s) with no pod have no utilization value", blank)
		if len(short) > 0 {
			note += fmt.Sprintf(", and nothing was there to judge (%s)", some(short))
		}
		out.notes = append(out.notes, note)
	}
}

// heldMemory says which GPUs of Slurm nodes had memory in use, and no load,
// while nothing but NVIDIA's daemons held them and no GPU job was on the node.
func (ix *index) heldMemory(daemon func(*TRec) bool) string {
	type gpuRound struct {
		node string
		gpu  int
		at   int64
	}
	daemons, others := map[gpuRound]bool{}, map[gpuRound]bool{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUProcess {
			continue
		}
		into := others
		if daemon(r) {
			into = daemons
		}
		minors, _ := deviceGPUs(r)
		for _, g := range minors {
			into[gpuRound{r.Node, g, r.Time.Unix()}] = true
		}
	}
	most := map[gpuID]float64{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUUsage || !r.NoPod || ix.inventory(r.Node) || r.FBUsedMiB == nil || *r.FBUsedMiB < max(ix.cfg.MinFBMiB, anomaly.BusyFBMiB) ||
			r.GPUUtilPercent != nil && *r.GPUUtilPercent >= unnamedMinUtil {
			continue
		}
		g, ok := gpuNumber(r)
		at := gpuRound{r.Node, g, r.Time.Unix()}
		if ok && daemons[at] && !others[at] && !slices.ContainsFunc(ix.slurmAt(r.Node, r.Time, r.Time), func(j *Job) bool { return j.GPUs > 0 }) {
			k := gpuID{r.Node, r.GPU}
			most[k] = max(most[k], *r.FBUsedMiB)
		}
	}
	var out []string
	for k, v := range most {
		out = append(out, fmt.Sprintf("GPU %s of %s up to %.0f MiB", SafeText(k.gpu), SafeText(k.node), v))
	}
	if len(out) == 0 {
		return ""
	}
	return fmt.Sprintf("memory was in use while only NVIDIA's daemons held the GPU (%s); memory alone is not counted as use", examples(out))
}

// unexplainedLoad says which GPUs of Slurm nodes showed load while a GPU job
// held the node and no process of a job or of anyone else was seen on them.
// NVIDIA's daemons hold every GPU and explain nothing, and a program on
// --host-allow is named but explains nothing either. Where not every process
// could be read, what explains the load cannot be told, and that is said apart.
// Rounds with a GPU job are not judged as use outside a job, so this is only
// said. It also returns the time without an explanation by node and device
// number.
func (ix *index) unexplainedLoad() ([]string, map[string]map[int]time.Duration) {
	seen := map[string]map[int][]time.Time{}               // by node and device number
	allowed := map[string]map[int]map[string][]time.Time{} // and by program
	ran := map[[2]string]map[int]bool{}                    // by node and job, -1 for a GPU not known
	read := map[string]bool{}                              // nodes with any process record
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUProcess {
			continue
		}
		read[r.Node] = true
		minors, _ := deviceGPUs(r)
		if r.SlurmJob != "" {
			k := [2]string{r.Node, r.SlurmJob}
			if ran[k] == nil {
				ran[k] = map[int]bool{}
			}
			for _, g := range minors {
				ran[k][g] = true
			}
			// A number read from a name is no proof. A process that names no GPU
			// had none, so an empty list alone says nothing about the others.
			if r.Match == telemetry.MatchPath {
				ran[k][-1] = true
			}
		} else if ok, _ := ix.hostAllowed(r); ok && r.PodUID == "" {
			name := r.Exe
			if name == "" {
				name = r.Comm
			}
			for _, g := range minors {
				if allowed[r.Node] == nil {
					allowed[r.Node] = map[int]map[string][]time.Time{}
				}
				if allowed[r.Node][g] == nil {
					allowed[r.Node][g] = map[string][]time.Time{}
				}
				allowed[r.Node][g][name] = append(allowed[r.Node][g][name], r.Time)
			}
			continue
		} else if _, ok := daemonOf(r); ok {
			continue
		}
		if seen[r.Node] == nil {
			seen[r.Node] = map[int][]time.Time{}
		}
		for _, g := range minors {
			seen[r.Node][g] = append(seen[r.Node][g], r.Time)
		}
	}
	for _, byGPU := range seen {
		for _, at := range byGPU {
			slices.SortFunc(at, time.Time.Compare)
		}
	}
	for _, byGPU := range allowed {
		for _, byName := range byGPU {
			for _, at := range byName {
				slices.SortFunc(at, time.Time.Compare)
			}
		}
	}
	partly := map[string][]time.Time{} // rounds without a complete look at the processes
	for i := range ix.ds.States {
		if r := &ix.ds.States[i]; procUnread(r) {
			partly[r.Node] = append(partly[r.Node], r.Time)
		}
	}
	for i := range ix.ds.Beats {
		r := &ix.ds.Beats[i]
		if s := r.Heartbeat.Sources[telemetry.SourceProc]; s != "" && s != telemetry.StateOK {
			partly[r.Node] = append(partly[r.Node], r.Time)
		}
	}
	for _, at := range partly {
		slices.SortFunc(at, time.Time.Compare)
	}
	within := func(at []time.Time, t time.Time, span time.Duration) bool {
		i, _ := slices.BinarySearchFunc(at, t.Add(-span), time.Time.Compare)
		return i < len(at) && !at[i].After(t.Add(span))
	}
	total, blind, none := map[gpuID]time.Duration{}, map[gpuID]time.Duration{}, map[gpuID]time.Duration{}
	byMinor := map[string]map[int]time.Duration{}
	var named uniq
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUUsage || !r.NoPod || r.Namespace != "" || r.Pod != "" || ix.inventory(r.Node) ||
			r.GPUUtilPercent == nil || *r.GPUUtilPercent < max(unnamedMinUtil, ix.cfg.MinUtil) {
			continue
		}
		if !slices.ContainsFunc(ix.slurmAt(r.Node, r.Time, r.Time), func(j *Job) bool { return j.GPUs != 0 }) {
			continue
		}
		// What is left of a job stays for a while, and so does a process
		// that was sampled a little apart from the GPU.
		near := lingerTime
		if n := ix.nodes[r.Node]; n != nil {
			near = max(near, lingerRounds*n.Interval)
		}
		g, ok := gpuNumber(r)
		// A job that ended just before excuses the GPUs it was seen on, and
		// every GPU where it cannot be told which it had.
		if slices.ContainsFunc(ix.slurmAt(r.Node, r.Time.Add(-near), r.Time), func(j *Job) bool {
			end := jobEnd(j)
			had := ran[[2]string{r.Node, j.ID}]
			return end.Before(r.Time) && r.Time.Sub(end) <= near && (had[g] && ok || had[-1] || !ok && had != nil)
		}) {
			continue
		}
		if ok && within(seen[r.Node][g], r.Time, near) {
			continue
		}
		k := gpuID{r.Node, r.GPU}
		series := ix.series(k)
		worth := series.worth(series.sampleIndex(r.Time))
		if ok {
			// Only some names are listed, so their order must not change.
			for _, name := range slices.Sorted(maps.Keys(allowed[r.Node][g])) {
				if within(allowed[r.Node][g][name], r.Time, near) {
					named.add(SafeText(name))
				}
			}
		}
		if within(partly[r.Node], r.Time, sameRound) {
			blind[k] += worth
			continue
		}
		if !read[r.Node] {
			none[k] += worth
			continue
		}
		total[k] += worth
		if ok {
			if byMinor[r.Node] == nil {
				byMinor[r.Node] = map[int]time.Duration{}
			}
			byMinor[r.Node][g] += worth
		}
	}
	list := func(m map[gpuID]time.Duration) string {
		var out []string
		for k, d := range m {
			out = append(out, fmt.Sprintf("GPU %s of %s for %s in all", SafeText(k.gpu), SafeText(k.node), d.Round(time.Second)))
		}
		return examples(out)
	}
	var out []string
	if len(total) > 0 {
		note := fmt.Sprintf("a GPU showed load while a job held the node, and no job or process was seen that explains it (%s); this is not a finding, since which GPU a job was given is not known", list(total))
		if len(named.first) > 0 {
			note += fmt.Sprintf("; held at those times by a program on --host-allow, which does not explain load: %s", examples(named.first))
		}
		out = append(out, note)
	}
	if len(blind) > 0 {
		out = append(out, fmt.Sprintf("a GPU showed load while a job held the node and not every process of the node could be read, so what explains it cannot be told (%s)", list(blind)))
	}
	if len(none) > 0 {
		out = append(out, fmt.Sprintf("a GPU showed load while a job held the node and no process was recorded on the node, so what explains it cannot be told (%s)", list(none)))
	}
	return out, byMinor
}
