// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"io"
	"maps"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// The metric names, the "cpu" and "interface" labels and the per sample
// timestamps are those of cAdvisor's exporter, which the kubelet serves at
// /metrics/cadvisor:
// https://github.com/google/cadvisor/blob/v0.52.1/metrics/prometheus.go
// The quota is written only when the cgroup has one. The test files are cut
// from the answers of a kubelet 1.37 in a kind cluster.
const (
	mCPU    = "container_cpu_usage_seconds_total"
	mQuota  = "container_spec_cpu_quota"
	mPeriod = "container_spec_cpu_period"
	mTx     = "container_network_transmit_bytes_total"
)

type seriesKey struct{ ns, pod, id string }

type ifaceKey struct {
	seriesKey
	iface string
}

// Cadvisor collects saved answers of /metrics/cadvisor of one node. Add at
// least two, taken at different times, and then call Events.
type Cadvisor struct {
	Stats Stats
	cpu   map[seriesKey]map[int64]map[string]float64 // by timestamp in ms, by cpu label
	tx    map[ifaceKey]map[int64]float64
	limit map[seriesKey]map[int64]float64 // cores, by timestamp of the usage sample
	n     int
}

// NewCadvisor returns an empty collection.
func NewCadvisor() *Cadvisor {
	return &Cadvisor{cpu: map[seriesKey]map[int64]map[string]float64{}, tx: map[ifaceKey]map[int64]float64{}, limit: map[seriesKey]map[int64]float64{}}
}

// Add reads one saved answer. A file that is not a whole answer is counted
// and none of it is used: cut before the limits it would show pods without
// one.
func (c *Cadvisor) Add(r io.Reader) error {
	one := NewCadvisor()
	one.n = c.n
	cpu, after, err := one.read(r)
	for why, n := range one.Stats.NotJudged {
		for range n {
			c.Stats.skip(why)
		}
	}
	if err != nil {
		return err
	}
	if !cpu || !after {
		c.Stats.skip("a file that is not a whole answer of /metrics/cadvisor (no CPU samples, or it ends before the CPU limits do), so none of it was used")
		return nil
	}
	c.n = one.n
	for k, stamps := range one.cpu {
		if c.cpu[k] == nil {
			c.cpu[k] = map[int64]map[string]float64{}
		}
		maps.Copy(c.cpu[k], stamps)
	}
	for k, v := range one.tx {
		if c.tx[k] == nil {
			c.tx[k] = map[int64]float64{}
		}
		maps.Copy(c.tx[k], v)
	}
	for k, v := range one.limit {
		if c.limit[k] == nil {
			c.limit[k] = map[int64]float64{}
		}
		maps.Copy(c.limit[k], v)
	}
	return nil
}

// read parses one answer into c. cpu says that it holds CPU samples, and
// after that it holds a metric that sorts behind the CPU quota. The
// Prometheus client writes the metrics sorted by name, so the limits are then
// all there:
// https://github.com/prometheus/client_golang/blob/main/prometheus/internal/metric.go
func (c *Cadvisor) read(r io.Reader) (cpu, after bool, err error) {
	quota, period := map[seriesKey]float64{}, map[seriesKey]float64{}
	seen := map[seriesKey][]int64{}
	err = lines(r, &c.Stats, func(line string) error {
		if strings.HasPrefix(line, "machine_") {
			after = true
		}
		if !strings.HasPrefix(line, "container_") {
			return nil
		}
		if m, _, _ := strings.Cut(line, "{"); m > mQuota {
			after = true
		}
		cpu = cpu || strings.HasPrefix(line, mCPU+"{")
		name, rest, ok := strings.Cut(line, "{")
		if !ok || (name != mCPU && name != mQuota && name != mPeriod && name != mTx) {
			return nil
		}
		labels, rest, ok := parseLabels(rest)
		fields := strings.Fields(rest)
		if !ok || len(fields) < 1 || len(fields) > 2 {
			c.Stats.skip("a metric line that cannot be read")
			return nil
		}
		k := seriesKey{labels["namespace"], labels["pod"], labels["id"]}
		if k.ns == "" || k.pod == "" {
			return nil // not a pod
		}
		if !kubeName(k.ns) || !kubeName(k.pod) || k.id == "" || len(k.id) > 1024 {
			c.Stats.skip("a metric line with a name that Kubernetes would not accept")
			return nil
		}
		// The pod's own cgroup has no container, name or image. A container,
		// the sandbox included, has them. The network is counted per pod
		// whatever the series.
		pod := labels["container"] == "" && labels["name"] == "" && labels["image"] == ""
		if name != mTx {
			if !pod {
				return nil
			}
			if _, own := podCgroup(k.id); !own {
				c.Stats.skip(notPodsOwn)
				return nil
			}
		} else if _, own := seriesUID(k.id); !own {
			c.Stats.skip(notPodsOwn)
			return nil
		}
		v, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(v) || v < 0 || v > 1e18 {
			c.Stats.skip("a metric value that is not a usable number")
			return nil
		}
		switch name {
		case mQuota:
			quota[k] = v
			return nil
		case mPeriod:
			period[k] = v
			return nil
		}
		var ts int64
		if len(fields) == 2 {
			ts, err = strconv.ParseInt(fields[1], 10, 64)
		}
		if len(fields) != 2 || err != nil || ts <= 0 || ts > 1<<50 {
			c.Stats.skip("a sample without a usable timestamp")
			return nil
		}
		if c.n++; c.n > maxSeries {
			return errTooBig
		}
		if name == mTx {
			iface := labels["interface"]
			if iface == "lo" {
				return nil
			}
			ik := ifaceKey{k, iface}
			if c.tx[ik] == nil {
				c.tx[ik] = map[int64]float64{}
			}
			c.tx[ik][ts] = v
			return nil
		}
		if c.cpu[k] == nil {
			c.cpu[k] = map[int64]map[string]float64{}
		}
		if c.cpu[k][ts] == nil {
			c.cpu[k][ts] = map[string]float64{}
			seen[k] = append(seen[k], ts)
		}
		c.cpu[k][ts][labels["cpu"]] = v
		return nil
	})
	for k, stamps := range seen {
		q, p := quota[k], period[k]
		if q <= 0 || p <= 0 {
			continue
		}
		if c.limit[k] == nil {
			c.limit[k] = map[int64]float64{}
		}
		for _, ts := range stamps {
			c.limit[k][ts] = q / p
		}
	}
	return cpu, after, err
}

const notPodsOwn = "a series labeled as a pod whose id is not that pod's own cgroup"

// seriesUID takes the id of a pod's cgroup, or of the sandbox or a container
// directly below it, which report the network of the pod.
func seriesUID(id string) (string, bool) {
	if uid, ok := podCgroup(id); ok {
		return uid, true
	}
	i := strings.LastIndexByte(id, '/')
	if i < 0 || podLikeRe.MatchString(id[i+1:]) {
		return "", false
	}
	return podCgroup(id[:i])
}

// Events returns a usage record for every pod and stretch between two of its
// samples, and a flow record with the bytes it sent. A counter that went back
// gives no record for that stretch.
func (c *Cadvisor) Events(node string) []events.Event {
	two := false
	for _, stamps := range c.cpu {
		two = two || len(stamps) > 1
	}
	if len(c.cpu) > 0 && !two {
		c.Stats.skip("no series has two samples, so nothing is known about CPU use (answers taken at two different times are needed)")
	}
	var out []events.Event
	for _, k := range sortedKeys(c.cpu, func(a, b seriesKey) bool { return a.less(b) }) {
		samples := map[int64]float64{}
		for ts, cpus := range c.cpu[k] {
			for _, v := range cpus {
				samples[ts] += v
			}
		}
		c.each(samples, func(from, to int64, d, secs float64) {
			u := &events.Usage{CPUCores: d / secs, WindowSeconds: int(math.Round(secs))}
			if l, ok := c.limit[k][to]; ok {
				u.CPULimitCores = &l
			}
			e := podEvent(node, k, events.KindUsage, to)
			e.Usage = u
			out = append(out, e)
		})
	}
	// Interfaces of one series are added up. The pod's cgroup and its sandbox
	// can both report the same network, so the series that sent most counts.
	type window struct {
		ns, pod  string
		from, to int64
	}
	sent := map[window]map[string]float64{}
	ids := map[window]seriesKey{}
	for _, k := range sortedKeys(c.tx, func(a, b ifaceKey) bool {
		if a.seriesKey != b.seriesKey {
			return a.seriesKey.less(b.seriesKey)
		}
		return a.iface < b.iface
	}) {
		c.each(c.tx[k], func(from, to int64, d, _ float64) {
			w := window{k.ns, k.pod, from, to}
			if sent[w] == nil {
				sent[w], ids[w] = map[string]float64{}, k.seriesKey
			}
			sent[w][k.id] += d
		})
	}
	for _, w := range sortedKeys(sent, func(a, b window) bool {
		switch {
		case a.ns != b.ns:
			return a.ns < b.ns
		case a.pod != b.pod:
			return a.pod < b.pod
		case a.to != b.to:
			return a.to < b.to
		}
		return a.from < b.from
	}) {
		most := 0.0
		for _, v := range sent[w] {
			most = math.Max(most, v)
		}
		b := uint64(most)
		e := podEvent(node, ids[w], events.KindFlow, w.to)
		e.Flow = &events.Flow{Direction: "egress", DstClass: "unknown", Bytes: &b,
			WindowSeconds: int(math.Round(float64(w.to-w.from) / 1000))}
		out = append(out, e)
	}
	return out
}

// each calls f for every pair of samples that follow each other.
func (c *Cadvisor) each(samples map[int64]float64, f func(from, to int64, delta, secs float64)) {
	stamps := sortedKeys(samples, func(a, b int64) bool { return a < b })
	if len(stamps) < 2 {
		c.Stats.note("series with one sample only, so nothing is known about them")
		return
	}
	for i := 1; i < len(stamps); i++ {
		from, to := stamps[i-1], stamps[i]
		secs := float64(to-from) / 1000
		d := samples[to] - samples[from]
		switch {
		case d < 0:
			c.Stats.skip("a counter went back (a restart), so the stretch is unknown")
		case secs < 1 || secs > maxWindow.Seconds():
			c.Stats.skip("two samples less than a second or more than a day apart")
		default:
			f(from, to, d, secs)
		}
	}
}

func podEvent(node string, k seriesKey, kind events.Kind, ms int64) events.Event {
	uid, _ := seriesUID(k.id)
	return events.Event{Kind: kind, Source: "cadvisor", Time: time.UnixMilli(ms).UTC(), Node: node,
		Namespace: k.ns, Pod: k.pod, PodUID: uid}
}

func (a seriesKey) less(b seriesKey) bool {
	switch {
	case a.ns != b.ns:
		return a.ns < b.ns
	case a.pod != b.pod:
		return a.pod < b.pod
	}
	return a.id < b.id
}

func sortedKeys[K comparable, V any](m map[K]V, less func(a, b K) bool) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return less(out[i], out[j]) })
	return out
}

// parseLabels reads `name="value",...}` of the Prometheus text format and
// returns what follows the brace.
func parseLabels(s string) (map[string]string, string, bool) {
	out := map[string]string{}
	for {
		s = strings.TrimLeft(s, ", ")
		if rest, ok := strings.CutPrefix(s, "}"); ok {
			return out, rest, true
		}
		name, rest, ok := strings.Cut(s, `="`)
		if !ok || len(out) >= 100 {
			return nil, "", false
		}
		var v strings.Builder
		i := 0
		for ; i < len(rest) && rest[i] != '"'; i++ {
			if rest[i] == '\\' && i+1 < len(rest) {
				i++
				if rest[i] == 'n' {
					v.WriteByte('\n')
					continue
				}
			}
			v.WriteByte(rest[i])
		}
		if i >= len(rest) {
			return nil, "", false
		}
		if _, twice := out[name]; twice {
			return nil, "", false
		}
		out[name], s = v.String(), rest[i+1:]
	}
}

// kubeName accepts what Kubernetes accepts as a namespace or pod name.
func kubeName(s string) bool {
	return s != "" && len(s) <= 253 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789-.") == ""
}
