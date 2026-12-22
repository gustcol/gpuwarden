// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Metrics is a tiny counter and gauge registry that renders the Prometheus
// text format. It covers the agent's own health only.
type Metrics struct {
	mu     sync.Mutex
	values map[string]float64 // key: name + rendered labels
	gauges map[string]bool
}

// NewMetrics returns an empty registry.
func NewMetrics() *Metrics {
	return &Metrics{values: map[string]float64{}, gauges: map[string]bool{}}
}

func seriesKey(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	ks := make([]string, 0, len(labels))
	for k := range labels {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	parts := make([]string, len(ks))
	for i, k := range ks {
		parts[i] = fmt.Sprintf("%s=%q", k, labels[k])
	}
	return name + "{" + strings.Join(parts, ",") + "}"
}

// Inc adds 1 to a counter.
func (m *Metrics) Inc(name string, labels map[string]string) {
	m.mu.Lock()
	m.values[seriesKey(name, labels)]++
	m.mu.Unlock()
}

// SetGauge sets a gauge.
func (m *Metrics) SetGauge(name string, v float64) {
	m.mu.Lock()
	m.values[name] = v
	m.gauges[name] = true
	m.mu.Unlock()
}

// Render returns the text exposition.
func (m *Metrics) Render() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.values))
	for k := range m.values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	typed := map[string]bool{}
	for _, k := range keys {
		name := k
		if i := strings.IndexByte(k, '{'); i >= 0 {
			name = k[:i]
		}
		if !typed[name] {
			typed[name] = true
			t := "counter"
			if m.gauges[name] {
				t = "gauge"
			}
			fmt.Fprintf(&b, "# TYPE %s %s\n", name, t)
		}
		fmt.Fprintf(&b, "%s %g\n", k, m.values[k])
	}
	return b.String()
}

// Handler serves /metrics.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprint(w, m.Render())
	})
}
