// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func ptr[T any](v T) *T { return &v }

// samples returns one event per kind with every field of every type set.
func samples() []Event {
	base := func(k Kind, src string) Event {
		return Event{SchemaVersion: "1", Kind: k, Source: src, Time: t0, Node: "node-1",
			Tenant: "tenant-a", User: "user-a", Account: "acct-a", JobID: "slurm:42",
			Namespace: "tenant-a", Pod: "job-0", PodUID: "uid-1"}
	}
	job := base(KindJob, "sacct")
	job.Job = &Job{State: "completed", Name: "train", Partition: "gpu", Submit: ptr(t0), Start: ptr(t0.Add(time.Second)),
		End: ptr(t0.Add(time.Hour)), Nodes: []string{"node-1"}, GPUs: 2, CPUs: 8, TimeLimitSeconds: 3600,
		RDMARequested: ptr(false), DeclaredType: "training", AsUser: "user-b"}
	login := base(KindLogin, "sshd")
	login.Login = &Login{Service: "sshd", Method: "publickey", Outcome: "accepted", Source: "192.0.2.7", SourceNet: "192.0.2.0/24", Unverified: true}
	flow := base(KindFlow, "hubble")
	flow.Flow = &Flow{Direction: "egress", Proto: "tcp", SrcIP: "192.0.2.1", DstIP: "198.51.100.2", SrcPort: 40000, DstPort: 443,
		DstClass: "public", DstName: "host.test", OpenSeconds: 10, PeerNamespace: "tenant-b", PeerPod: "p", PeerTenant: "tenant-b",
		Verdict: "forwarded", Bytes: ptr(uint64(0)), BytesReceived: ptr(uint64(0)), Packets: ptr(uint64(3)), Connections: 1, WindowSeconds: 60}
	proc := base(KindProc, "tetragon")
	proc.Proc = &Proc{PID: 10, PPID: 1, UID: ptr(0), Binary: "/usr/bin/python", ParentBinary: "/bin/sh", Cgroup: "kubepods", End: &proc.Time}
	ctr := base(KindRDMACounter, "rdma_sysfs")
	ctr.RDMACounter = &RDMACounter{Device: "mlx5_0", Port: 1, Group: "counters", Name: "port_rcv_data", Value: math.MaxUint64}
	res := base(KindRDMAResource, "rdma_tool")
	res.RDMAResource = &RDMAResource{Device: "mlx5_0", Port: 1, Type: "qp", ID: "17", QPType: "RC", State: "RTS",
		PID: ptr(0), Comm: "ib_write_bw", Kernel: true, SrcAddr: "192.0.2.1", DstAddr: "192.0.2.2", Cgroup: "host", Exe: "/usr/bin/ib_write_bw", ExeVerified: true}
	hb := base(KindHeartbeat, "agent")
	hb.Heartbeat = &Heartbeat{Seq: 1, AgentVersion: "v0", ConfigHash: "abc", BootID: "boot", RunID: "run", Once: true, IntervalSeconds: 15, Sources: map[string]string{"proc": "ok"}}
	use := base(KindUsage, "cgroup")
	use.Usage = &Usage{CPUCores: 1.5, CPULimitCores: ptr(2.0), WindowSeconds: 60}
	return []Event{job, login, flow, proc, ctr, res, hb, use}
}

func write(t *testing.T, evs ...Event) string {
	t.Helper()
	var buf bytes.Buffer
	w := NewWriter(&buf)
	for _, e := range evs {
		if err := w.Write(e); err != nil {
			t.Fatal(err)
		}
	}
	return buf.String()
}

func TestRoundTripEveryKind(t *testing.T) {
	in := samples()
	for i := range in {
		in[i].SchemaVersion = "" // Write fills it
	}
	out, err := ReadAll(strings.NewReader(write(t, in...)))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, samples()) {
		t.Errorf("got %+v", out)
	}
}

// Every field of every sample is set, so the round trip and the schema test
// cover all of them.
func TestSamplesSetEveryField(t *testing.T) {
	seen := map[string]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct || v.Type() == reflect.TypeOf(time.Time{}) {
			return
		}
		for i := range v.NumField() {
			name := v.Type().Name() + "." + v.Type().Field(i).Name
			seen[name] = seen[name] || !v.Field(i).IsZero()
			walk(v.Field(i))
		}
	}
	for _, e := range samples() {
		walk(reflect.ValueOf(e))
	}
	for name, set := range seen {
		if !set {
			t.Errorf("%s is never set", name)
		}
	}
}

func TestWriteNormalizesWithoutTouchingTheCaller(t *testing.T) {
	zone := time.FixedZone("x", 3600)
	e := samples()[0]
	e.Time = t0.In(zone)
	e.Job.Start = ptr(t0.In(zone))
	out := write(t, e)
	if strings.Contains(out, "+01:00") {
		t.Errorf("not UTC: %s", out)
	}
	if e.Time.Location() != zone || e.Job.Start.Location() != zone {
		t.Error("caller's event was changed")
	}
	hb := samples()[6]
	hb.Heartbeat.Sources = nil
	if out := write(t, hb); !strings.Contains(out, `"sources":{}`) {
		t.Errorf("nil sources: %s", out)
	}
	if hb.Heartbeat.Sources != nil {
		t.Error("caller's heartbeat was changed")
	}
}

func TestWriteRejects(t *testing.T) {
	nan := samples()[7]
	nan.Usage.CPUCores = math.NaN()
	long := samples()[0]
	long.Job.Name = strings.Repeat("a", MaxLineBytes)
	var buf bytes.Buffer
	for name, e := range map[string]Event{"invalid": {}, "nan": nan, "too long": long} {
		if err := NewWriter(&buf).Write(e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if buf.Len() != 0 {
		t.Errorf("wrote %d bytes for rejected events", buf.Len())
	}
	if err := NewWriter(failWriter{}).Write(samples()[0]); err == nil {
		t.Error("write error was dropped")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

const goodLine = `{"schemaVersion":"1","kind":"usage","source":"cgroup","time":"2026-03-01T12:00:00Z","usage":{"cpuCores":1,"windowSeconds":60}}`

func TestReadAllRejects(t *testing.T) {
	mod := func(old, new string) string { return strings.Replace(goodLine, old, new, 1) }
	cases := map[string]string{
		"version":            mod(`"schemaVersion":"1"`, `"schemaVersion":"2"`),
		"no version":         mod(`"schemaVersion":"1",`, ``),
		"unknown kind":       mod(`"kind":"usage"`, `"kind":"other"`),
		"bad json":           `{"schemaVersion":`,
		"truncated":          goodLine[:len(goodLine)-1],
		"two objects":        goodLine + goodLine,
		"null":               `null`,
		"array":              `[]`,
		"wrong type":         mod(`"cpuCores":1`, `"cpuCores":"1"`),
		"float overflow":     mod(`"cpuCores":1`, `"cpuCores":1e999`),
		"negative unsigned":  `{"schemaVersion":"1","kind":"heartbeat","source":"agent","time":"2026-03-01T12:00:00Z","heartbeat":{"seq":-1}}`,
		"bad time":           mod(`2026-03-01T12:00:00Z`, `yesterday`),
		"zero time":          mod(`2026-03-01T12:00:00Z`, `0001-01-01T00:00:00Z`),
		"year before zero":   mod(`2026-03-01T12:00:00Z`, `0000-01-01T00:00:00+01:00`),
		"no source":          mod(`"source":"cgroup",`, ``),
		"no payload":         mod(`,"usage":{"cpuCores":1,"windowSeconds":60}`, ``),
		"null payload":       mod(`{"cpuCores":1,"windowSeconds":60}`, `null`),
		"two payloads":       mod(`"usage":`, `"proc":{"pid":1},"usage":`),
		"wrong payload":      mod(`"kind":"usage"`, `"kind":"proc"`),
		"invalid utf-8":      mod(`cgroup`, "cg\xffroup"),
		"bad nested time":    `{"schemaVersion":"1","kind":"job","source":"kube","time":"2026-03-01T12:00:00Z","job":{"end":"0000-01-01T00:00:00+01:00"}}`,
		"deeply nested junk": strings.Repeat("[", 100000),
	}
	for name, line := range cases {
		out, err := ReadAll(strings.NewReader(goodLine + "\n\n" + line + "\n" + goodLine + "\n"))
		if err == nil || !strings.HasPrefix(err.Error(), "line 3: ") {
			t.Errorf("%s: err = %v", name, err)
		}
		if out != nil {
			t.Errorf("%s: returned events with an error", name)
		}
	}
}

func TestReadAllErrorIsShort(t *testing.T) {
	big := strings.Repeat("x", 100000)
	for _, line := range []string{
		strings.Replace(goodLine, "usage", big, 1),
		strings.Replace(goodLine, `"1"`, `"`+big+`"`, 1),
		strings.Replace(goodLine, "2026-03-01T12:00:00Z", big, 1),
	} {
		_, err := ReadAll(strings.NewReader(line))
		if err == nil || len(err.Error()) > 400 {
			t.Errorf("error length %d", len(fmt.Sprint(err)))
		}
	}
}

func TestReadAllAccepts(t *testing.T) {
	for name, in := range map[string]string{
		"empty":           "",
		"blank lines":     "\n  \n",
		"no final EOL":    goodLine,
		"CRLF":            goodLine + "\r\n",
		"unknown field":   strings.Replace(goodLine, `{`, `{"later":1,`, 1),
		"offset to UTC":   strings.Replace(goodLine, "12:00:00Z", "13:00:00+01:00", 1),
		"empty job":       `{"schemaVersion":"1","kind":"job","source":"kube","time":"2026-03-01T12:00:00Z","job":{}}`,
		"unlisted source": strings.Replace(goodLine, "cgroup", "new_source", 1),
	} {
		out, err := ReadAll(strings.NewReader(in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if name == "offset to UTC" && (len(out) != 1 || out[0].Time != t0) {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

// padded returns a valid line of exactly n bytes.
func padded(n int) string {
	line := strings.Replace(goodLine, `{`, `{"pad":"",`, 1)
	return strings.Replace(line, `"pad":"`, `"pad":"`+strings.Repeat("a", n-len(line)), 1)
}

func TestReadAllLineLimit(t *testing.T) {
	for _, eol := range []string{"", "\n", "\r\n"} {
		if _, err := ReadAll(strings.NewReader(padded(MaxLineBytes) + eol)); err != nil {
			t.Errorf("at the limit, eol %q: %v", eol, err)
		}
		for _, n := range []int{MaxLineBytes + 1, MaxLineBytes + 100} {
			_, err := ReadAll(strings.NewReader(goodLine + "\n" + padded(n) + eol))
			if !errors.Is(err, ErrLineTooLong) || !strings.HasPrefix(err.Error(), "line 2: ") {
				t.Errorf("%d bytes, eol %q: %v", n, eol, err)
			}
		}
	}
}

func TestReadAllCountAndSizeLimits(t *testing.T) {
	two := goodLine + "\n\n" + goodLine + "\n"
	if out, err := readAll(strings.NewReader(two), 2, 1<<20, nil); err != nil || len(out) != 2 {
		t.Errorf("at the record limit: %d, %v", len(out), err)
	}
	_, err := readAll(strings.NewReader(two+goodLine), 2, 1<<20, nil)
	if !errors.Is(err, ErrTooManyRecords) || !strings.HasPrefix(err.Error(), "line 4: ") {
		t.Errorf("record limit: %v", err)
	}
	if _, err := readAll(strings.NewReader(two), 10, int64(len(two)), nil); err != nil {
		t.Errorf("at the size limit: %v", err)
	}
	if _, err := readAll(strings.NewReader(two), 10, int64(len(two))-1, nil); !errors.Is(err, ErrInputTooBig) {
		t.Errorf("size limit: %v", err)
	}
}

func TestReadAllReadError(t *testing.T) {
	boom := errors.New("boom")
	_, err := ReadAll(io.MultiReader(strings.NewReader(goodLine+"\n"), iotest.ErrReader(boom)))
	if !errors.Is(err, boom) || !strings.HasPrefix(err.Error(), "line 2: ") {
		t.Errorf("err = %v", err)
	}
}

func TestSortByTimeIsStable(t *testing.T) {
	evs := []Event{{Time: t0.Add(2), Node: "a"}, {Time: t0, Node: "b"}, {Time: t0.Add(2), Node: "c"}, {Time: t0, Node: "d"}}
	SortByTime(evs)
	got := ""
	for _, e := range evs {
		got += e.Node
	}
	if got != "bdac" {
		t.Errorf("order = %s", got)
	}
}

func TestSourceNet(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77":         "192.0.2.0/24",
		"255.255.255.255":    "255.255.255.0/24",
		"2001:db8:1:2::5":    "2001:db8:1::/48",
		"::ffff:192.0.2.77":  "192.0.2.0/24",
		"fe80::1%eth0":       "fe80::/48",
		"":                   "",
		"host.test":          "",
		"192.0.2.1:22":       "",
		"192.0.2.0/24":       "",
		"h:0123456789abcdef": "",
		"192.0.2.256":        "",
	} {
		if got := SourceNet(in); got != want {
			t.Errorf("SourceNet(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassifyIP(t *testing.T) {
	cluster := []netip.Prefix{netip.MustParsePrefix("10.244.0.0/16"), netip.MustParsePrefix("2001:db8:ffff::/48")}
	for in, want := range map[string]string{
		"10.244.1.1": "cluster", "::ffff:10.244.1.1": "cluster", "2001:db8:ffff::1": "cluster",
		"10.1.1.1": "private", "172.16.0.1": "private", "192.168.1.1": "private", "fd00::1": "private",
		"127.0.0.1": "private", "::1": "private", "169.254.1.1": "private", "fe80::1%eth0": "private",
		"100.64.0.1": "private", "100.128.0.1": "public",
		"192.0.2.1": "public", "2001:db8::1": "public", "8.8.8.8": "public",
		"0.0.0.0": "unknown", "::": "unknown", "224.0.0.1": "unknown", "ff02::1": "unknown",
		"255.255.255.255": "unknown", "240.0.0.1": "unknown", "0.1.2.3": "unknown", "host.test": "unknown", "": "unknown",
	} {
		if got := ClassifyIP(in, cluster); got != want {
			t.Errorf("ClassifyIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHashSource(t *testing.T) {
	// RFC 4231 test case 2 starts 5bdcc146bf60754e.
	if got := HashSource([]byte("Jefe"), "what do ya want for nothing?"); got != "h:5bdcc146bf60754e" {
		t.Errorf("got %s", got)
	}
	a, b := HashSource([]byte("k1"), "192.0.2.1"), HashSource([]byte("k2"), "192.0.2.1")
	if a == b || a != HashSource([]byte("k1"), "192.0.2.1") || len(a) != 18 {
		t.Errorf("a=%s b=%s", a, b)
	}
}

func TestTenantMapApply(t *testing.T) {
	m := TenantMap{Namespaces: map[string]string{"ns-a": "tenant-a", "ns-b": "tenant-b"},
		Accounts: map[string]string{"acct-c": "tenant-c"}, Platform: []string{"kube-system"}}
	for name, c := range map[string]struct {
		in         Event
		want, peer string
	}{
		"namespace":           {Event{Namespace: "ns-a"}, "tenant-a", ""},
		"account":             {Event{Account: "acct-c"}, "tenant-c", ""},
		"namespace first":     {Event{Namespace: "ns-b", Account: "acct-c"}, "tenant-b", ""},
		"unknown ns, account": {Event{Namespace: "x", Account: "acct-c"}, "tenant-c", ""},
		"platform":            {Event{Namespace: "kube-system"}, "platform", ""},
		"no overwrite":        {Event{Tenant: "kept", Namespace: "ns-a"}, "kept", ""},
		"unknown":             {Event{Namespace: "x", Account: "y"}, "", ""},
		"peer":                {Event{Flow: &Flow{PeerNamespace: "ns-b"}}, "", "tenant-b"},
		"peer platform":       {Event{Flow: &Flow{PeerNamespace: "kube-system"}}, "", "platform"},
		"peer kept":           {Event{Flow: &Flow{PeerNamespace: "ns-b", PeerTenant: "kept"}}, "", "kept"},
	} {
		e := c.in
		m.Apply(&e)
		peer := ""
		if e.Flow != nil {
			peer = e.Flow.PeerTenant
		}
		if e.Tenant != c.want || peer != c.peer {
			t.Errorf("%s: tenant %q peer %q", name, e.Tenant, peer)
		}
	}
	var zero TenantMap
	e := Event{Namespace: "ns-a"}
	zero.Apply(&e)
	if e.Tenant != "" {
		t.Error("zero map set a tenant")
	}
}

func TestLoadTenantMap(t *testing.T) {
	dir := t.TempDir()
	load := func(body string) (TenantMap, error) {
		p := filepath.Join(dir, "m.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadTenantMap(p)
	}
	m, err := load("namespaces:\n  ns-a: tenant-a\naccounts:\n  acct-a: tenant-a\nplatform: [kube-system]\n")
	want := TenantMap{Namespaces: map[string]string{"ns-a": "tenant-a"}, Accounts: map[string]string{"acct-a": "tenant-a"}, Platform: []string{"kube-system"}}
	if err != nil || !reflect.DeepEqual(m, want) {
		t.Errorf("%+v, %v", m, err)
	}
	if _, err := load(""); err != nil {
		t.Errorf("empty file: %v", err)
	}
	for name, body := range map[string]string{
		"unknown field":  "namespace:\n  a: b\n",
		"duplicate key":  "namespaces:\n  a: b\n  a: c\n",
		"two documents":  "platform: [a]\n---\nplatform: [b]\n",
		"not a map":      "namespaces: [a]\n",
		"empty tenant":   "namespaces:\n  a: \"\"\n",
		"empty account":  "accounts:\n  \"\": t\n",
		"empty platform": "platform: [\"\"]\n",
		"both":           "namespaces:\n  a: t\nplatform: [a]\n",
		"oversized":      "#" + strings.Repeat("a", maxTenantMapBytes),
		"syntax":         "a: b\nc: [\n",
	} {
		if _, err := load(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := load("platform: []\nbogus: 1\n"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("no line number: %v", err)
	}
	for _, p := range []string{filepath.Join(dir, "missing"), dir} {
		if _, err := LoadTenantMap(p); err == nil {
			t.Errorf("%s: accepted", p)
		}
	}
}

type fakeCollector struct{ run Runner }

func (fakeCollector) Name() string { return "agent" }
func (c fakeCollector) Collect(ctx context.Context, _ time.Time) ([]Event, error) {
	_, err := c.run(ctx, "true")
	return nil, err
}

var _ Collector = fakeCollector{}

// --- JSON Schema ---

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../docs/events.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// check validates doc against the subset of JSON Schema that
// docs/events.schema.json uses. An unknown keyword is an error, so nothing in
// the file is silently ignored.
func check(root, s map[string]any, doc any, path string) (errs []string) {
	bad := func(format string, args ...any) { errs = append(errs, path+": "+fmt.Sprintf(format, args...)) }
	obj, isObj := doc.(map[string]any)
	for kw, v := range s {
		switch kw {
		case "$schema", "$id", "$defs", "title", "description", "format", "then":
		case "$ref":
			def := root["$defs"].(map[string]any)[strings.TrimPrefix(v.(string), "#/$defs/")]
			errs = append(errs, check(root, def.(map[string]any), doc, path)...)
		case "type":
			ok := false
			switch v {
			case "object":
				ok = isObj
			case "array":
				_, ok = doc.([]any)
			case "string":
				_, ok = doc.(string)
			case "boolean":
				_, ok = doc.(bool)
			case "number":
				_, ok = doc.(float64)
			case "integer":
				f, isNum := doc.(float64)
				ok = isNum && f == math.Trunc(f)
			}
			if !ok {
				bad("want %v, got %T", v, doc)
			}
		case "const":
			if !reflect.DeepEqual(v, doc) {
				bad("%v is not %v", doc, v)
			}
		case "enum":
			if !slices.Contains(v.([]any), doc) {
				bad("%v is not in %v", doc, v)
			}
		case "minimum":
			if f, ok := doc.(float64); ok && f < v.(float64) {
				bad("%v is below %v", f, v)
			}
		case "required":
			for _, r := range v.([]any) {
				if _, ok := obj[r.(string)]; isObj && !ok {
					bad("missing %v", r)
				}
			}
		case "properties":
			for name, sub := range v.(map[string]any) {
				if child, ok := obj[name]; ok {
					errs = append(errs, check(root, sub.(map[string]any), child, path+"."+name)...)
				}
			}
		case "additionalProperties":
			props, _ := s["properties"].(map[string]any)
			for name, child := range obj {
				if _, ok := props[name]; ok {
					continue
				}
				if sub, ok := v.(map[string]any); ok {
					errs = append(errs, check(root, sub, child, path+"."+name)...)
				} else if v == false {
					bad("unknown property %s", name)
				}
			}
		case "items":
			arr, _ := doc.([]any)
			for i, e := range arr {
				errs = append(errs, check(root, v.(map[string]any), e, fmt.Sprintf("%s[%d]", path, i))...)
			}
		case "allOf":
			for _, sub := range v.([]any) {
				errs = append(errs, check(root, sub.(map[string]any), doc, path)...)
			}
		case "anyOf":
			if !slices.ContainsFunc(v.([]any), func(sub any) bool { return len(check(root, sub.(map[string]any), doc, path)) == 0 }) {
				bad("matches none of anyOf")
			}
		case "not":
			if len(check(root, v.(map[string]any), doc, path)) == 0 {
				bad("matches a forbidden schema")
			}
		case "if":
			if len(check(root, v.(map[string]any), doc, path)) == 0 {
				errs = append(errs, check(root, s["then"].(map[string]any), doc, path)...)
			}
		default:
			bad("the test validator does not know keyword %q", kw)
		}
	}
	return errs
}

func checkJSON(t *testing.T, schema, sub map[string]any, raw []byte) []string {
	t.Helper()
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return check(schema, sub, doc, "$")
}

// Each $defs entry (and the root) must have the fields, types and required set
// of its Go type.
func TestSchemaMatchesTypes(t *testing.T) {
	schema := loadSchema(t)
	defs := schema["$defs"].(map[string]any)
	types := map[string]reflect.Type{}
	var add func(rt reflect.Type)
	add = func(rt reflect.Type) {
		name := strings.ToLower(rt.Name()[:1]) + rt.Name()[1:]
		if strings.HasPrefix(rt.Name(), "RDMA") {
			name = "rdma" + rt.Name()[4:]
		}
		if _, ok := types[name]; ok {
			return
		}
		types[name] = rt
		node := defs[name]
		if rt == reflect.TypeOf(Event{}) {
			node = schema
		}
		m, ok := node.(map[string]any)
		if !ok {
			t.Errorf("schema has no definition %q", name)
			return
		}
		props, _ := m["properties"].(map[string]any)
		var required, fields []string
		for i := range rt.NumField() {
			f := rt.Field(i)
			tag, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			fields = append(fields, tag)
			if !strings.Contains(opts, "omitempty") {
				required = append(required, tag)
			}
			p, ok := props[tag].(map[string]any)
			if !ok {
				t.Errorf("%s.%s is not in the schema", name, tag)
				continue
			}
			checkType(t, name+"."+tag, f.Type, p, add)
		}
		for p := range props {
			if !slices.Contains(fields, p) {
				t.Errorf("schema property %s.%s is not a Go field", name, p)
			}
		}
		var got []string
		list, _ := m["required"].([]any)
		for _, r := range list {
			got = append(got, r.(string))
		}
		sort.Strings(got)
		sort.Strings(required)
		if !slices.Equal(got, required) {
			t.Errorf("%s: required = %v, want %v", name, got, required)
		}
		if m["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties must be false", name)
		}
	}
	add(reflect.TypeOf(Event{}))
	add(reflect.TypeOf(Finding{}))
	for name := range defs {
		if _, ok := types[name]; !ok {
			t.Errorf("schema definition %q has no Go type", name)
		}
	}
	var kinds []any
	for _, e := range samples() {
		kinds = append(kinds, string(e.Kind))
	}
	if got := schema["properties"].(map[string]any)["kind"].(map[string]any)["enum"]; !reflect.DeepEqual(got, kinds) {
		t.Errorf("kind enum = %v, want %v", got, kinds)
	}
}

func checkType(t *testing.T, name string, rt reflect.Type, p map[string]any, add func(reflect.Type)) {
	t.Helper()
	if rt.Kind() == reflect.Pointer {
		rt = rt.Elem()
	}
	want := ""
	switch {
	case rt == reflect.TypeOf(time.Time{}):
		want = "string"
		if p["format"] != "date-time" {
			t.Errorf("%s: want format date-time", name)
		}
	case rt.Kind() == reflect.Struct:
		add(rt)
		ref, _ := p["$ref"].(string)
		def := strings.ToLower(rt.Name()[:1]) + rt.Name()[1:]
		if strings.HasPrefix(rt.Name(), "RDMA") {
			def = "rdma" + rt.Name()[4:]
		}
		if ref != "#/$defs/"+def {
			t.Errorf("%s: $ref = %q", name, ref)
		}
		return
	case rt.Kind() == reflect.String:
		want = "string"
	case rt.Kind() == reflect.Bool:
		want = "boolean"
	case rt.Kind() == reflect.Int, rt.Kind() == reflect.Int64:
		want = "integer"
	case rt.Kind() == reflect.Uint64:
		want = "integer"
		if p["minimum"] != 0.0 {
			t.Errorf("%s: unsigned field needs minimum 0", name)
		}
	case rt.Kind() == reflect.Float64:
		want = "number"
	case rt.Kind() == reflect.Slice:
		want = "array"
		items, _ := p["items"].(map[string]any)
		checkType(t, name+"[]", rt.Elem(), items, add)
	case rt.Kind() == reflect.Map:
		want = "object"
		values, _ := p["additionalProperties"].(map[string]any)
		checkType(t, name+"{}", rt.Elem(), values, add)
	}
	if p["type"] != want {
		t.Errorf("%s: type = %v, want %q", name, p["type"], want)
	}
}

func TestWrittenLinesValidateAgainstSchema(t *testing.T) {
	schema := loadSchema(t)
	for _, line := range strings.Split(strings.TrimSpace(write(t, samples()...)), "\n") {
		for _, e := range checkJSON(t, schema, schema, []byte(line)) {
			t.Error(e)
		}
	}
	f := Finding{ID: "XLR-101", Scenario: "S1", Severity: "low", Category: "abuse", Score: 10, Reason: "r",
		Tenant: "tenant-a", User: "user-a", JobID: "slurm:1", Node: "node-1", Namespace: "n", Pod: "p",
		Layers: []string{"scheduler"}, NotEvaluated: []string{"host"},
		Evidence: []Evidence{{Kind: KindJob, Source: "sacct", Time: t0, Summary: "s"}}, FirstSeen: t0, LastSeen: t0, Count: 1}
	raw, _ := json.Marshal(f)
	def := schema["$defs"].(map[string]any)["finding"].(map[string]any)
	for _, e := range checkJSON(t, schema, def, raw) {
		t.Error(e)
	}
}

func TestSchemaRejects(t *testing.T) {
	schema := loadSchema(t)
	for name, line := range map[string]string{
		"two payloads":  strings.Replace(goodLine, `"usage":`, `"proc":{"pid":1},"usage":`, 1),
		"wrong payload": strings.Replace(goodLine, `"kind":"usage"`, `"kind":"proc"`, 1),
		"unknown kind":  strings.Replace(goodLine, `"kind":"usage"`, `"kind":"other"`, 1),
		"version":       strings.Replace(goodLine, `"schemaVersion":"1"`, `"schemaVersion":"2"`, 1),
		"missing":       `{}`,
	} {
		if len(checkJSON(t, schema, schema, []byte(line))) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDocExamples(t *testing.T) {
	data, err := os.ReadFile("../../docs/events-schema.md")
	if err != nil {
		t.Fatal(err)
	}
	schema := loadSchema(t)
	var lines []string
	in := false
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "```") {
			in = l == "```json"
		} else if in {
			lines = append(lines, l)
			for _, e := range checkJSON(t, schema, schema, []byte(l)) {
				t.Errorf("%s: %s", l, e)
			}
		}
	}
	evs, err := ReadAll(strings.NewReader(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[Kind]bool{}
	for _, e := range evs {
		kinds[e.Kind] = true
	}
	if len(kinds) != len(samples()) {
		t.Errorf("examples cover %d kinds, want %d", len(kinds), len(samples()))
	}
}

func FuzzReadAll(f *testing.F) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	for _, e := range samples() {
		buf.Reset()
		if err := w.Write(e); err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Clone(buf.Bytes()))
	}
	f.Add([]byte(goodLine + "\n\n{"))
	f.Add([]byte("null\n\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		evs, err := ReadAll(bytes.NewReader(data))
		if err != nil {
			if !strings.HasPrefix(err.Error(), "line ") {
				t.Fatalf("no line number: %v", err)
			}
			return
		}
		encode := func(evs []Event) ([]byte, error) {
			var out bytes.Buffer
			w := NewWriter(&out)
			for _, e := range evs {
				if err := w.Write(e); err != nil {
					return nil, err
				}
			}
			return out.Bytes(), nil
		}
		first, err := encode(evs)
		if errors.Is(err, ErrLineTooLong) { // escaping can make a line longer
			return
		}
		if err != nil {
			t.Fatalf("read but cannot write: %v", err)
		}
		again, err := ReadAll(bytes.NewReader(first))
		if err != nil {
			t.Fatalf("written but cannot read: %v", err)
		}
		second, err := encode(again)
		if err != nil || !bytes.Equal(first, second) {
			t.Fatalf("round trip differs (%v):\n%s\n%s", err, first, second)
		}
	})
}
