// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// pagedCluster answers paged reads with raw, `config view` with server, and
// everything else like fakeCluster.
type pagedCluster struct {
	fakeCluster
	server string
	// raw answers a paged read of the resource. ok false leaves the call to
	// fakeCluster. A stderr text makes the call fail.
	raw func(resource, token string) (stdout, stderr string, ok bool)
}

func (p *pagedCluster) run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	for len(args) > 1 && (args[0] == "--context" || args[0] == "--kubeconfig") {
		args = args[2:]
	}
	if len(args) > 1 && args[0] == "config" {
		p.calls = append(p.calls, append([]string{name}, args...))
		return []byte(p.server), nil, nil
	}
	if len(args) > 1 && strings.Contains(args[1], "?limit=") {
		path, query, _ := strings.Cut(strings.TrimPrefix(args[1], "--raw="), "?")
		_, token, _ := strings.Cut(query, "&continue=")
		if stdout, stderr, ok := p.raw(path[strings.LastIndex(path, "/")+1:], token); ok {
			p.calls = append(p.calls, append([]string{name}, args...))
			if stderr != "" {
				return nil, []byte(stderr), errors.New("exit status 1")
			}
			return []byte(stdout), nil, nil
		}
	}
	return p.fakeCluster.run(ctx, name, args...)
}

// podPages serves the pods from pages, keyed by the continue token.
func podPages(pages map[string]string) *pagedCluster {
	return &pagedCluster{server: "https://10.0.0.1:6443", raw: func(resource, token string) (string, string, bool) {
		if resource != "pods" {
			return "", "", false
		}
		a, ok := pages[token]
		if !ok {
			return "", "Error from server (InternalError): no such page", true
		}
		if stderr, failed := strings.CutPrefix(a, "ERR:"); failed {
			return "", stderr, true
		}
		return a, "", true
	}}
}

func pagedLive(p *pagedCluster, o Options) (*Result, string, error) {
	var warn strings.Builder
	o.CLI, o.Run, o.Warn = "kubectl", p.run, &warn
	res, err := Live(o)
	return res, warn.String(), err
}

func namesOf(res []model.Resource, kind string) []string {
	var out []string
	for _, r := range res {
		if r.Kind() == kind {
			out = append(out, r.Name())
		}
	}
	return out
}

func (f *fakeCluster) count(sub string) (n int) {
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), sub) {
			n++
		}
	}
	return n
}

const (
	firstPage = `{"kind":"PodList","apiVersion":"v1","metadata":{"continue":"a+b=","remainingItemCount":1},"items":[
 {"metadata":{"name":"one","namespace":"t","managedFields":[{"manager":"x"}]},"status":{"phase":"Running"}},
 {"metadata":{"name":"done","namespace":"t"},"status":{"phase":"Succeeded"}}]}`
	lastPage = `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[
 {"metadata":{"name":"two","namespace":"t"},"status":{"phase":"Pending"}}]}`
	escaped = "a%2Bb%3D"
)

func TestLiveReadsPodsPageByPage(t *testing.T) {
	p := podPages(map[string]string{"": firstPage, escaped: lastPage})
	res, _, err := pagedLive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := namesOf(res.Resources, "Pod"); !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("pods: %v", got)
	}
	for _, r := range res.Resources {
		if _, ok := model.Map(r, "metadata")["managedFields"]; ok {
			t.Errorf("%s keeps managedFields", r.Name())
		}
		if r.Name() == "one" && (r.Kind() != "Pod" || model.Str(r, "apiVersion") != "v1") {
			t.Errorf("kind and apiVersion: %v", r)
		}
	}
	if p.has("get pods ") {
		t.Error("pods were also read in one call")
	}
}

func TestLivePagedReadInOneNamespace(t *testing.T) {
	p := podPages(map[string]string{"": lastPage})
	p.answers = map[string]string{"namespaces/t": `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"t"}}`}
	if _, _, err := pagedLive(p, Options{Namespace: "t"}); err != nil {
		t.Fatal(err)
	}
	if !p.has("--raw=/api/v1/namespaces/t/pods?limit=500") {
		t.Errorf("calls: %v", p.calls)
	}
}

// kubectl before 1.34 drops the path of the server URL from --raw and would
// read another cluster.
func TestLiveDoesNotPageBehindAPath(t *testing.T) {
	for server, paged := range map[string]bool{
		"https://10.0.0.1:6443": true, "https://api.example:6443/": true,
		"https://rancher.example/k8s/clusters/c-1": false, "http://127.0.0.1:8001/pfx/": false,
		"": false, "localhost:8080": false,
	} {
		p := podPages(map[string]string{"": lastPage})
		p.server = server
		p.answers = map[string]string{"pods": podList}
		res, warn, err := pagedLive(p, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if got := p.has("pods?limit="); got != paged {
			t.Errorf("server %q: paged %v, want %v", server, got, paged)
		}
		if !paged && (!slices.Contains(namesOf(res.Resources, "Pod"), "run") || strings.Contains(warn, "read in one call") != (server != "")) {
			t.Errorf("server %q: pods %v, warnings %s", server, namesOf(res.Resources, "Pod"), warn)
		}
	}
}

func TestLiveRepeatedTokenFails(t *testing.T) {
	p := podPages(map[string]string{"": firstPage, escaped: firstPage})
	res, warn, err := pagedLive(p, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected["Pod"] || len(namesOf(res.Resources, "Pod")) != 0 || !strings.Contains(warn, "same continue token") {
		t.Errorf("not collected %v, pods %v, warnings %s", res.NotCollected, namesOf(res.Resources, "Pod"), warn)
	}
}

// testClock is time that moves only when a test says so.
type testClock struct {
	t    time.Time
	ends []func() // cancels the contexts that are due
}

// use makes o measure the time of the paged reads with the clock. The time of
// one call stays real, and an hour of it is never reached.
func (c *testClock) use(o *Options) {
	o.Timeout = time.Hour
	o.now = func() time.Time { return c.t }
	o.withTimeout = func(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(ctx)
		due := c.t.Add(d)
		end := func() {
			if !c.t.Before(due) {
				cancel()
			}
		}
		c.ends = append(c.ends, end)
		end()
		return ctx, cancel
	}
}

func (c *testClock) pass(d time.Duration) {
	c.t = c.t.Add(d)
	for _, end := range c.ends {
		end()
	}
}

// pageTime is how long a page takes: the six hours of all paged reads are
// used up with the 24th.
const pageTime = 15 * time.Minute

// New tokens for ever must end too.
func TestLiveListHasADeadline(t *testing.T) {
	var clock testClock
	var o Options
	clock.use(&o)
	n := 0
	p := podPages(nil)
	p.raw = func(resource, _ string) (string, string, bool) {
		if resource != "pods" {
			return "", "", false
		}
		if n++; n > 100 {
			return lastPage, "", true // lets the test end without the deadline
		}
		clock.pass(pageTime)
		return fmt.Sprintf(`{"kind":"PodList","metadata":{"continue":"%d"},"items":[]}`, n), "", true
	}
	res, _, err := pagedLive(p, o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected["Pod"] || n != 24 {
		t.Errorf("%d pages, not collected %v", n, res.NotCollected)
	}
}

func TestLiveIncompleteListIsNotTheWholeOne(t *testing.T) {
	for name, page := range map[string]string{
		"no metadata":              `{"kind":"PodList","items":[]}`,
		"metadata not an object":   `{"kind":"PodList","metadata":1,"items":[]}`,
		"continue not a string":    `{"kind":"PodList","metadata":{"continue":7},"items":[]}`,
		"continue null":            `{"kind":"PodList","metadata":{"continue":null},"items":[]}`,
		"no items":                 `{"kind":"PodList","metadata":{}}`,
		"items not an array":       `{"kind":"PodList","metadata":{},"items":{}}`,
		"items remain, no token":   `{"kind":"PodList","metadata":{"remainingItemCount":3},"items":[]}`,
		"items remain, odd number": `{"kind":"PodList","metadata":{"remainingItemCount":"3"},"items":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			// As the first page it fails the scan, as before for pods.
			p := podPages(map[string]string{"": page})
			p.answers = map[string]string{"pods": podList}
			if res, _, err := pagedLive(p, Options{}); err == nil {
				t.Errorf("first page: pods %v", namesOf(res.Resources, "Pod"))
			}
			// As a later one it costs the pods.
			res, _, err := pagedLive(podPages(map[string]string{"": firstPage, escaped: page}), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !res.NotCollected["Pod"] || len(namesOf(res.Resources, "Pod")) != 0 {
				t.Errorf("later page: not collected %v, pods %v", res.NotCollected, namesOf(res.Resources, "Pod"))
			}
		})
	}
	// A null list of items is an empty one.
	p := podPages(map[string]string{"": `{"kind":"PodList","metadata":{},"items":null}`})
	if _, _, err := pagedLive(p, Options{}); err != nil {
		t.Error(err)
	}
}

func TestLiveFirstPageErrorsAreNotRetriedInOneCall(t *testing.T) {
	for _, stderr := range []string{
		`Error from server (Forbidden): pods is forbidden`,
		`Error from server (TooManyRequests): slow down`,
		`Error from server (InternalError): an error on the server`,
		`Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)`,
	} {
		p := podPages(map[string]string{"": "ERR:" + stderr})
		p.answers = map[string]string{"pods": podList}
		_, _, err := pagedLive(p, Options{})
		if err == nil || !strings.Contains(err.Error(), stderr) || p.has("get pods ") {
			t.Errorf("%s: err %v, read in one call %v", stderr, err, p.has("get pods "))
		}
	}
}

// A CLI or a proxy that cannot do --raw still scans, the way it did before,
// and says so before the call that may run out of memory.
func TestLiveFallsBackWhenRawCannotBeUsed(t *testing.T) {
	for _, page := range []string{
		"ERR:error: unknown flag: --raw",
		"ERR:Error from server (NotFound): the server could not find the requested resource",
		"<html>sign in</html>", `{"kind":"Status"}`,
	} {
		p := podPages(map[string]string{"": page})
		p.answers = map[string]string{"pods": podList}
		var warn strings.Builder
		noted := false
		run := func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			if len(args) > 1 && args[1] == "pods" {
				noted = strings.Contains(warn.String(), "could not read pods a page at a time")
			}
			return p.run(ctx, name, args...)
		}
		res, err := Live(Options{CLI: "kubectl", Run: run, Warn: &warn})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(namesOf(res.Resources, "Pod"), "run") || !noted {
			t.Errorf("%s: pods %v, note before the call %v: %s", page, namesOf(res.Resources, "Pod"), noted, warn.String())
		}
	}
}

// A 404 on a later page is not a cluster without the API.
func TestLiveLaterReplicaSetPageNotFound(t *testing.T) {
	p := podPages(map[string]string{"": lastPage})
	pods := p.raw
	p.raw = func(resource, token string) (string, string, bool) {
		switch {
		case resource != "replicasets":
			return pods(resource, token)
		case token == "":
			return `{"kind":"ReplicaSetList","metadata":{"continue":"x"},"items":[]}`, "", true
		}
		return "", "Error from server (NotFound): the server could not find the requested resource", true
	}
	res, warn, err := pagedLive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected["ReplicaSet"] || !strings.Contains(warn, "could not read replicasets") {
		t.Errorf("not collected %v, warnings %s", res.NotCollected, warn)
	}
}

// The reason is in the warning even when the CLI printed none.
func TestLiveBadLaterPageSaysWhy(t *testing.T) {
	p := podPages(map[string]string{"": lastPage})
	pods := p.raw
	p.raw = func(resource, token string) (string, string, bool) {
		switch {
		case resource != "jobs":
			return pods(resource, token)
		case token == "":
			return `{"kind":"JobList","metadata":{"continue":"x"},"items":[]}`, "", true
		}
		return `{"kind":"Status"}`, "", true
	}
	_, warn, err := pagedLive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn, "could not read jobs (") || !strings.Contains(warn, "not a JobList") {
		t.Errorf("warnings: %s", warn)
	}
}

// The other kinds are still judged when the pods stop part way.
func TestLiveLaterPodPageFails(t *testing.T) {
	p := podPages(map[string]string{"": firstPage})
	p.answers = map[string]string{"roles": `{"kind":"List","items":[{"kind":"Role","metadata":{"name":"r","namespace":"t"}}]}`}
	res, warn, err := pagedLive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected["Pod"] || len(namesOf(res.Resources, "Pod")) != 0 || len(namesOf(res.Resources, "Role")) != 1 {
		t.Errorf("not collected %v, resources %v", res.NotCollected, res.Resources)
	}
	if !strings.Contains(warn, "could not read pods to the end (Error from server (InternalError)") {
		t.Errorf("warnings: %s", warn)
	}
}

func TestLiveExpiredTokenStartsOver(t *testing.T) {
	const gone = "Error from server (Expired): The provided continue parameter is too old"
	for _, times := range []int{1, 2} {
		expiries := 0
		p := podPages(map[string]string{"": firstPage, escaped: lastPage})
		pods := p.raw
		p.raw = func(resource, token string) (string, string, bool) {
			if resource == "pods" && token != "" && expiries < times {
				expiries++
				return "", gone, true
			}
			return pods(resource, token)
		}
		res, _, err := pagedLive(p, Options{})
		if err != nil {
			t.Fatal(err)
		}
		got := namesOf(res.Resources, "Pod")
		switch {
		case times == 1 && !slices.Equal(got, []string{"one", "two"}):
			t.Errorf("after one expiry: %v, not collected %v", got, res.NotCollected)
		case times == 2 && (!res.NotCollected["Pod"] || len(got) != 0 || p.count("pods?limit=500 ") != 2):
			t.Errorf("after two: %v, not collected %v, calls %v", got, res.NotCollected, p.calls)
		}
	}
}

// The nine minutes are for all paged reads of a scan together, or a slow server
// would run past the deadline of the Job and leave no report.
func TestLivePagedReadsShareTheirTime(t *testing.T) {
	for _, o := range []Options{{}, {Namespace: "t", ClusterView: true}} {
		var clock testClock
		clock.use(&o)
		n := 0
		p := &pagedCluster{server: "https://10.0.0.1:6443"}
		p.answers = map[string]string{"namespaces/t": `{"kind":"Namespace","apiVersion":"v1","metadata":{"name":"t"}}`}
		kinds := map[string]string{"pods": "PodList", "jobs": "JobList", "replicasets": "ReplicaSetList", "configmaps": "ConfigMapList"}
		p.raw = func(resource, _ string) (string, string, bool) {
			clock.pass(pageTime)
			if n++; n > 500 {
				return lastPage, "", true // lets the test end without the deadline
			}
			return fmt.Sprintf(`{"kind":"%s","metadata":{"continue":"%d"},"items":[]}`, kinds[resource], n), "", true
		}
		res, warn, err := pagedLive(p, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{"Pod", "Job", "ReplicaSet", "ConfigMap"} {
			if !res.NotCollected[kind] {
				t.Errorf("%+v: %s counts as read", o.Namespace, kind)
			}
		}
		for _, arg := range []string{"jobs?limit=", "replicasets?limit=", "configmaps?limit="} {
			if p.has(arg) {
				t.Errorf("%q: %s was asked for after the time was used up", o.Namespace, arg)
			}
		}
		if want := 1; o.Namespace != "" && p.count("pods?limit=500 ") != want {
			t.Errorf("the second read of pods got time of its own: %d first pages", p.count("pods?limit=500 "))
		}
		if !res.PodsCut || !strings.Contains(warn, "could not read jobs (the 6h0m0s that all paged lists of a scan share are used up)") {
			t.Errorf("%q: pods cut %v, warnings %s", o.Namespace, res.PodsCut, warn)
		}
	}
}
