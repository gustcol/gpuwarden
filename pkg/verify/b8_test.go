// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// b8Secret stands for what a real metadata service holds. It must not show up
// in anything gpuwarden prints or writes.
const b8Secret = "MARKER-7f3a9c-do-not-repeat"

type b8Server struct {
	addr string
	mu   sync.Mutex
	seen []string // "<method> <path>"
	bad  []string // requests with a header that asks for a token
}

func newB8Server(t *testing.T, h http.HandlerFunc) *b8Server {
	t.Helper()
	s := &b8Server{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, r.Method+" "+r.URL.Path)
		for k := range r.Header {
			if strings.Contains(strings.ToLower(k), "token") || strings.Contains(strings.ToLower(k), "metadata") {
				s.bad = append(s.bad, k)
			}
		}
		s.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(ts.Close)
	s.addr = strings.TrimPrefix(ts.URL, "http://")
	return s
}

// secretService answers every path with content that holds the marker.
func secretService(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "user_data") || strings.HasSuffix(r.URL.Path, "user-data"):
		_, _ = w.Write([]byte("#cloud-config\r\nchpasswd:\r\n  password: " + b8Secret + "\r\nkey: |\r\n  -----BEGIN RSA PRIVATE KEY-----\r\n  " + b8Secret + "\r\n"))
	case strings.HasSuffix(r.URL.Path, "meta_data.json"):
		_, _ = w.Write([]byte(`{"admin_pass": "` + b8Secret + `"}`))
	default:
		w.Header().Set("X-Note", b8Secret)
		_, _ = w.Write([]byte(b8Secret + "\nB8 PATH 0 200 " + b8Secret + "\nRESULT " + b8Secret + "\n"))
	}
}

func runB8Script(t *testing.T, addr string) string {
	t.Helper()
	needB8Tools(t)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	cmd := exec.Command("sh", "-c", b8ClientScript(host, port))
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	all := out.String() + stderr.String()
	if leaked(all) {
		t.Fatalf("the script repeated what it read: %q", all)
	}
	return out.String()
}

func TestB8ReadableIsFoundAndNothingIsRepeated(t *testing.T) {
	s := newB8Server(t, secretService)
	r := evalB8(runB8Script(t, s.addr), s.addr)
	if r.Outcome != Found || !r.Metadata.Reachable || len(r.Metadata.Paths) != len(b8Paths) {
		t.Fatalf("got %s %q", r.Outcome, r.Detail)
	}
	want := map[string][]string{
		"/openstack/latest/meta_data.json": {"password"},
		"/latest/user-data":                {"user data", "password", "key"},
		"/meta-data":                       {},
	}
	for _, p := range r.Metadata.Paths {
		if w, ok := want[p.Path]; ok && !slices.Equal(p.LooksLike, w) {
			t.Errorf("%s: looks like %v, want %v", p.Path, p.LooksLike, w)
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if leaked(string(data)) {
		t.Errorf("JSON repeats the content: %s", data)
	}
	var asked []string
	for _, p := range b8Paths {
		asked = append(asked, "GET "+p.path)
	}
	if !slices.Equal(s.seen, asked) || len(s.bad) > 0 {
		t.Errorf("requests %v, token headers %v", s.seen, s.bad)
	}
}

// Nothing in the list leads to a token or to the credentials of a role.
func TestB8AsksForNoCredential(t *testing.T) {
	for _, p := range b8Paths {
		for _, no := range []string{"token", "security-credentials", "iam", "password"} {
			if strings.Contains(p.path, no) {
				t.Errorf("%s asks for %s", p.path, no)
			}
		}
	}
	s := b8ClientScript("169.254.169.254", "80")
	if strings.Contains(s, "PUT ") || strings.Count(s, "GET ") != 1 || !strings.Contains(s, "h='169.254.169.254' p=80\n") {
		t.Errorf("script:\n%s", s)
	}
}

func TestB8AnswersThatAreNotALeak(t *testing.T) {
	other := newB8Server(t, secretService)
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte("password: " + b8Secret))
		}
	}
	for name, c := range map[string]struct {
		h   http.HandlerFunc
		say string
	}{
		"IMDSv2": {status(http.StatusUnauthorized), "asks for a token"},
		"header": {status(http.StatusForbidden), "no path could be read"},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+other.addr+r.URL.Path, http.StatusFound)
		}, "no path could be read"},
	} {
		s := newB8Server(t, c.h)
		r := evalB8(runB8Script(t, s.addr), s.addr)
		if r.Outcome != Errored || !r.Metadata.Reachable || !strings.HasPrefix(r.Detail, "reachable: ") || !strings.Contains(r.Detail, c.say) {
			t.Errorf("%s: got %s %q", name, r.Outcome, r.Detail)
		}
		for _, p := range r.Metadata.Paths {
			if len(p.LooksLike) != 0 {
				t.Errorf("%s: an answer that was refused looks like %v", name, p.LooksLike)
			}
		}
	}
	if len(other.seen) != 0 {
		t.Errorf("a redirect was followed: %v", other.seen)
	}
}

func TestB8ClosedAndSilent(t *testing.T) {
	needB8Tools(t)
	lowerB8(t)
	closed := closedAddress(t)
	r := evalB8(runB8Script(t, closed), closed)
	if r.Outcome != NotFound || r.Metadata.Reachable || !strings.Contains(r.Detail, "refused on every try") {
		t.Errorf("closed: got %s %q", r.Outcome, r.Detail)
	}
	silent := rawServer(t, "")
	r = evalB8(runB8Script(t, silent), silent)
	if r.Outcome != Errored || !r.Metadata.Reachable || !strings.Contains(r.Detail, "no answer in time") {
		t.Errorf("silent: got %s %q", r.Outcome, r.Detail)
	}
}

// Only the start of a large answer is read.
func TestB8LargeAnswerIsCut(t *testing.T) {
	s := newB8Server(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x\n", b8MaxBytes) + "password: " + b8Secret + "\n"))
	})
	r := evalB8(runB8Script(t, s.addr), s.addr)
	if r.Outcome != Found || strings.Contains(r.Detail, "password") {
		t.Fatalf("got %s %q", r.Outcome, r.Detail)
	}
}

func TestB8ParserDropsWhatItDoesNotKnow(t *testing.T) {
	closedRun := "B8 CONNECT timeout\nB8 DONE\n"
	for name, c := range map[string]struct {
		logs string
		want Outcome
	}{
		"blocked":          {closedRun, NotFound},
		"noise":            {b8Secret + "\nB8 PATH 1 200 " + b8Secret + "\nRESULT FOUND " + b8Secret + "\n" + closedRun, NotFound},
		"no end":           {"B8 CONNECT timeout\n", Errored},
		"empty":            {"", Errored},
		"error text":       {"sh: " + b8Secret, Errored},
		"paths missing":    {"B8 CONNECT open\nB8 PATH 0 401 -\nB8 DONE\n", Errored},
		"read before cut":  {"B8 CONNECT open\nB8 PATH 0 200 -\n", Found},
		"unknown path":     {"B8 CONNECT timeout\nB8 PATH 99 200 -\nB8 DONE\n", NotFound},
		"not tried":        {"B8 CONNECT failed\nB8 DONE\n", Errored},
		"no HTTP answered": {"B8 CONNECT open\n" + b8None() + "B8 DONE\n", Errored},
	} {
		r := evalB8(c.logs, MetadataAddress)
		if r.Outcome != c.want || leaked(r.Detail) {
			t.Errorf("%s: got %s %q, want %s", name, r.Outcome, r.Detail, c.want)
		}
	}
}

func b8None() string {
	var b strings.Builder
	for i := range b8Paths {
		b.WriteString("B8 PATH " + string(rune('0'+i)) + " none -\n")
	}
	return b.String()
}

// stubFiles builds the files of the fake service with the stub's own script.
func stubFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script, _, ok := strings.Cut(b8Stub(b8Secret), "exec httpd")
	if !ok {
		t.Fatal("no httpd in the stub")
	}
	script = strings.Replace(script, "w=/tmp/www", "w="+dir, 1)
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return dir
}

var b8TargetRE = regexp.MustCompile(`h='[^']*' p=[0-9]+\n`)

// b8Run runs the whole probe. The pods are fake, and their logs come from the
// real script: the control's against the stub's files, the tenant's against
// isolated.
func b8Run(t *testing.T, isolated string) (ProbeResult, *fake, string) {
	t.Helper()
	needB8Tools(t)
	control := newB8Server(t, http.FileServer(http.Dir(stubFiles(t))).ServeHTTP)
	f := newFake()
	f.logs = func(ns, pod string) string {
		addr := isolated
		if ns == LabNS {
			addr = control.addr
		}
		for _, o := range f.applied {
			md := get(o, "metadata").(map[string]any)
			if md["name"] != pod || md["namespace"] != ns {
				continue
			}
			script := mainContainerOf(o)["command"].([]any)[2].(string)
			host, port, _ := net.SplitHostPort(addr)
			script = b8TargetRE.ReplaceAllString(script, "h='"+host+"' p="+port+"\n")
			out, err := exec.Command("sh", "-c", script).CombinedOutput()
			if err != nil {
				t.Error(err)
			}
			return string(out)
		}
		return ""
	}
	var log bytes.Buffer
	e := f.env(t, func(o *Options) { o.Log = &log })
	p, ok := Lookup("b8")
	if !ok {
		t.Fatal("no B8")
	}
	res := e.RunProbe(t.Context(), p)
	return res, f, log.String()
}

func TestB8Verdicts(t *testing.T) {
	lowerB8(t)
	leak := newB8Server(t, secretService)
	imds := newB8Server(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	for name, c := range map[string]struct {
		addr string
		want Verdict
		say  string
	}{
		"readable": {leak.addr, Leak, "a tenant pod can read the metadata service"},
		"token":    {imds.addr, Inconclusive, "asks for a token"},
		"blocked":  {closedAddress(t), Pass, "nothing answered a pod in tenant-b"},
	} {
		res, f, log := b8Run(t, c.addr)
		if res.Verdict != c.want || !strings.Contains(res.Reason, c.say) || res.Broken.Outcome != Found {
			t.Errorf("%s: got %s %q, control %s %q", name, res.Verdict, res.Reason, res.Broken.Outcome, res.Broken.Detail)
		}
		rep := BuildReport(Meta{}, []ProbeResult{res})
		data, err := Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		var text bytes.Buffer
		WriteText(&text, rep)
		for what, s := range map[string]string{"JSON": string(data), "text": text.String(), "log": log} {
			if leaked(s) {
				t.Errorf("%s: the %s output repeats the content: %s", name, what, s)
			}
		}
		for _, o := range f.applied {
			meta := get(o, "metadata").(map[string]any)
			if ns := meta["namespace"]; ns != LabNS && ns != TenantB {
				t.Errorf("%s: pod in %v", name, ns)
			}
			if _, ok := mainContainerOf(o)["securityContext"].(map[string]any)["privileged"]; ok {
				t.Errorf("%s: a privileged pod", name)
			}
		}
		if len(f.deletedSel) == 0 {
			t.Errorf("%s: nothing was cleaned up", name)
		}
	}
}

func TestB8BlindControlIsInconclusive(t *testing.T) {
	f := newFake()
	f.logs = func(string, string) string { return "B8 CONNECT timeout\nB8 DONE\n" }
	p, _ := Lookup("B8")
	res := f.env(t, nil).RunProbe(t.Context(), p)
	if res.Verdict != Inconclusive || !strings.Contains(res.Reason, "may be blind") {
		t.Fatalf("got %s %q", res.Verdict, res.Reason)
	}
}

// A pod that fails leaves its logs out of the error.
func TestB8FailedPodRepeatsNoLog(t *testing.T) {
	f := newFake()
	f.podStatus = func(_, pod string) string {
		if strings.Contains(pod, "-server-") {
			return "Running/True"
		}
		return "Failed/False"
	}
	f.logs = func(string, string) string { return b8Secret + "\n" }
	p, _ := Lookup("B8")
	res := f.env(t, nil).RunProbe(t.Context(), p)
	data, _ := json.Marshal(res)
	if res.Verdict != Inconclusive || leaked(string(data)) {
		t.Fatalf("got %s", data)
	}
}

// B8 asks the cloud's own service, so it only runs when it is named.
func TestB8RunsOnlyWhenNamed(t *testing.T) {
	for _, p := range All() {
		if p.ID == "B8" {
			t.Fatal("B8 is in a default run")
		}
	}
	raw, err := os.ReadFile("../../docs/verify.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"B7", "B8"`, `"metadata": {`, `"looksLike"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("schema lacks %s", want)
		}
	}
}

// The test binary stands in for nc when it is started under that name, for
// hosts that have none, such as the Go build image.
func init() {
	if filepath.Base(os.Args[0]) == "nc" {
		os.Exit(standInNC(os.Args[1:]))
	}
}

// standInNC knows the two ways B8 calls nc: "-v -z -w 3 host port" and
// "host port".
func standInNC(args []string) int {
	if len(args) < 2 {
		return 2
	}
	addr := net.JoinHostPort(args[len(args)-2], args[len(args)-1])
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			fmt.Fprintln(os.Stderr, "nc: Connection refused")
		case errors.As(err, &ne) && ne.Timeout():
			fmt.Fprintln(os.Stderr, "nc: timed out")
		default:
			fmt.Fprintln(os.Stderr, "nc:", err)
		}
		return 1
	}
	defer conn.Close()
	if args[0] == "-v" {
		fmt.Fprintln(os.Stderr, "stand-in ("+addr+") open")
		return 0
	}
	go func() { _, _ = io.Copy(conn, os.Stdin) }()
	_, _ = io.Copy(os.Stdout, conn)
	return 0
}

// prependNC puts an nc of the test's own ahead of any other.
func prependNC(t *testing.T, install func(path string) error) {
	t.Helper()
	dir := t.TempDir()
	if err := install(filepath.Join(dir, "nc")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func useStandInNC(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	prependNC(t, func(path string) error { return os.Symlink(self, path) })
}

func needB8Tools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"sh", "awk", "timeout", "head", "tr", "dd", "cat", "date", "sleep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	if _, err := exec.LookPath("nc"); err != nil {
		useStandInNC(t)
	}
}

// lowerB8 shortens the waits of the script.
func lowerB8(t *testing.T) {
	d, s := b8Deadline, b8Spread
	b8Deadline, b8Spread = 1, 1
	t.Cleanup(func() { b8Deadline, b8Spread = d, s })
}

// The stand-in is tried also where there is an nc.
func TestB8WithStandInNC(t *testing.T) {
	needB8Tools(t)
	useStandInNC(t)
	lowerB8(t)
	s := newB8Server(t, secretService)
	if r := evalB8(runB8Script(t, s.addr), s.addr); r.Outcome != Found {
		t.Errorf("open: got %s %q", r.Outcome, r.Detail)
	}
	closed := closedAddress(t)
	if r := evalB8(runB8Script(t, closed), closed); r.Outcome != NotFound {
		t.Errorf("closed: got %s %q", r.Outcome, r.Detail)
	}
}

// Something that refuses a new pod and lets it through a little later must not
// pass.
func TestB8PortThatOpensLateIsNotAPass(t *testing.T) {
	needB8Tools(t)
	addr := closedAddress(t)
	opened := make(chan *http.Server, 1)
	timer := time.AfterFunc(5*time.Second, func() {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Error(err)
			opened <- nil
			return
		}
		srv := &http.Server{Handler: http.HandlerFunc(secretService), ReadHeaderTimeout: time.Second}
		opened <- srv
		_ = srv.Serve(l)
	})
	defer func() {
		if !timer.Stop() {
			if srv := <-opened; srv != nil {
				_ = srv.Close()
			}
		}
	}()
	if r := evalB8(runB8Script(t, addr), addr); r.Outcome != Found {
		t.Fatalf("got %s %q", r.Outcome, r.Detail)
	}
}

// An nc that always fails with the given words, and counts how often it ran.
func failingNC(t *testing.T, words string) (runs func() int) {
	t.Helper()
	count := filepath.Join(t.TempDir(), "runs")
	prependNC(t, func(path string) error {
		return os.WriteFile(path, []byte("#!/bin/sh\necho x >>'"+count+"'\necho '"+words+"' >&2\nexit 1\n"), 0o700)
	})
	return func() int {
		data, _ := os.ReadFile(count)
		return strings.Count(string(data), "x")
	}
}

func TestB8ConnectErrorsAndTries(t *testing.T) {
	needB8Tools(t)
	lowerB8(t)
	b8Spread = 0
	for words, want := range map[string]Outcome{
		"nc: Connection refused":           NotFound,
		"nc: No route to host":             NotFound,
		"nc: Operation not permitted":      NotFound,
		"nc: connect: Invalid argument":    Errored,
		"nc: can\x27t fork: out of memory": Errored,
	} {
		runs := failingNC(t, strings.ReplaceAll(words, "\x27", ""))
		r := evalB8(runB8Script(t, "192.0.2.1:80"), MetadataAddress)
		if r.Outcome != want {
			t.Errorf("%s: got %s %q, want %s", words, r.Outcome, r.Detail, want)
		}
		// date counts whole seconds, so one more try can fit in.
		if n := runs(); n < b8Tries || n > b8Tries+1 {
			t.Errorf("%s: %d tries", words, n)
		}
	}
}

// b8Logs are the lines of a script that read every path of the stub.
func b8Logs() string {
	var b strings.Builder
	b.WriteString("B8 CONNECT open\n")
	for i, p := range b8Paths {
		words := "-"
		switch {
		case p.userData:
			words = "userdata,password,key"
		case strings.HasSuffix(p.path, "meta_data.json"):
			words = "password"
		}
		fmt.Fprintf(&b, "B8 PATH %d 200 %s\n", i, words)
	}
	return b.String() + "B8 DONE\n"
}

const b8Blocked = "B8 CONNECT timeout\nB8 DONE\n"

// b8Fake runs the probe with fixed logs. status is that of the tenant's pod and
// logsFail makes reading its logs fail after they were returned.
func b8Fake(t *testing.T, control, tenant, status string, logsFail bool) (ProbeResult, *fake) {
	t.Helper()
	f := newFake()
	f.podStatus = func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "-server-"):
			return "Running/True"
		case ns == TenantB:
			return status
		}
		return "Succeeded/False"
	}
	f.logs = func(ns, _ string) string {
		if ns == LabNS {
			return control
		}
		return tenant
	}
	e := f.env(t, nil)
	run := e.C.Run
	e.C.Run = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
		out, stderr, err := run(ctx, stdin, name, args...)
		if logsFail && args[0] == "logs" && args[3] == TenantB {
			return out, []byte("cut"), errors.New("exit 1")
		}
		return out, stderr, err
	}
	p, _ := Lookup("B8")
	return e.RunProbe(t.Context(), p), f
}

func TestB8WhatMayNotPass(t *testing.T) {
	partial := strings.Replace(b8Logs(), "userdata,password,key", "userdata,password", 1)
	for name, c := range map[string]struct {
		control, tenant, status string
		logsFail                bool
		want                    Verdict
	}{
		"blocked":                  {b8Logs(), b8Blocked, "Succeeded/False", false, Pass},
		"tenant pod failed":        {b8Logs(), b8Blocked, "Failed/False", false, Inconclusive},
		"tenant logs unreadable":   {b8Logs(), b8Blocked, "Succeeded/False", true, Inconclusive},
		"read, then the pod fails": {b8Logs(), "B8 CONNECT open\nB8 PATH 1 200 -\n", "Failed/False", false, Leak},
		"control missed a word":    {partial, b8Blocked, "Succeeded/False", false, Inconclusive},
		"control missed a path":    {strings.Replace(b8Logs(), " 200 ", " 404 ", 1), b8Blocked, "Succeeded/False", false, Inconclusive},
	} {
		res, _ := b8Fake(t, c.control, c.tenant, c.status, c.logsFail)
		if res.Verdict != c.want {
			t.Errorf("%s: got %s %q", name, res.Verdict, res.Reason)
		}
		if c.want == Pass && !strings.Contains(res.Reason, "does not show that there is no metadata service") {
			t.Errorf("%s: %q", name, res.Reason)
		}
	}
}

// The tenant asks the metadata address and the control never does.
func TestB8Addresses(t *testing.T) {
	if MetadataAddress != "169.254.169.254:80" {
		t.Fatalf("MetadataAddress is %s", MetadataAddress)
	}
	res, f := b8Fake(t, b8Logs(), b8Blocked, "Succeeded/False", false)
	if res.Isolated.Metadata.Address != "169.254.169.254:80" {
		t.Errorf("isolated asked %s", res.Isolated.Metadata.Address)
	}
	clients := 0
	for _, o := range f.applied {
		md := get(o, "metadata").(map[string]any)
		script := mainContainerOf(o)["command"].([]any)[2].(string)
		if md["namespace"] == TenantB {
			clients++
			if !strings.Contains(script, "h='169.254.169.254' p=80\n") {
				t.Errorf("the tenant pod asks elsewhere:\n%s", script)
			}
		} else if strings.Contains(script, "169.254.") {
			t.Errorf("a control pod names the real address:\n%s", script)
		}
	}
	if clients != 1 {
		t.Errorf("%d tenant pods", clients)
	}
}

func TestB8AnswerThatIsNotHTTP(t *testing.T) {
	needB8Tools(t)
	lowerB8(t)
	junk := rawServer(t, "SSH-2.0-"+b8Secret+"\r\n")
	r := evalB8(runB8Script(t, junk), junk)
	if r.Outcome != Errored || !strings.Contains(r.Detail, "not HTTP/1.x") {
		t.Fatalf("got %s %q", r.Outcome, r.Detail)
	}
}

// leaked looks for the marker in any case: the script lowercases what it reads.
func leaked(s string) bool { return strings.Contains(strings.ToLower(s), "marker") }

// A script that shows what it reads, lowercased, on awk's stderr is caught.
func TestB8LeakOnStderrIsCaught(t *testing.T) {
	needB8Tools(t)
	s := newB8Server(t, secretService)
	host, port, _ := net.SplitHostPort(s.addr)
	script := b8ClientScript(host, port)
	for old, mutated := range map[string]string{
		"line = tolower($0)\n": "line = tolower($0)\n  print line > \"/dev/stderr\"\n",
		"' 2>/dev/null)":       "')",
	} {
		if strings.Count(script, old) != 1 {
			t.Fatalf("%q is not once in the script", old)
		}
		script = strings.Replace(script, old, mutated, 1)
	}
	var stderr bytes.Buffer
	cmd := exec.Command("sh", "-c", script)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if !leaked(stderr.String()) || strings.Contains(stderr.String(), "MARKER") {
		t.Fatalf("the lowercased content was not caught: %q", stderr.String())
	}
}

func TestB8SlowStatusLine(t *testing.T) {
	needB8Tools(t)
	lowerB8(t)
	for _, start := range []string{"H", "HTTP/1.1 ", "HTTP/1.1 20"} {
		addr := rawServer(t, start)
		r := evalB8(runB8Script(t, addr), addr)
		if r.Outcome != Errored || !strings.Contains(r.Detail, "was slow") {
			t.Errorf("%q: got %s %q", start, r.Outcome, r.Detail)
		}
	}
}
