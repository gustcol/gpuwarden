// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Everything here talks to a local test server with synthetic answers. No real
// UFM is contacted.

const (
	ufmAPIFixtures = "../../test/fixtures/ufm/api"
	ufmSecret      = "s3cretPassw0rd"
)

func ufmFixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(ufmAPIFixtures, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ufmFake answers like the documented API. Ports are served in pages of two.
// An override, keyed by the last path element, replaces one answer.
func ufmFake(t *testing.T, variant string, override map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("request with method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if h := override[key]; h != nil {
			h(w, r)
			return
		}
		if u, p, ok := r.BasicAuth(); !ok || u != "monitor" || p != ufmSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/ufmRest/app/ufm_version":
			w.Write(ufmFixture(t, "version"))
		case "/ufmRest/resources/pkeys":
			if r.URL.Query().Get("guids_data") != "true" {
				w.Write([]byte(`["0x1"]`))
				return
			}
			w.Write(ufmFixture(t, variant+"-pkeys"))
		case "/ufmRest/app/smconf":
			w.Write(ufmFixture(t, variant+"-smconf"))
		case "/ufmRest/resources/systems":
			if r.URL.Query().Get("type") != "switch" {
				t.Errorf("systems asked for %s", r.URL.RawQuery)
			}
			w.Write(ufmFixture(t, "switches"))
		case "/ufmRest/resources/ports":
			servePorts(t, w, r, 2)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func servePorts(t *testing.T, w http.ResponseWriter, r *http.Request, size int) {
	var all []any
	if err := json.Unmarshal(ufmFixture(t, "ports"), &all); err != nil {
		t.Error(err)
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page_number"))
	if page < 1 {
		t.Errorf("ports asked without a page: %s", r.URL.RawQuery)
		page = 1
	}
	lo, hi := min((page-1)*size, len(all)), min(page*size, len(all))
	json.NewEncoder(w).Encode(map[string]any{
		"total_resources": len(all), "filtered_resources": len(all),
		"num_of_pages": (len(all) + size - 1) / size, "data": all[lo:hi],
	})
}

func caFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func ufmOpts(t *testing.T, srv *httptest.Server) UFMOptions {
	return UFMOptions{
		URL: srv.URL, CAFile: caFile(t, srv), Out: filepath.Join(t.TempDir(), "out"),
		Credentials: UFMCredentials{Username: "monitor", Password: ufmSecret},
		Timeout:     5 * time.Second,
	}
}

func readAll(t *testing.T, dir string) string {
	t.Helper()
	var sb strings.Builder
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(data)
	}
	return sb.String()
}

func TestCollectUFM(t *testing.T) {
	for _, variant := range []string{"bad", "good"} {
		t.Run(variant, func(t *testing.T) {
			srv := ufmFake(t, variant, nil)
			o := ufmOpts(t, srv)
			got, err := CollectUFM(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Complete() {
				t.Fatalf("incomplete: %+v", got.Inputs)
			}
			for _, name := range []string{UFMFileVersion, UFMFilePkeys, UFMFilePorts, UFMFileSwitches, UFMFileSMConf} {
				want, err := os.ReadFile(filepath.Join("../../test/fixtures/ufm", variant, name))
				if err != nil {
					t.Fatal(err)
				}
				have, err := os.ReadFile(filepath.Join(o.Out, name))
				if err != nil {
					t.Fatal(err)
				}
				var a, b any
				if json.Unmarshal(want, &a) != nil || json.Unmarshal(have, &b) != nil {
					t.Fatalf("%s is not JSON", name)
				}
				if fmt.Sprint(a) != fmt.Sprint(b) {
					t.Errorf("%s:\n got %v\nwant %v", name, b, a)
				}
				st, err := os.Stat(filepath.Join(o.Out, name))
				if err != nil || st.Mode().Perm() != 0o600 {
					t.Errorf("%s: mode %v %v, want 0600", name, st.Mode(), err)
				}
			}
			if st, err := os.Stat(o.Out); err != nil || st.Mode().Perm() != 0o700 {
				t.Errorf("folder mode: %v %v", st.Mode(), err)
			}
		})
	}
}

// Nothing outside the allowlist reaches disk: no key value, no password, no
// address, name or path.
func TestCollectUFMStripsSecrets(t *testing.T) {
	leaky := map[string]http.HandlerFunc{
		"smconf": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"m_key":"0xdeadbeef00000001","sm_key":"0xdeadbeef00000002","sa_key":"0xdeadbeef00000003",
			 "vs_key":"0xdeadbeef00000004","cc_key":"0xdeadbeef00000005","some_new_password":"hunter2hunter2",
			 "part_enforce":"hunter2hunter2","m_key_protection_level":2}`)
		},
		"pkeys": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"0x7fff":{"partition":"hunter2hunter2","token":"hunter2hunter2",
			 "guids":[{"guid":"0002c903000a0001","membership":"hunter2hunter2","key":"hunter2hunter2"},
			          {"guid":"hunter2hunter2","membership":"full"}]},"hunter2hunter2":{"guids":[]}}`)
		},
		"ufm_version": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"ufm_release_version":"hunter2hunter2","access_token":"hunter2hunter2"}`)
		},
		"systems": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `[{"type":"switch","guid":"hunter2hunter2","ip":"192.0.2.9"},{"type":"hunter2hunter2","guid":"0002c903000a0001"}]`)
		},
		"ports": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"total_resources":1,"filtered_resources":1,"num_of_pages":1,"data":[
			 {"guid":"hunter2hunter2","name":"hunter2hunter2","description":"hunter2hunter2","system_ip":"192.0.2.9","password":"hunter2hunter2"}]}`)
		},
	}
	srv := ufmFake(t, "bad", leaky)
	o := ufmOpts(t, srv)
	got, err := CollectUFM(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if got.Complete() {
		t.Error("answers with unreadable values count as complete")
	}
	all := readAll(t, o.Out) + fmt.Sprintf("%+v", got)
	for _, s := range []string{"deadbeef", "hunter2", "192.0.2", ufmSecret, "monitor", "127.0.0.1"} {
		if strings.Contains(all, s) {
			t.Errorf("%q was saved or reported", s)
		}
	}
}

func TestUFMClientIsGetOnly(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c, err := newUFMClient(ufmOpts(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions} {
		req, _ := http.NewRequest(m, srv.URL+"/ufmRest/resources/pkeys", nil)
		if _, err := c.http.Do(req); err == nil {
			t.Errorf("%s was sent", m)
		}
	}
	for _, u := range []string{"https://other.invalid/ufmRest/x", strings.Replace(srv.URL, "https:", "http:", 1)} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if _, err := c.http.Do(req); err == nil {
			t.Errorf("GET %s was sent", u)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("%d requests reached the server", n)
	}
}

func TestCollectUFMDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	for _, target := range []string{other.URL + "/x", "/ufmRest/app/elsewhere"} {
		srv := ufmFake(t, "bad", map[string]http.HandlerFunc{
			"pkeys": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) },
			"elsewhere": func(http.ResponseWriter, *http.Request) {
				t.Error("redirect on the same host was followed")
			},
		})
		got, err := CollectUFM(context.Background(), ufmOpts(t, srv))
		if err != nil {
			t.Fatal(err)
		}
		if got.Complete() || !strings.Contains(got.Inputs["pkeys"], "redirect") || strings.Contains(got.Inputs["pkeys"], other.URL) {
			t.Errorf("pkeys: %q", got.Inputs["pkeys"])
		}
	}
	if elsewhere.Load() != 0 {
		t.Error("a redirect to another host was followed")
	}
}

func TestCollectUFMVerifiesTLS(t *testing.T) {
	var hits atomic.Int32
	srv := ufmFake(t, "bad", map[string]http.HandlerFunc{
		"ufm_version": func(http.ResponseWriter, *http.Request) { hits.Add(1) },
	})
	o := ufmOpts(t, srv)
	o.CAFile = ""
	got, err := CollectUFM(context.Background(), o)
	if err == nil {
		t.Fatalf("an unknown certificate was accepted: %+v", got)
	}
	if !strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), ufmSecret) || hits.Load() != 0 {
		t.Errorf("err %v, hits %d", err, hits.Load())
	}
	c, err := newUFMClient(ufmOpts(t, srv))
	if err != nil {
		t.Fatal(err)
	}
	cfg := c.transport.TLSClientConfig
	if cfg.InsecureSkipVerify || cfg.MinVersion < tls.VersionTLS12 {
		t.Errorf("TLS config %+v", cfg)
	}
	o.CAFile = filepath.Join(t.TempDir(), "empty.pem")
	os.WriteFile(o.CAFile, []byte("not a certificate"), 0o600)
	if _, err := newUFMClient(o); err == nil {
		t.Error("a CA file without certificates was accepted")
	}
}

func TestUFMURL(t *testing.T) {
	for _, u := range []string{
		"", "http://ufm.example", "ufm.example", "https://", "https://admin:" + ufmSecret + "@ufm.example",
		"https://ufm.example/ufmRest", "https://ufm.example?x=1", "https://ufm.example#f", "https://%zz" + ufmSecret,
	} {
		_, err := newUFMClient(UFMOptions{URL: u, Credentials: UFMCredentials{Token: "abc"}})
		if err == nil {
			t.Errorf("%q accepted", u)
		} else if strings.Contains(err.Error(), ufmSecret) {
			t.Errorf("error quotes the URL: %v", err)
		}
	}
}

func TestCollectUFMIncomplete(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			fmt.Fprint(w, "body with "+ufmSecret)
		}
	}
	body := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, s) }
	}
	secondPage := func(second http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page_number") != "1" {
				second(w, r)
				return
			}
			servePorts(t, w, r, 2)
		}
	}
	for name, c := range map[string]struct {
		input string
		key   string
		h     http.HandlerFunc
	}{
		"refused":          {"smconf", "smconf", status(http.StatusForbidden)},
		"not found":        {"pkeys", "pkeys", status(http.StatusNotFound)},
		"server error":     {"version", "ufm_version", status(http.StatusInternalServerError)},
		"login page":       {"pkeys", "pkeys", body("<html>log in</html>")},
		"trailing data":    {"pkeys", "pkeys", body(`{} {}`)},
		"pkey list only":   {"pkeys", "pkeys", body(`["0x1"]`)},
		"switches refused": {"switches", "systems", status(http.StatusForbidden)},
		"not a list":       {"switches", "systems", body(`{}`)},
		"repeated key":     {"pkeys", "pkeys", body(`{"0x7fff":{"guids":[]},"0x7fff":{"guids":[]}}`)},
		"page refused":     {"ports", "ports", secondPage(status(http.StatusForbidden))},
		"page repeated":    {"ports", "ports", secondPage(body(`{"total_resources":5,"filtered_resources":5,"num_of_pages":3,"data":[{"guid":"0002c903000a0001","name":"0002c903000a0001_1","description":"Computer IB Port"}]}`))},
		"pages changed":    {"ports", "ports", secondPage(body(`{"total_resources":5,"filtered_resources":5,"num_of_pages":2,"data":[]}`))},
		"short of total":   {"ports", "ports", body(`{"total_resources":9,"filtered_resources":9,"num_of_pages":1,"data":[]}`)},
		"filtered":         {"ports", "ports", body(`{"total_resources":9,"filtered_resources":0,"num_of_pages":0,"data":[]}`)},
		"no paging fields": {"ports", "ports", body(`[]`)},
		"no ports":         {"ports", "ports", body(`{"total_resources":0,"filtered_resources":0,"num_of_pages":0,"data":[]}`)},
		"too many pages":   {"ports", "ports", body(`{"total_resources":1,"filtered_resources":1,"num_of_pages":1000000,"data":[]}`)},
	} {
		t.Run(name, func(t *testing.T) {
			srv := ufmFake(t, "good", map[string]http.HandlerFunc{c.key: c.h})
			o := ufmOpts(t, srv)
			got, err := CollectUFM(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			if got.Complete() || got.Inputs[c.input] == "ok" || got.Inputs[c.input] == "" {
				t.Fatalf("inputs %+v", got.Inputs)
			}
			if strings.Contains(readAll(t, o.Out)+fmt.Sprint(got.Inputs), ufmSecret) {
				t.Error("a response body was saved or reported")
			}
			// The scan of that folder must not come out complete.
			os.WriteFile(filepath.Join(o.Out, FabricFileTenants), tenantsOf(t, "good"), 0o600)
			res, err := UFMFromDir(o.Out)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.NotCollected)+len(res.PartlyRead) == 0 {
				t.Error("the folder reads as complete")
			}
		})
	}
}

func tenantsOf(t *testing.T, variant string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../test/fixtures/ufm", variant, FabricFileTenants))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCollectUFMLimits(t *testing.T) {
	big := func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"0x7fff":{"guids":[]},"pad":"`+strings.Repeat("x", 8192)+`"}`)
	}
	srv := ufmFake(t, "bad", map[string]http.HandlerFunc{"pkeys": big})
	o := ufmOpts(t, srv)
	o.MaxBytes = 4096
	got, err := CollectUFM(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Inputs["pkeys"], "larger than") {
		t.Errorf("pkeys: %q", got.Inputs["pkeys"])
	}
	if _, err := os.Stat(filepath.Join(o.Out, UFMFilePkeys)); err == nil {
		t.Error("a cut answer was saved")
	}

	release := make(chan struct{})
	slow := ufmFake(t, "bad", map[string]http.HandlerFunc{"pkeys": func(http.ResponseWriter, *http.Request) { <-release }})
	defer close(release)
	o = ufmOpts(t, slow)
	o.Timeout = 300 * time.Millisecond
	got, err = CollectUFM(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Inputs["pkeys"], "timed out") {
		t.Errorf("pkeys: %q", got.Inputs["pkeys"])
	}
}

// A rejected login stops the run at once, so the account is not locked out.
func TestCollectUFMStopsOnBadLogin(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	o := ufmOpts(t, srv)
	_, err := CollectUFM(context.Background(), o)
	if err == nil || hits.Load() != 1 || strings.Contains(err.Error(), ufmSecret) {
		t.Errorf("err %v, requests %d", err, hits.Load())
	}
}

// An earlier collection never passes for the current one.
func TestCollectUFMRemovesStaleFiles(t *testing.T) {
	srv := ufmFake(t, "good", nil)
	o := ufmOpts(t, srv)
	if _, err := CollectUFM(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(o.Out, FabricFileTenants), tenantsOf(t, "good"), 0o600)
	refuse := ufmFake(t, "good", map[string]http.HandlerFunc{
		"pkeys": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
	})
	o.URL, o.CAFile = refuse.URL, caFile(t, refuse)
	if _, err := CollectUFM(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(o.Out, UFMFilePkeys)); err == nil {
		t.Error("the old partition file is still there")
	}
	if _, err := os.Stat(filepath.Join(o.Out, FabricFileTenants)); err != nil {
		t.Error("tenants.yaml was removed")
	}
}

func TestUFMTokenAndClientCert(t *testing.T) {
	var path, auth atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		auth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	o := ufmOpts(t, srv)
	o.Credentials = UFMCredentials{Token: "tok123"}
	CollectUFM(context.Background(), o)
	if path.Load() != "/ufmRestV3/app/ufm_version" || auth.Load() != "Basic tok123" {
		t.Errorf("token: path %v, header %v", path.Load(), auth.Load())
	}
	o.Credentials = UFMCredentials{Certificate: &srv.TLS.Certificates[0]}
	CollectUFM(context.Background(), o)
	if path.Load() != "/ufmRest/app/ufm_version" || auth.Load() != "" {
		t.Errorf("certificate: path %v, header %v", path.Load(), auth.Load())
	}
}

func TestLoadUFMCredentials(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
		return p
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	none := env(nil)

	c, err := LoadUFMCredentials(write("ok", "# comment\nusername=monitor\r\npassword=a=b #c\n", 0o600), "", "", none)
	if err != nil || c.Username != "monitor" || c.Password != "a=b #c" {
		t.Fatalf("file: %+v %v", c.Username, err)
	}
	if c, err = LoadUFMCredentials("", "", "", env(map[string]string{"GPUWARDEN_UFM_TOKEN": "tok"})); err != nil || c.Token != "tok" {
		t.Fatalf("env: %v", err)
	}
	if s := fmt.Sprintf("%v %+v %#v", c, c, c); strings.Contains(s, "tok\"") || strings.Contains(s, "tok}") || strings.Contains(s, "tok ") {
		t.Errorf("printing credentials shows them: %s", s)
	}
	envPw := env(map[string]string{"GPUWARDEN_UFM_USERNAME": "u", "GPUWARDEN_UFM_PASSWORD": ufmSecret})
	for name, try := range map[string]func() (UFMCredentials, error){
		"nothing": func() (UFMCredentials, error) { return LoadUFMCredentials("", "", "", none) },
		"readable by others": func() (UFMCredentials, error) {
			return LoadUFMCredentials(write("open", "token="+ufmSecret, 0o644), "", "", none)
		},
		"both kinds": func() (UFMCredentials, error) {
			return LoadUFMCredentials(write("two", "token=x\nusername=u\npassword="+ufmSecret, 0o600), "", "", none)
		},
		"file and env": func() (UFMCredentials, error) {
			return LoadUFMCredentials(write("f", "token="+ufmSecret, 0o600), "", "", envPw)
		},
		"unknown line": func() (UFMCredentials, error) {
			return LoadUFMCredentials(write("bad", ufmSecret+"\n", 0o600), "", "", none)
		},
		"token with space": func() (UFMCredentials, error) {
			return LoadUFMCredentials(write("sp", "token="+ufmSecret+" x", 0o600), "", "", none)
		},
		"user without password": func() (UFMCredentials, error) {
			return LoadUFMCredentials(write("u", "username="+ufmSecret, 0o600), "", "", none)
		},
		"cert without key": func() (UFMCredentials, error) { return LoadUFMCredentials("", "c.pem", "", none) },
		"cert and password": func() (UFMCredentials, error) {
			return LoadUFMCredentials("", "c.pem", "k.pem", envPw)
		},
		"missing file": func() (UFMCredentials, error) { return LoadUFMCredentials(filepath.Join(dir, "no"), "", "", none) },
	} {
		if _, err := try(); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), ufmSecret) {
			t.Errorf("%s: error shows the secret: %v", name, err)
		}
	}
}

// --- reading saved folders ---

func copyUFM(t *testing.T, variant string) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join("../../test/fixtures/ufm", variant)
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func kinds(rs []model.Resource) map[string]int {
	out := map[string]int{}
	for _, r := range rs {
		out[r.Kind()]++
	}
	return out
}

func TestUFMFromDir(t *testing.T) {
	for _, v := range []string{"bad", "good"} {
		res, err := UFMFromDir(copyUFM(t, v))
		if err != nil {
			t.Fatal(err)
		}
		if v == "good" && (len(res.NotCollected) != 0 || len(res.PartlyRead) != 0) {
			t.Errorf("good: %v", res.Details)
		}
		k := kinds(res.Resources)
		if k[model.KindFabricPort] != 4 || k[model.KindFabricSM] != 1 || k[model.KindFabricPartition] < 2 {
			t.Errorf("%s: %v", v, k)
		}
	}
}

func TestUFMFromDirGaps(t *testing.T) {
	edit := func(file, old, new string) func(string) {
		return func(dir string) {
			p := filepath.Join(dir, file)
			data, err := os.ReadFile(p)
			if err != nil || !strings.Contains(string(data), old) {
				panic(fmt.Sprintf("%s does not hold %q: %v", file, old, err))
			}
			os.WriteFile(p, []byte(strings.Replace(string(data), old, new, 1)), 0o600)
		}
	}
	remove := func(file string) func(string) {
		return func(dir string) { os.Remove(filepath.Join(dir, file)) }
	}
	for name, c := range map[string]struct {
		change func(string)
		kind   string
		detail string
	}{
		"no tenants file":        {remove(FabricFileTenants), model.KindFabricPartitionData, "tenants.yaml is missing"},
		"no manifest":            {remove(UFMFileManifest), model.KindFabricPartitionData, "ufm-collection.json"},
		"no pkeys":               {remove(UFMFilePkeys), model.KindFabricPartitionData, "ufm-pkeys.json is missing"},
		"no ports":               {remove(UFMFilePorts), model.KindFabricPartitionData, "ufm-ports.json is missing"},
		"no smconf":              {remove(UFMFileSMConf), model.KindFabricSM, "ufm-smconf.json is missing"},
		"unknown version":        {edit(UFMFileVersion, "6.18.0-5", "7.0.0-1"), model.KindFabricPartitionGaps, "7.0.0-1"},
		"unknown version 2":      {edit(UFMFileVersion, "6.18.0-5", "6.14.0-1"), model.KindFabricSMGaps, "6.14.0-1"},
		"no version":             {remove(UFMFileVersion), model.KindFabricSMGaps, "ufm-version.json is missing"},
		"null membership":        {edit(UFMFilePkeys, `"limited"`, `null`), model.KindFabricPartitionData, "membership"},
		"unlisted member":        {edit(FabricFileTenants, "infrastructure:\n  - guid: \"0x0002c90300000001\"\n", ""), model.KindFabricPartitionGaps, "does not list"},
		"unlisted port":          {edit(UFMFilePorts, "Switch IB Port", "Computer IB Port"), model.KindFabricPartitionGaps, "900a840300ac8c40"},
		"second port of a node":  {edit(UFMFilePorts, "[", `[{"guid": "0002c903000a0001", "name": "0002c903000a0009_2", "description": "Computer IB Port"},`), model.KindFabricPartitionGaps, "0002c903000a0009_2"},
		"shared name prefix":     {edit(UFMFilePorts, "[", `[{"guid": "0002c903000c0001", "name": "0002c903000a0001_2", "description": "Computer IB Port"},`), model.KindFabricPartitionGaps, "0002c903000a0001_2, guid 0x0002c903000c0001"},
		"no switch list":         {remove(UFMFileSwitches), model.KindFabricPartitionData, "ufm-switches.json is missing"},
		"switch not in systems":  {edit(UFMFileSwitches, "900a840300ac8c40", "900a840300ac8c41"), model.KindFabricPartitionGaps, "900a840300ac8c40_1"},
		"listed GUID, two ports": {edit(UFMFilePorts, "[", `[{"guid": "0002c903000a0001", "name": "0002c903000a0001_2", "description": "Computer IB Port"},`), model.KindFabricPartitionGaps, "0002c903000a0001_2"},
		"host that says switch":  {edit(UFMFilePorts, "[", `[{"guid": "0002c903000c0002", "name": "0002c903000c0002_1", "description": "Switch IB Port"},`), model.KindFabricPartitionGaps, "0002c903000c0002_1"},
		"repeated key":           {edit(UFMFilePkeys, "{", `{"0x1": {"guids": [{"guid": "0002c903000b0001", "membership": "full"}]},`), model.KindFabricPartitionData, "ufm-pkeys.json"},
		"no default":             {edit(UFMFilePkeys, `"0x7fff"`, `"0x9"`), model.KindFabricPartitionData, "0x7fff"},
		"tenant not in default":  {edit(UFMFilePkeys, `"0002c903000a0001"`, `"0002c90300000001"`), model.KindFabricPartitionGaps, "0x0002c903000a0001"},
		"no protection level":    {edit(UFMFileSMConf, `"m_key_protection_level": 2,`, ""), model.KindFabricSM, "m_key_protection_level"},
		"no enforcement":         {edit(UFMFileSMConf, `"part_enforce": "both"`, `"x": 1`), model.KindFabricSM, "part_enforce"},
		"status not ok":          {edit(UFMFileManifest, `"pkeys": "ok"`, `"pkeys": "HTTP 403"`), model.KindFabricPartitionData, "HTTP 403"},
		"status missing":         {edit(UFMFileManifest, `"ports": "ok",`, ""), model.KindFabricPartitionData, "ports"},
		"newer format":           {edit(UFMFileManifest, `"format": 1`, `"format": 2`), model.KindFabricPartitionData, "format"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := copyUFM(t, "good")
			c.change(dir)
			rehash(t, dir)
			res, err := UFMFromDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if !(res.NotCollected[c.kind] || res.PartlyRead[c.kind]) || !strings.Contains(res.Details[c.kind], c.detail) {
				t.Errorf("not collected %v, partly read %v, details %v", res.NotCollected, res.PartlyRead, res.Details)
			}
		})
	}
}

func FuzzUFMAnswers(f *testing.F) {
	for _, n := range []string{"bad-pkeys", "good-pkeys", "ports", "version", "switches", "bad-smconf", "good-smconf"} {
		f.Add(ufmFixture(f, n))
	}
	f.Add([]byte(`{"0x7fff":null}`))
	f.Add([]byte(`{"data":[null],"num_of_pages":1,"total_resources":1,"filtered_resources":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ufmSanitizeVersion(data)
		ufmSanitizePkeys(data)
		ufmSanitizePage(data)
		ufmSanitizeSystems(data)
		if sm, _, err := ufmSanitizeSMConf(data); err == nil {
			for _, s := range []string{sm.MKey, sm.SMKey, sm.SAKey} {
				if s != "" && s != "zero" && s != "set" && s != "default" {
					t.Fatalf("key state %q", s)
				}
			}
		}
	})
}

func FuzzUFMFromDir(f *testing.F) {
	names := []string{UFMFileManifest, UFMFileVersion, UFMFilePkeys, UFMFilePorts, UFMFileSwitches, UFMFileSMConf, FabricFileTenants}
	for i, n := range names {
		data, err := os.ReadFile(filepath.Join("../../test/fixtures/ufm/bad", n))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(i, data)
	}
	f.Fuzz(func(t *testing.T, i int, data []byte) {
		dir := copyUFM(t, "bad")
		os.WriteFile(filepath.Join(dir, names[uint(i)%uint(len(names))]), data, 0o600)
		if _, err := UFMFromDir(dir); err != nil {
			t.Fatal(err)
		}
	})
}

// A tenants.yaml shared with the OpenSM scan can name saved P_Key tables. A
// UFM scan does not read them.
func TestUFMFromDirReadsNoTables(t *testing.T) {
	dir := copyUFM(t, "good")
	p := filepath.Join(dir, FabricFileTenants)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	const guid = `"0x0002c903000a0001"`
	if !strings.Contains(string(data), guid) {
		t.Fatalf("%s does not hold %s", FabricFileTenants, guid)
	}
	edited := strings.Replace(string(data), guid, guid+"\n      pkeys: smpquery-pkeys-a.txt", 1)
	if err := os.WriteFile(p, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "smpquery-pkeys-a.txt"), []byte("0: 0x7fff 0x8005\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := UFMFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotCollected) != 0 || len(res.PartlyRead) != 0 {
		t.Errorf("gaps: %v", res.Details)
	}
	ports := 0
	for _, r := range res.Resources {
		if r.Kind() != model.KindFabricPort {
			continue
		}
		ports++
		if _, held := model.Map(r, "spec")["pkeys"]; held {
			t.Errorf("port %s has a table", r.Name())
		}
	}
	if ports == 0 {
		t.Error("no ports")
	}
}
