// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// rehash records the files of a folder in its manifest, after a test has
// edited them.
func rehash(t testing.TB, dir string) {
	t.Helper()
	p := filepath.Join(dir, UFMFileManifest)
	data, err := os.ReadFile(p)
	if err != nil {
		return // the test removed it
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, name := range []string{UFMFileVersion, UFMFilePkeys, UFMFilePorts, UFMFileSwitches, UFMFileSMConf} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			files[name] = fmt.Sprintf("%x", sha256.Sum256(data))
		}
	}
	m["files"] = files
	if data, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func replaceIn(t *testing.T, dir, file, old, new string) {
	t.Helper()
	p := filepath.Join(dir, file)
	data, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(data), old) {
		t.Fatalf("%s does not hold %q: %v", file, old, err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadUFM(t *testing.T, dir string) (*Result, string) {
	t.Helper()
	res, err := UFMFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return res, fmt.Sprint(res.Details)
}

func clean(res *Result) bool { return len(res.NotCollected) == 0 && len(res.PartlyRead) == 0 }

// XDR switches show aggregated ports and plane ports. A plane has a GUID of its
// own and the switch in systemID.
func TestUFMXDRSwitchPorts(t *testing.T) {
	const sw, plane, host = "2c5eab0300eb0d80", "2c5eab0300eb0da0", "0002c903000c0001"
	port := func(guid, desc, system string) string {
		return fmt.Sprintf(`{"guid": %q, "name": "%s_1", "description": %q, "systemID": %q}`, guid, guid, desc, system)
	}
	for name, c := range map[string]struct {
		port   string
		listed bool // the switch is in UFM's switch list
		clean  bool
	}{
		"aggregated port":               {port(sw, "Aggregated Port Object", sw), true, true},
		"aggregated port, no systemID":  {fmt.Sprintf(`{"guid": "%s", "name": "%s_1", "description": "Aggregated Port Object"}`, sw, sw), true, true},
		"plane as switch port":          {port(plane, "Switch IB Port", sw), true, true},
		"plane as aggregated port":      {port(plane, "Aggregated Port Object", "0x"+strings.ToUpper(sw)), true, true},
		"switch not listed":             {port(plane, "Switch IB Port", sw), false, false},
		"false switch claim":            {port(host, "Switch IB Port", host), true, false},
		"false aggregated claim":        {port(host, "Aggregated Port Object", host), true, false},
		"host port of a listed system":  {port(host, "Computer IB Port", sw), true, false},
		"other port of a listed system": {port(host, "Something", sw), true, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := copyUFM(t, "good")
			replaceIn(t, dir, UFMFilePorts, "[", "["+c.port+",")
			if c.listed {
				replaceIn(t, dir, UFMFileSwitches, "[", `[{"guid": "`+sw+`", "type": "switch"},`)
			}
			rehash(t, dir)
			res, details := loadUFM(t, dir)
			if clean(res) != c.clean {
				t.Errorf("clean %v, want %v: %s", clean(res), c.clean, details)
			}
		})
	}
}

func TestUFMPortNamesWith0x(t *testing.T) {
	dir := copyUFM(t, "good")
	replaceIn(t, dir, UFMFilePorts, `"0002c903000a0001_1"`, `"0x0002c903000a0001_1"`)
	rehash(t, dir)
	if res, details := loadUFM(t, dir); !clean(res) {
		t.Error(details)
	}
}

func TestUFMSavedProtectionLevelRange(t *testing.T) {
	for _, level := range []string{"4", "7", "-5"} {
		for _, mkey := range []string{"set", "zero"} {
			dir := copyUFM(t, "good")
			replaceIn(t, dir, UFMFileSMConf, `"m_key_protection_level": 2`, `"m_key_protection_level": `+level)
			replaceIn(t, dir, UFMFileSMConf, `"m_key": "set"`, `"m_key": "`+mkey+`"`)
			rehash(t, dir)
			res, details := loadUFM(t, dir)
			if !res.PartlyRead[model.KindFabricSM] || !strings.Contains(details, "m_key_protection_level") {
				t.Errorf("level %s, m_key %s: %s", level, mkey, details)
			}
		}
	}
}

// The manifest holds a hash of each file, so files of two runs can't be mixed
// without the scan saying so.
func TestUFMFileHashes(t *testing.T) {
	for _, file := range []string{UFMFileVersion, UFMFilePkeys, UFMFilePorts, UFMFileSwitches, UFMFileSMConf} {
		dir := copyUFM(t, "good")
		p := filepath.Join(dir, file)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		res, details := loadUFM(t, dir)
		if clean(res) || !strings.Contains(details, file+" is not the file the manifest records") ||
			!strings.Contains(details, "or changed since") {
			t.Errorf("%s: %s", file, details)
		}
	}
	dir := copyUFM(t, "good")
	replaceIn(t, dir, UFMFileManifest, `"files"`, `"other"`)
	if res, details := loadUFM(t, dir); clean(res) || !strings.Contains(details, "collect again") {
		t.Errorf("no hashes: %s", details)
	}
}

func TestUFMCollectionDate(t *testing.T) {
	res, _ := loadUFM(t, copyUFM(t, "good"))
	if res.CollectedAt != "2026-12-23T00:00:00Z" {
		t.Errorf("date %q", res.CollectedAt)
	}
	dir := copyUFM(t, "good")
	replaceIn(t, dir, UFMFileManifest, "2026-12-23T00:00:00Z", `\u001b[2Jyesterday`)
	res, details := loadUFM(t, dir)
	if res.CollectedAt != "" || clean(res) || strings.Contains(details, "yesterday") {
		t.Errorf("date %q: %s", res.CollectedAt, details)
	}
}

// answer serves a fixed body for one endpoint.
func answer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }
}

func collectFrom(t *testing.T, variant string, override map[string]http.HandlerFunc) (UFMCollection, string) {
	t.Helper()
	o := ufmOpts(t, ufmFake(t, variant, override))
	got, err := CollectUFM(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.Out, FabricFileTenants), tenantsOf(t, variant), 0o600); err != nil {
		t.Fatal(err)
	}
	return got, o.Out
}

// A collection just made matches its own hashes.
func TestCollectUFMRecordsHashes(t *testing.T) {
	_, dir := collectFrom(t, "good", nil)
	if res, details := loadUFM(t, dir); !clean(res) || res.CollectedAt == "" {
		t.Errorf("%q %s", res.CollectedAt, details)
	}
}

// A setting the whole configuration leaves out is asked for by name, and only
// these two names are ever asked for.
func TestCollectUFMAsksMissingSettings(t *testing.T) {
	const secret = "0x5ec4e7000000beef"
	for name, c := range map[string]struct {
		variant      string
		byName       map[string]string // answers by param_name
		status       int               // for a name without an answer
		asked        []string
		level        bool
		enforce      string
		smconfStatus string // "ok" or part of the text
	}{
		"left out": {"bad", map[string]string{"part_enforce": `{"part_enforce": "both", "m_key": "` + secret + `"}`, "m_key_protection_level": `2`}, 0,
			[]string{"m_key_protection_level", "part_enforce"}, true, "both", "ok"},
		"bare string":  {"bad", map[string]string{"part_enforce": `"in"`, "m_key_protection_level": `{"m_key_protection_level": "2"}`}, 0, []string{"m_key_protection_level", "part_enforce"}, true, "in", "ok"},
		"refused":      {"bad", nil, 403, []string{"m_key_protection_level", "part_enforce"}, false, "", "HTTP 403"},
		"not known":    {"bad", map[string]string{"part_enforce": `{}`, "m_key_protection_level": `{"other": 1}`}, 0, []string{"m_key_protection_level", "part_enforce"}, false, "", "ok"},
		"bare word":    {"bad", map[string]string{"part_enforce": "both\n", "m_key_protection_level": `2`}, 0, []string{"m_key_protection_level", "part_enforce"}, true, "both", "ok"},
		"other word":   {"bad", map[string]string{"part_enforce": "maybe", "m_key_protection_level": `2`}, 0, []string{"m_key_protection_level", "part_enforce"}, true, "", "part_enforce"},
		"nothing left": {"good", nil, 500, nil, true, "both", "ok"},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var asked []string
			got, dir := collectFrom(t, c.variant, map[string]http.HandlerFunc{"smconf": func(w http.ResponseWriter, r *http.Request) {
				key := r.URL.Query().Get("param_name")
				if key == "" {
					w.Write(ufmFixture(t, c.variant+"-smconf"))
					return
				}
				mu.Lock()
				asked = append(asked, key)
				mu.Unlock()
				if body, ok := c.byName[key]; ok {
					w.Write([]byte(body))
					return
				}
				w.WriteHeader(c.status)
			}})
			slices.Sort(asked)
			if !slices.Equal(asked, c.asked) {
				t.Errorf("asked %v, want %v", asked, c.asked)
			}
			if s := got.Inputs["smconf"]; !strings.Contains(s, c.smconfStatus) {
				t.Errorf("smconf %q", s)
			}
			data, err := os.ReadFile(filepath.Join(dir, UFMFileSMConf))
			if err != nil {
				t.Fatal(err)
			}
			var sm ufmSM
			if err := json.Unmarshal(data, &sm); err != nil {
				t.Fatal(err)
			}
			if (sm.Protection != nil) != c.level || sm.PartEnforce != c.enforce {
				t.Errorf("saved %s", data)
			}
			if strings.Contains(readAll(t, dir), "beef") {
				t.Error("a key value was saved")
			}
		})
	}
}

// UFM Prime adds site_name. Its merged answers are not supported.
func TestUFMSiteNameIsIncomplete(t *testing.T) {
	for input, override := range map[string]struct{ path, body string }{
		"pkeys":    {"pkeys", `{"0x7fff": {"site_name": "a", "guids": [{"guid": "0002c903000a0001", "membership": "limited"}]}}`},
		"ports":    {"ports", `{"total_resources": 1, "filtered_resources": 1, "num_of_pages": 1, "data": [{"guid": "0002c903000a0001", "name": "0002c903000a0001_1", "site_name": "a"}]}`},
		"switches": {"systems", `[{"guid": "900a840300ac8c40", "type": "switch", "Site_Name": "a"}]`},
	} {
		got, dir := collectFrom(t, "good", map[string]http.HandlerFunc{override.path: answer(override.body)})
		if !strings.Contains(got.Inputs[input], "site_name") {
			t.Errorf("%s: %q", input, got.Inputs[input])
		}
		if res, details := loadUFM(t, dir); clean(res) || !strings.Contains(details, "site_name") {
			t.Errorf("%s: %s", input, details)
		}
	}
}

func TestCollectUFMMembershipsIncomplete(t *testing.T) {
	for name, body := range map[string]string{
		"null membership": `{"0x7fff": {"guids": [{"guid": "0002c903000a0001", "membership": null}]}}`,
		"no default":      `{"0x1": {"guids": [{"guid": "0002c903000a0001", "membership": "full"}]}}`,
	} {
		got, _ := collectFrom(t, "good", map[string]http.HandlerFunc{"pkeys": answer(body)})
		if got.Complete() || got.Inputs["pkeys"] == "ok" {
			t.Errorf("%s: %v", name, got.Inputs)
		}
	}
}
