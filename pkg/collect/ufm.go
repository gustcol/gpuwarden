// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Files of a saved UFM collection. The operator adds tenants.yaml.
const (
	UFMFileManifest = "ufm-collection.json"
	UFMFileVersion  = "ufm-version.json"
	UFMFilePkeys    = "ufm-pkeys.json"
	UFMFilePorts    = "ufm-ports.json"
	UFMFileSwitches = "ufm-switches.json"
	UFMFileSMConf   = "ufm-smconf.json"
)

// Inputs of a collection, as named in the manifest.
const (
	ufmInputVersion = "version"
	ufmInputPkeys   = "pkeys"
	ufmInputPorts   = "ports"
	ufmInputSwitch  = "switches"
	ufmInputSMConf  = "smconf"
)

const (
	ufmFormat   = 1
	ufmOK       = "ok"
	ufmPageSize = 1000
	ufmMaxPages = 1000
)

var ufmInputs = []string{ufmInputVersion, ufmInputPkeys, ufmInputPorts, ufmInputSwitch, ufmInputSMConf}

type ufmManifest struct {
	Format      int               `json:"format"`
	Collector   string            `json:"collector"`
	CollectedAt string            `json:"collectedAt"`
	Inputs      map[string]string `json:"inputs"`
	// Files holds the SHA-256 of each saved file, so that files of two runs
	// can't be mixed unseen. It catches mistakes, not tampering.
	Files map[string]string `json:"files"`
}

// UFMCollection says how each input went: "ok", or why it is not complete.
type UFMCollection struct{ Inputs map[string]string }

// Complete reports whether every input was read in full.
func (c UFMCollection) Complete() bool {
	for _, name := range ufmInputs {
		if c.Inputs[name] != ufmOK {
			return false
		}
	}
	return true
}

// CollectUFM reads partitions, ports, switches, subnet manager settings and the version
// from UFM with GET requests and saves what the rules need in o.Out. The
// manifest is written last, so an interrupted run never reads as complete.
func CollectUFM(ctx context.Context, o UFMOptions) (UFMCollection, error) {
	out := UFMCollection{Inputs: map[string]string{}}
	c, err := newUFMClient(o)
	if err != nil {
		return out, err
	}
	if o.Out == "" {
		return out, errors.New("no output folder")
	}
	if err := os.MkdirAll(o.Out, 0o700); err != nil {
		return out, fmt.Errorf("output folder: %w", err)
	}
	// Files of an earlier run must not pass for this one.
	for _, name := range []string{UFMFileManifest, UFMFileVersion, UFMFilePkeys, UFMFilePorts, UFMFileSwitches, UFMFileSMConf} {
		if err := os.Remove(filepath.Join(o.Out, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return out, fmt.Errorf("output folder: %w", err)
		}
	}

	rejected := false
	files := map[string]string{}
	for i, step := range []struct {
		input, file string
		read        func(context.Context, *ufmClient) (any, []string, error)
	}{
		{ufmInputVersion, UFMFileVersion, readUFMVersion},
		{ufmInputPkeys, UFMFilePkeys, readUFMPkeys},
		{ufmInputPorts, UFMFilePorts, readUFMPorts},
		{ufmInputSwitch, UFMFileSwitches, readUFMSwitches},
		{ufmInputSMConf, UFMFileSMConf, readUFMSMConf},
	} {
		if rejected {
			out.Inputs[step.input] = "not asked, the login was rejected"
			continue
		}
		value, bad, err := step.read(ctx, c)
		if err != nil {
			var e *ufmError
			if errors.As(err, &e) {
				// Stop at once on a bad login, so the account is not locked,
				// and on a certificate we don't trust.
				if e.fatal || (i == 0 && e.status == 401) {
					return out, e
				}
				rejected = e.status == 401
			}
			bad = append(bad, err.Error())
		}
		if value != nil {
			sum, err := writeUFMFile(o.Out, step.file, value)
			if err != nil {
				return out, fmt.Errorf("output folder: %w", err)
			}
			files[step.file] = sum
		}
		out.Inputs[step.input] = ufmOK
		if len(bad) > 0 {
			out.Inputs[step.input] = strings.Join(bad, "; ")
		}
	}
	_, err = writeUFMFile(o.Out, UFMFileManifest, ufmManifest{
		Format: ufmFormat, Collector: o.Version,
		CollectedAt: time.Now().UTC().Format(time.RFC3339), Inputs: out.Inputs, Files: files,
	})
	if err != nil {
		return out, fmt.Errorf("output folder: %w", err)
	}
	return out, nil
}

// The read functions return the value to save (nil for nothing), what was
// wrong with it, and the error that stopped the read.

func readUFMVersion(ctx context.Context, c *ufmClient) (any, []string, error) {
	data, err := c.get(ctx, "/app/ufm_version", "")
	if err != nil {
		return nil, nil, err
	}
	v, err := ufmSanitizeVersion(data)
	if err != nil {
		return nil, nil, err
	}
	return v, nil, nil
}

func readUFMPkeys(ctx context.Context, c *ufmClient) (any, []string, error) {
	data, err := c.get(ctx, "/resources/pkeys", "guids_data=true")
	if err != nil {
		return nil, nil, err
	}
	parts, bad, err := ufmSanitizePkeys(data)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range parts {
		if slices.ContainsFunc(p.Guids, func(m ufmMember) bool { return m.Membership == nil }) {
			bad = append(bad, "some members come without a membership")
			break
		}
	}
	if _, ok := parts[fmt.Sprintf("0x%x", ufmDefaultPkey)]; !ok {
		bad = append(bad, "the default partition is missing")
	}
	return parts, bad, nil
}

func readUFMSwitches(ctx context.Context, c *ufmClient) (any, []string, error) {
	data, err := c.get(ctx, "/resources/systems", "type=switch")
	if err != nil {
		return nil, nil, err
	}
	switches, bad, err := ufmSanitizeSystems(data)
	if err != nil {
		return nil, nil, err
	}
	return switches, bad, nil
}

func readUFMSMConf(ctx context.Context, c *ufmClient) (any, []string, error) {
	// The guide's example asks for the whole configuration this way.
	data, err := c.get(ctx, "/app/smconf", "param_name")
	if err != nil {
		return nil, nil, err
	}
	sm, bad, err := ufmSanitizeSMConf(data)
	if err != nil {
		return nil, nil, err
	}
	// A setting the whole configuration leaves out is asked for by name. Only
	// these two, which are not secrets: a key is never asked for by name.
	for _, s := range []struct {
		name    string
		missing bool
	}{{"m_key_protection_level", sm.Protection == nil}, {"part_enforce", sm.PartEnforce == ""}} {
		if !s.missing {
			continue
		}
		data, err := c.get(ctx, "/app/smconf", "param_name="+s.name)
		if err != nil {
			bad = append(bad, s.name+" could not be asked for: "+err.Error())
			if stop := errorStatusOnly(err); stop != nil {
				return sm, bad, stop
			}
			continue
		}
		bad = append(bad, ufmAskSetting(&sm, s.name, data)...)
	}
	return sm, bad, nil
}

// readUFMPorts reads every page. What was read is kept when a later page
// fails, but the input is then not complete.
func readUFMPorts(ctx context.Context, c *ufmClient) (any, []string, error) {
	ports := []ufmPort{}
	var bad problems
	var first ufmPage
	seen := map[string]bool{}
	read, pages := 0, 1
	for n := 1; n <= pages; n++ {
		data, err := c.get(ctx, "/resources/ports", fmt.Sprintf("page_number=%d&rpp=%d", n, ufmPageSize))
		var page ufmPage
		var faults []string
		if err == nil {
			page, faults, err = ufmSanitizePage(data)
		}
		if err != nil {
			if n == 1 {
				return nil, nil, err
			}
			return ports, append(bad, fmt.Sprintf("paging stopped at page %d of %d: %v", n, pages, err)), errorStatusOnly(err)
		}
		for _, f := range faults {
			bad.add(f)
		}
		if n == 1 {
			first = page
			if page.Pages < 0 || page.Pages > ufmMaxPages {
				return nil, nil, fmt.Errorf("the answer claims %d pages", page.Pages)
			}
			pages = page.Pages
		} else if page.Pages != first.Pages || page.Total != first.Total || page.Filtered != first.Filtered {
			bad.add("the number of ports or pages changed while paging")
		}
		for _, p := range page.Ports {
			if seen[p.Name] {
				bad.add("a port came twice")
				continue
			}
			seen[p.Name] = true
			ports = append(ports, p)
		}
		read += len(page.Ports)
	}
	switch {
	case first.Filtered != first.Total:
		bad.add("UFM filtered the port list")
	case first.Total == 0:
		bad.add("UFM lists no ports")
	case read != first.Total || len(ports) != first.Total:
		bad.add(fmt.Sprintf("%d of %d ports were read", len(ports), first.Total))
	}
	return ports, bad, nil
}

// errorStatusOnly passes on a rejected login or certificate failure, which
// stop the run, and drops an error already recorded as a problem.
func errorStatusOnly(err error) error {
	var e *ufmError
	if errors.As(err, &e) && (e.fatal || e.status == 401) {
		return e
	}
	return nil
}

// writeUFMFile writes one file readable by its owner only and returns the
// SHA-256 of what it wrote.
func writeUFMFile(dir, name string, v any) (string, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(dir, ".ufm-*") // mode 0600
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name()) // fails after the rename, which is fine
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	return fileSum(data), os.Rename(f.Name(), filepath.Join(dir, name))
}

func fileSum(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
