// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/ocsf"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// exports are the scan flags that write results for other products. They only
// write files.
type exports struct {
	dojo         string
	dojoPartial  bool
	accept       nameList // --accept-not-judged
	openReports  string
	policyReport string
	ocsf         string
	namespace    string // --namespace of the scan
}

const exportUsage = `  --defectdojo <file>   (name ending in .json) also write DefectDojo Generic Findings Import JSON. Not written
                     when the scan is incomplete (exit 3), because a reimport would
                     close findings nobody checked
  --defectdojo-partial  write it anyway. Upload that file with close_old_findings=false
  --accept-not-judged <ids>  write the DefectDojo file although these rules did not judge
                     or cover everything; a reimport may close findings of theirs
  --openreports <file>  also write OpenReports objects as YAML (you apply them)
  --policyreport <file>  also write the same as wgpolicyk8s.io/v1alpha2 PolicyReport objects,
                     for viewers that do not read OpenReports. Apply one of the two, not both
  --ocsf <file>       also write OCSF 1.3.0 events, one JSON object per line: a Compliance
                     Finding for each finding and for what each rule did (docs/INTEGRATIONS.md)
                     All four replace only a file GPUWarden wrote; another file there is exit 2`

func (e *exports) register(fs *flag.FlagSet) {
	fs.StringVar(&e.dojo, "defectdojo", "", "write DefectDojo Generic Findings Import JSON to this file")
	fs.BoolVar(&e.dojoPartial, "defectdojo-partial", false, "write the DefectDojo file of an incomplete scan too")
	fs.Var(&e.accept, "accept-not-judged", "rule ids whose not-judged parts do not stop the DefectDojo file; comma list, repeatable")
	fs.StringVar(&e.openReports, "openreports", "", "write OpenReports YAML to this file")
	fs.StringVar(&e.policyReport, "policyreport", "", "write wgpolicyk8s.io PolicyReport YAML to this file")
	fs.StringVar(&e.ocsf, "ocsf", "", "write OCSF events to this file")
}

func (e exports) wanted() bool { return e.dojo != "" || e.reportObjects() != "" || e.ocsf != "" }

// reportObjects is the flag that asks for Kubernetes report objects, if any.
func (e exports) reportObjects() string {
	switch {
	case e.openReports != "":
		return "--openreports"
	case e.policyReport != "":
		return "--policyreport"
	}
	return ""
}

// checkAccept refuses a rule id that no catalogue has, so that a typing
// mistake is not read as an acceptance.
func (e exports) checkAccept(rulesPath string) error {
	if len(e.accept) == 0 {
		return nil
	}
	if e.dojo == "" {
		return errors.New("--accept-not-judged needs --defectdojo")
	}
	catalogues := []func() ([]rules.Rule, error){rules.Default, rules.DefaultSlurm, rules.DefaultFabric, rules.DefaultUFM, rules.DefaultNFS, rules.DefaultLustre, rules.DefaultNVLink, rules.DefaultKVM, rules.DefaultBlueField, rules.DefaultSlurmKeys}
	if rulesPath != "" {
		catalogues = append(catalogues, func() ([]rules.Rule, error) { return loadRules(rulesPath) })
	}
	known := map[string]bool{}
	for _, load := range catalogues {
		rs, err := load()
		if err != nil {
			return err
		}
		for _, r := range rs {
			known[r.ID] = true
		}
	}
	for _, id := range e.accept {
		if !known[id] {
			return fmt.Errorf("--accept-not-judged: unknown rule %q", id)
		}
	}
	return nil
}

// prepare runs before the scan. It refuses paths that cannot be replaced and
// removes the DefectDojo file of an earlier scan. DefectDojo reads the format
// from the file name, hence the .json.
func (e exports) prepare(rulesPath string, otherOutputs ...string) error {
	if err := e.checkAccept(rulesPath); err != nil {
		return err
	}
	if err := distinct(e.dojo, append(otherOutputs, e.openReports, e.policyReport)...); err != nil {
		return err
	}
	if err := distinct(e.openReports, append(otherOutputs, e.policyReport)...); err != nil {
		return err
	}
	if err := distinct(e.policyReport, otherOutputs...); err != nil {
		return err
	}
	if err := prepareOCSF(e.ocsf, append(otherOutputs, e.dojo, e.openReports, e.policyReport)...); err != nil {
		return err
	}
	if e.dojo != "" {
		if !strings.HasSuffix(strings.ToLower(e.dojo), ".json") {
			return fmt.Errorf("--defectdojo %s: the file name must end in .json", e.dojo)
		}
		if err := replaceable("--defectdojo", e.dojo, report.IsDefectDojoExport, nil); err != nil {
			return err
		}
		if err := e.removeStale(); err != nil {
			return err
		}
	}
	if e.openReports != "" {
		if err := replaceable("--openreports", e.openReports, report.IsOpenReportsExport, yamlDocuments); err != nil {
			return err
		}
	}
	if e.policyReport != "" {
		return replaceable("--policyreport", e.policyReport, report.IsPolicyReportExport, yamlDocuments)
	}
	return nil
}

// prepareOCSF runs before a scan, anomaly or correlate run that writes OCSF.
// It refuses a path that cannot be replaced and removes the events of an
// earlier run, so that a run that fails leaves none to be shipped again.
func prepareOCSF(path string, others ...string) error {
	if path == "" {
		return nil
	}
	if err := distinct(path, others...); err != nil {
		return err
	}
	if err := replaceable("--ocsf", path, ocsf.IsExport, bufio.ScanLines); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("--ocsf: %w", err)
	}
	return nil
}

// writeOCSF writes what render gave.
func writeOCSF(path string, data []byte, err error) error {
	if err == nil {
		err = writeExport(path, data)
	}
	if err != nil {
		return fmt.Errorf("--ocsf: %w", err)
	}
	return nil
}

// A file of records, one after another, has no largest size: what tenants run
// decides it. So it is checked one record at a time, all of it, and only one
// record is held. maxRecord is far more than one record of an export: a report
// object is cut at 512 KiB and the texts of an event are bounded.
const maxRecord = 4 << 20

// yamlDocuments splits report objects, each of which starts with a "---" line.
func yamlDocuments(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.Index(data, []byte("\n---\n")); i >= 0 {
		return i + 1, data[:i+1], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// maxOwnDocument is more than a file that is one document can be: DefectDojo
// refuses to write one over 100 MB.
const maxOwnDocument = 256 << 20

// replaceable refuses a path an export must not be written to: a symlink, a
// directory or a device, behind which an old file would survive and look
// current, and a file GPUWarden did not write. An empty file is free to use.
// records parts a file of records, and is nil for a single document.
func replaceable(flagName, path string, ours func([]byte) bool, records bufio.SplitFunc) error {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("%s: %w", flagName, err)
	case !info.Mode().IsRegular():
		return fmt.Errorf("%s %s exists and is not a regular file", flagName, path)
	case info.Size() == 0:
		return nil
	}
	own := false
	switch {
	case records != nil:
		own, err = recordsAreOurs(path, ours, records)
	case info.Size() <= maxOwnDocument:
		var data []byte
		if data, err = os.ReadFile(path); err == nil {
			own = ours(data)
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", flagName, err)
	}
	if own {
		return nil
	}
	return fmt.Errorf("%s %s holds a file GPUWarden did not write: use another name, or remove it yourself", flagName, path)
}

// recordsAreOurs says whether every record of the file is one of ours, and
// there is one. It stops at the first that is not.
func recordsAreOurs(path string, ours func([]byte) bool, records bufio.SplitFunc) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	in := bufio.NewScanner(f)
	in.Buffer(make([]byte, 64<<10), maxRecord)
	in.Split(records)
	n := 0
	for in.Scan() {
		record := in.Bytes()
		if len(bytes.TrimSpace(record)) == 0 {
			continue
		}
		if !ours(record) {
			return false, nil
		}
		n++
	}
	if errors.Is(in.Err(), bufio.ErrTooLong) {
		return false, nil
	}
	return n > 0, in.Err()
}

// distinct refuses one file for two outputs, however the path is spelled.
func distinct(path string, others ...string) error {
	if path == "" {
		return nil
	}
	resolved := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if dir, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
			p = filepath.Join(dir, filepath.Base(p))
		}
		return p
	}
	info, statErr := os.Stat(path)
	for _, other := range others {
		if other == "" {
			continue
		}
		same := resolved(path) == resolved(other)
		if o, err := os.Stat(other); err == nil && statErr == nil {
			same = same || os.SameFile(info, o)
		}
		if same {
			return fmt.Errorf("%s is given for two outputs", path)
		}
	}
	return nil
}

// writeExport replaces path with a rename, so no reader sees half a file. A new
// file follows the umask and an existing one keeps its mode: an export lists
// weak spots, so who may read it is the user's decision.
func writeExport(path string, data []byte) error {
	s, err := stageExport(path, data)
	if err != nil {
		return err
	}
	defer s.discard()
	return s.commit()
}

// stagedFile is a complete export that has not replaced its target yet.
type stagedFile struct{ tmp, path string }

func (s *stagedFile) commit() error { return os.Rename(s.tmp, s.path) }

// discard removes what commit did not move.
func (s *stagedFile) discard() { _ = os.Remove(s.tmp) }

// commitExports moves each staged file into place. A rename can still fail
// after another went through, and then the error says which file is which.
func commitExports(staged []*stagedFile) error {
	for i, s := range staged {
		err := s.commit()
		switch {
		case err == nil:
		case i == 0:
			return err
		default:
			var done, left []string
			for j, f := range staged {
				if j < i {
					done = append(done, f.path)
				} else {
					left = append(left, f.path)
				}
			}
			return fmt.Errorf("replaced %s, not replaced %s: %w",
				strings.Join(done, " and "), strings.Join(left, " and "), err)
		}
	}
	return nil
}

// stageExport writes data beside path.
func stageExport(path string, data []byte) (s *stagedFile, err error) {
	mode, existing := fs.FileMode(0o666), false
	switch st, err := os.Lstat(path); {
	case err == nil && !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s exists and is not a regular file", path)
	case err == nil:
		mode, existing = st.Mode().Perm(), true
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	tmp := filepath.Join(filepath.Dir(path), fmt.Sprintf(".gpuwarden-%016x.tmp", rand.Uint64()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return nil, err
	}
	if existing { // the umask must not take away what the file had
		if err = f.Chmod(mode); err != nil {
			return nil, err
		}
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return &stagedFile{tmp: tmp, path: path}, nil
}

// removeStale deletes the DefectDojo file of an earlier scan, so a scan that
// fails or is refused leaves nothing old to upload again. A file GPUWarden did
// not write is left alone.
func (e exports) removeStale() error {
	data, err := os.ReadFile(e.dojo)
	if err != nil || !report.IsDefectDojoExport(data) {
		return nil
	}
	return os.Remove(e.dojo)
}

// write writes the requested files. refused is true when the DefectDojo file
// was asked for and not written because the scan is incomplete.
func (e exports) write(rep report.Report) (refused bool, err error) {
	// Both report files are written beside their targets first, so that one
	// that cannot be written leaves the other as it was.
	var staged []*stagedFile
	defer func() {
		for _, s := range staged {
			s.discard()
		}
	}()
	for _, out := range []struct {
		path   string
		render func(report.Report, report.OpenReportsOptions) ([]byte, error)
	}{{e.openReports, report.OpenReports}, {e.policyReport, report.PolicyReports}} {
		if out.path == "" {
			continue
		}
		data, err := out.render(rep, report.OpenReportsOptions{Namespace: e.namespace})
		if err != nil {
			return false, err
		}
		s, err := stageExport(out.path, data)
		if err != nil {
			return false, err
		}
		staged = append(staged, s)
	}
	if e.ocsf != "" {
		data, err := ocsf.Scan(rep, e.namespace)
		if err != nil {
			return false, err
		}
		s, err := stageExport(e.ocsf, data)
		if err != nil {
			return false, err
		}
		staged = append(staged, s)
	}
	if err := commitExports(staged); err != nil {
		return false, err
	}
	if e.dojo == "" {
		return false, nil
	}
	data, err := report.DefectDojo(rep, report.DefectDojoOptions{AllowUnchecked: e.dojoPartial, Accept: e.accept})
	var unchecked *report.UncheckedError
	if errors.As(err, &unchecked) {
		fmt.Fprintf(os.Stderr, "error: %s not written: %v (--defectdojo-partial writes it anyway)\n", e.dojo, err)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, writeExport(e.dojo, data)
}
