// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/findingmetrics"
	"github.com/gustcol/gpuwarden/pkg/report"
)

// exports are the scan flags that write results for other products. They only
// write files.
type exports struct {
	dojo        string
	dojoPartial bool
	openReports string
	namespace   string // --namespace of the scan
}

const exportUsage = `  --defectdojo <file>   (name ending in .json) also write DefectDojo Generic Findings Import JSON. Not written
                     when the scan is incomplete (exit 3), because a reimport would
                     close findings nobody checked
  --defectdojo-partial  write it anyway. Upload that file with close_old_findings=false
  --openreports <file>  also write OpenReports objects as YAML (you apply them)`

func (e *exports) register(fs *flag.FlagSet) {
	fs.StringVar(&e.dojo, "defectdojo", "", "write DefectDojo Generic Findings Import JSON to this file")
	fs.BoolVar(&e.dojoPartial, "defectdojo-partial", false, "write the DefectDojo file of an incomplete scan too")
	fs.StringVar(&e.openReports, "openreports", "", "write OpenReports YAML to this file")
}

func (e exports) wanted() bool { return e.dojo != "" || e.openReports != "" }

// prepare runs before the scan. It refuses paths that cannot be replaced and
// removes the DefectDojo file of an earlier scan. DefectDojo reads the format
// from the file name, hence the .json.
func (e exports) prepare() error {
	if e.dojo != "" {
		if !strings.HasSuffix(strings.ToLower(e.dojo), ".json") {
			return fmt.Errorf("--defectdojo %s: the file name must end in .json", e.dojo)
		}
		if err := replaceable("--defectdojo", e.dojo); err != nil {
			return err
		}
		if err := e.removeStale(); err != nil {
			return err
		}
	}
	if e.openReports != "" {
		return replaceable("--openreports", e.openReports)
	}
	return nil
}

// replaceable refuses a symlink, a directory or a device: an old file behind
// one would survive the scan and look current.
func replaceable(flagName, path string) error {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%s %s exists and is not a regular file", flagName, path)
	}
	return nil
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
	if e.openReports != "" {
		data, err := report.OpenReports(rep, report.OpenReportsOptions{Namespace: e.namespace})
		if err == nil {
			err = findingmetrics.WriteFile(e.openReports, data)
		}
		if err != nil {
			return false, err
		}
	}
	if e.dojo == "" {
		return false, nil
	}
	data, err := report.DefectDojo(rep, report.DefectDojoOptions{AllowUnchecked: e.dojoPartial})
	var unchecked *report.UncheckedError
	if errors.As(err, &unchecked) {
		fmt.Fprintf(os.Stderr, "error: %s not written: %v (--defectdojo-partial writes it anyway)\n", e.dojo, err)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, findingmetrics.WriteFile(e.dojo, data)
}
