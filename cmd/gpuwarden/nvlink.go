// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanNVLink scans saved NVLink partitions of a rack-scale system.
func scanNVLink(s savedScan) int {
	return scanSaved(s, savedSource{flag: "--nvlink-dir", source: "nvlink-dir:", of: "an NVLink", platform: rules.PlatformNVLink,
		catalogue: rules.DefaultNVLink, read: collect.NVLinkFromDir})
}
