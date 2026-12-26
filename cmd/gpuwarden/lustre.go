// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanLustre scans saved settings of Lustre servers.
func scanLustre(s savedScan) int {
	return scanSaved(s, savedSource{flag: "--lustre-dir", source: "lustre-dir:", of: "a Lustre", platform: rules.PlatformLustre,
		catalogue: rules.DefaultLustre, read: collect.LustreFromDir})
}
