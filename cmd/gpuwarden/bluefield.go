// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanBlueField scans saved settings of BlueField cards.
func scanBlueField(s savedScan) int {
	return scanSaved(s, savedSource{flag: "--bluefield-dir", source: "bluefield-dir:", of: "a BlueField", platform: rules.PlatformBlueField,
		catalogue: rules.DefaultBlueField, read: collect.BlueFieldFromDir})
}
