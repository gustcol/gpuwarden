// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package telemetry

// statDevice is only meaningful on Linux. Elsewhere the scan falls back to
// the path match, and says so in the record.
func statDevice(string) (DevNode, error) { return DevNode{}, errNoStat }
