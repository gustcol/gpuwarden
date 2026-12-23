// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux || !(amd64 || arm64)

package nodecheck

// statNoSync has no statx to use here, where node-check finds no GPU node.
func statNoSync(path string, follow bool) (fileStat, error) { return statPortable(path, follow) }
