// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

// announceCluster returns a function for Selection.Before. It reads the
// effective context and API server with `config view --minify` (local, no
// cluster call), prints them to w and stores them in info. run may be nil to
// use the real CLI.
func announceCluster(sel collect.Selection, info *collect.ClusterInfo, run collect.Runner, w io.Writer) func(cli string) {
	return func(cli string) {
		*info = collect.Describe(context.Background(), cli, sel, run)
		fmt.Fprintln(w, info.String())
	}
}

// errNeedCluster is returned by requireExplicitCluster.
var errNeedCluster = errors.New(asProg("gpuwarden verify creates privileged pods in the cluster. " +
	"Name the cluster with --context <name> (and --kubeconfig <file> if needed), " +
	"or pass --yes to use whatever your kubeconfig points at right now"))

// requireExplicitCluster refuses to create pods unless the cluster was named
// with --context or the operator accepted the current one with --yes.
func requireExplicitCluster(ctxName string, yes bool) error {
	if ctxName == "" && !yes {
		return errNeedCluster
	}
	return nil
}
