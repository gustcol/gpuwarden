// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const tokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token" // #nosec G101 -- a path, not a credential

// inClusterArgs drops --request-timeout when the CLI has to use the service
// account of the pod it runs in. kubectl and oc only do that when no connection
// flag is given, and count --request-timeout as one: with it they try
// localhost:8080 instead. The caller's context still ends a call that hangs.
func inClusterArgs(args []string, getenv func(string) string, exists func(string) bool) []string {
	if getenv("KUBERNETES_SERVICE_HOST") == "" || !exists(tokenFile) {
		return args
	}
	for _, a := range args {
		if a == "--kubeconfig" || a == "--context" || strings.HasPrefix(a, "--kubeconfig=") || strings.HasPrefix(a, "--context=") {
			return args
		}
	}
	files := filepath.SplitList(getenv("KUBECONFIG"))
	if len(files) == 0 && getenv("HOME") != "" {
		files = []string{filepath.Join(getenv("HOME"), ".kube", "config")}
	}
	if slices.ContainsFunc(files, func(f string) bool { return f != "" && exists(f) }) {
		return args
	}
	return slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "--request-timeout") })
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
