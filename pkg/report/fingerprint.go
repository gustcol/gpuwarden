// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Fingerprint returns what Build puts in Finding.Fingerprint, for an output that
// is not made from a Report.
func Fingerprint(f rules.Finding) string { return fingerprint(f) }

// fingerprint identifies a finding across scans. Two scans that see the same
// problem on the same object give the same value, whatever the order of the
// input, the severity of the rule or the version of the API group.
//
// It is "v1:" and the hex SHA-256 of these values, each written as its length
// in UTF-8 bytes, a colon and the text: rule id, API group (what is before the
// slash in apiVersion, empty for "v1"), kind, resource namespace, resource
// name, affected namespace, problem.
//
// The problem is the finding's Key, or its message when it has none. Messages
// name the container, path or grantee, so a second problem on an object someone
// already accepted gets a fingerprint of its own. A rule sets a Key when its
// message also holds data that changes by itself, such as a list of tenants.
//
// Some findings about the whole cluster (GPW-056, GPW-308 and GPW-320 for
// kube-apiserver pods) are reported on whichever object showed the problem
// first. The object is not part of the problem, so the five values about it are
// empty.
//
// It is a stable name, not a way to hide one: a person who can guess the values
// can check the guess. Changing this recipe, or a Key, needs a new prefix or a
// line in the release notes.
func fingerprint(f rules.Finding) string {
	group, _, found := strings.Cut(f.APIVersion, "/")
	if !found {
		group = ""
	}
	object := []string{group, f.Kind, f.Namespace, f.Name, AffectedNamespace(f)}
	if f.NoObject {
		object = make([]string, len(object))
	}
	problem := f.Key
	if problem == "" {
		problem = f.Message
	}
	h := sha256.New()
	for _, s := range append(append([]string{f.RuleID}, object...), problem) {
		s = string([]rune(s)) // bytes that are not UTF-8 become U+FFFD, as in the JSON
		h.Write([]byte(strconv.Itoa(len(s)) + ":" + s))
	}
	return "v1:" + hex.EncodeToString(h.Sum(nil))
}
