// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Every release needs a dated section in CHANGELOG.md, and that section is the
// text of the GitHub release.

const (
	changelogFile = "CHANGELOG.md"
	// notesFile is the release text, written next to the archives.
	notesFile = "release-notes.md"
)

var (
	// datedHeading is "## 0.1.0 - 2026-01-31".
	datedHeading = regexp.MustCompile(`^## (\S+) - (\d{4}-\d{2}-\d{2})\s*$`)
	// relativeLink is a Markdown link to a file in the repository.
	relativeLink = regexp.MustCompile(`\]\(([^)#:]+(#[^)]*)?)\)`)
)

type release struct {
	heading string
	body    []string
}

// releaseSection returns the text of the section for the tag, without its
// heading. It fails when the section is missing, undated, empty or marked as
// not released, and when the file already lists a newer version.
func releaseSection(changelog, tag string) (string, error) {
	version := strings.TrimPrefix(tag, "v")
	var releases []release
	open := false
	for _, line := range strings.Split(strings.ReplaceAll(changelog, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "## ") {
			open = strings.TrimSpace(line) != "## Unreleased"
			if open {
				releases = append(releases, release{heading: line})
			}
			continue
		}
		if open {
			r := &releases[len(releases)-1]
			r.body = append(r.body, line)
		}
	}

	var found []release
	for _, r := range releases {
		fields := strings.Fields(r.heading)
		if len(fields) < 2 || !tagVersion.MatchString("v"+fields[1]) {
			return "", fmt.Errorf("%s: %q is not a version heading", changelogFile, r.heading)
		}
		switch {
		case fields[1] == version:
			found = append(found, r)
		case compareVersions(fields[1], version) > 0:
			return "", fmt.Errorf("%s already lists %s, which is newer than %s", changelogFile, fields[1], version)
		}
	}
	if len(found) == 0 {
		return "", fmt.Errorf("%s has no section for %s: add \"## %s - YYYY-MM-DD\"", changelogFile, version, version)
	}
	if len(found) > 1 {
		return "", fmt.Errorf("%s has more than one section for %s", changelogFile, version)
	}

	r := found[0]
	text := strings.TrimSpace(strings.Join(r.body, "\n"))
	if strings.Contains(strings.ToLower(r.heading+"\n"+text), "not released yet") {
		return "", fmt.Errorf("%s: the section for %s says \"not released yet\"", changelogFile, version)
	}
	m := datedHeading.FindStringSubmatch(r.heading)
	if m == nil {
		return "", fmt.Errorf("%s: %q needs a date, as in \"## %s - YYYY-MM-DD\"", changelogFile, r.heading, version)
	}
	if _, err := time.Parse(time.DateOnly, m[2]); err != nil {
		return "", fmt.Errorf("%s: %s is not a date", changelogFile, m[2])
	}
	if !hasContent(r.body) {
		return "", errors.New(changelogFile + ": the section for " + version + " is empty")
	}
	return text, nil
}

// hasContent says whether there is anything besides headings and comments.
func hasContent(lines []string) bool {
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "<!--") {
			return true
		}
	}
	return false
}

// releaseNotes is the text of the GitHub release. Links to files in the
// repository are pointed at the tag, since a release page has no folder.
func releaseNotes(changelog, tag string) ([]byte, error) {
	section, err := releaseSection(changelog, tag)
	if err != nil {
		return nil, err
	}
	blob := repoURL + "/blob/" + tag + "/"
	section = relativeLink.ReplaceAllString(section, "]("+blob+"${1})")
	return []byte(section + "\n\n## Verify this download\n\n" +
		"[How to check the signature and checksums](" + blob + "docs/RELEASING.md#verify-a-download).\n"), nil
}

// compareVersions orders two versions without the leading v by SemVer
// precedence. Both must match tagVersion.
func compareVersions(a, b string) int {
	coreA, preA, _ := strings.Cut(a, "-")
	coreB, preB, _ := strings.Cut(b, "-")
	numbersA, numbersB := strings.Split(coreA, "."), strings.Split(coreB, ".")
	for i := range numbersA {
		if c := compareNumbers(numbersA[i], numbersB[i]); c != 0 {
			return c
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "": // the release comes after its prereleases
		return 1
	case preB == "":
		return -1
	}
	idsA, idsB := strings.Split(preA, "."), strings.Split(preB, ".")
	for i := 0; i < len(idsA) && i < len(idsB); i++ {
		numA, numB := isNumber(idsA[i]), isNumber(idsB[i])
		var c int
		switch {
		case numA && numB:
			c = compareNumbers(idsA[i], idsB[i])
		case numA: // numbers come before words
			c = -1
		case numB:
			c = 1
		default:
			c = strings.Compare(idsA[i], idsB[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(idsA), len(idsB))
}

// compareNumbers compares decimal numbers without leading zeros, of any size.
func compareNumbers(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func isNumber(s string) bool { return strings.Trim(s, "0123456789") == "" }
