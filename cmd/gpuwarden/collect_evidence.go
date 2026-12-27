// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/gustcol/gpuwarden/pkg/records"
)

// emptyOrForeign says why a saved file is no evidence of a healthy source, or
// "". A converter reads an empty file and a file of error text without
// complaint, which would pass for "nothing happened". allowed is set when a
// file of 0 bytes was accepted because of allowEmpty, which covers nothing
// else.
func emptyOrForeign(source, path string, allowEmpty bool) (why string, allowed bool) {
	f, err := os.Open(path)
	if err != nil {
		return "an input file cannot be read", false
	}
	defer f.Close()
	st, err := f.Stat()
	switch {
	case err != nil:
		return "an input file cannot be read", false
	case st.Size() == 0 && allowEmpty:
		return "", true
	case st.Size() == 0:
		return "an input file is empty (allowEmpty: true says that this is normal)", false
	}
	// The start of a line is enough to judge it. A saved List on one line can
	// be larger than any buffer.
	r := bufio.NewReaderSize(f, 1<<20)
	for atStart := true; ; {
		line, err := r.ReadSlice('\n')
		if atStart && len(line) > 0 {
			if is, known := records.ExpectedLine(source, bytes.TrimRight(line, "\r\n")); is || !known {
				return "", false
			}
		}
		atStart = !errors.Is(err, bufio.ErrBufferFull)
		switch {
		case errors.Is(err, io.EOF):
			return "an input file holds no line in the expected format", false
		case err != nil && atStart:
			return "an input file cannot be read", false
		}
	}
}
