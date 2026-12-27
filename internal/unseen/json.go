// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package unseen writes out the characters of an output that a viewer does not
// show.
package unseen

import (
	"bytes"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// JSON writes DEL, the C1 controls and the bidirectional controls of an encoded
// document as \uXXXX, since people read the file in a terminal and
// encoding/json leaves them as they are. They can only stand inside a string,
// so a reader decodes the same values.
func JSON(data []byte) []byte {
	unseen := func(r rune) bool { return r >= 0x7f && r <= 0x9f || unicode.Is(unicode.Bidi_Control, r) }
	if bytes.IndexFunc(data, unseen) < 0 {
		return data
	}
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)
		if unseen(r) {
			out = fmt.Appendf(out, `\u%04x`, r)
		} else {
			out = append(out, data[:n]...)
		}
		data = data[n:]
	}
	return out
}
