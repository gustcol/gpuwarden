// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// A list is split into its items while it is read, so that no object is held
// whole before its size is known. encoding/json cannot do that: its Decoder
// buffers a value before it says how large it is.

// objectID is who an object is that was too large to keep.
type objectID struct{ namespace, name, uid string }

const (
	// maxString is the most kept of a name while an object is skipped.
	maxString = 600
	// maxListMeta is the most kept of the metadata of a list.
	maxListMeta = 64 << 10
)

// decodeList reads one list object of the given kind, hands every item to each
// and returns the continue token. An item over maxObject bytes is not kept:
// each gets its identity and no bytes. The bytes are only valid during the
// call. A body that is cut off, is not a list of that kind or has no items is
// an error, so that it is not taken for an empty list.
func decodeList(r io.Reader, kind string, maxObject int, each func(item []byte, big *objectID) error) (next string, err error) {
	s := &listScanner{r: bufio.NewReaderSize(r, 32<<10)}
	if err := s.expect('{'); err != nil {
		return "", err
	}
	seen := false
	var item []byte
	for first := true; ; first = false {
		c, err := s.peek()
		if err != nil {
			return "", err
		}
		if c == '}' {
			break
		}
		if !first {
			if err := s.expect(','); err != nil {
				return "", err
			}
		}
		var key string
		if err := s.decode(&key, maxString); err != nil {
			return "", err
		}
		if err := s.expect(':'); err != nil {
			return "", err
		}
		switch key {
		case "kind":
			var got string
			if err := s.decode(&got, maxString); err != nil {
				return "", err
			}
			if got != kind+"List" {
				return "", fmt.Errorf("the answer is a %.40q, not a %sList", got, kind)
			}
		case "metadata":
			var m struct {
				Continue string `json:"continue"`
			}
			if err := s.decode(&m, maxListMeta); err != nil {
				return "", err
			}
			next = m.Continue
		case "items":
			seen = true
			c, err := s.peek()
			if err != nil {
				return "", err
			}
			if c == 'n' {
				var none []json.RawMessage
				if err := s.decode(&none, maxString); err != nil {
					return "", err
				}
				continue
			}
			if err := s.expect('['); err != nil {
				return "", errors.New("items is not a list")
			}
			for n := 0; ; n++ {
				c, err := s.peek()
				if err != nil {
					return "", err
				}
				if c == ']' {
					break
				}
				if n > 0 {
					if err := s.expect(','); err != nil {
						return "", err
					}
				}
				var id objectID
				var big bool
				if item, big, err = s.value(item[:0], maxObject, &id); err != nil {
					return "", err
				}
				if big {
					err = each(nil, &id)
				} else {
					err = each(item, nil)
				}
				if err != nil {
					return "", err
				}
			}
			if err := s.expect(']'); err != nil {
				return "", err
			}
		default:
			if _, _, err := s.value(nil, 0, nil); err != nil {
				return "", err
			}
		}
	}
	if !seen {
		return "", errors.New("the answer has no items")
	}
	return next, nil
}

type listScanner struct{ r *bufio.Reader }

// peek returns the next byte that is not white space, without taking it.
func (s *listScanner) peek() (byte, error) {
	for {
		b, err := s.r.Peek(1)
		if err != nil {
			return 0, cutOff(err)
		}
		switch b[0] {
		case ' ', '\t', '\r', '\n':
			_, _ = s.r.Discard(1)
		default:
			return b[0], nil
		}
	}
}

func (s *listScanner) expect(want byte) error {
	c, err := s.peek()
	if err != nil {
		return err
	}
	if c != want {
		return fmt.Errorf("not a list: %q where %q should be", c, want)
	}
	_, _ = s.r.Discard(1)
	return nil
}

func cutOff(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// decode reads the next value into v. It may be no longer than limit.
func (s *listScanner) decode(v any, limit int) error {
	raw, big, err := s.value(nil, limit, nil)
	if err != nil {
		return err
	}
	if big {
		return errors.New("a field of the list is too large")
	}
	return json.Unmarshal(raw, v)
}

// value reads one JSON value and appends it to buf while it is no longer than
// limit, else big is true and the rest is only skipped. With id, it notes
// metadata.namespace, name and uid of an object on the way. It only follows
// strings and brackets: what is kept is checked when it is decoded.
func (s *listScanner) value(buf []byte, limit int, id *objectID) (out []byte, big bool, err error) {
	c, err := s.peek()
	if err != nil {
		return buf, false, err
	}
	var (
		depth             int
		inString, escaped bool
		scalar            = c != '{' && c != '[' && c != '"'
		text              []byte // of the string being read, near the top
		last, outer, key  string
		isValue           bool
	)
	for {
		if _, err := s.r.Peek(1); err != nil {
			return buf, big, cutOff(err)
		}
		chunk, _ := s.r.Peek(s.r.Buffered())
		n, done := 0, false
		for n < len(chunk) && !done {
			b := chunk[n]
			if scalar {
				switch b {
				case ',', '}', ']', ' ', '\t', '\r', '\n':
					done = true
					continue
				}
				n++
				continue
			}
			n++
			near := id != nil && depth <= 2
			if inString {
				switch {
				case escaped:
					escaped = false
				case b == '\\':
					escaped = true
				case b == '"':
					inString = false
					done = depth == 0
					if near {
						var str string
						if json.Unmarshal(append(append([]byte{'"'}, text...), '"'), &str) != nil {
							str = ""
						}
						switch {
						case !isValue:
							last = str
						case depth == 2 && outer == "metadata" && key == "namespace":
							id.namespace = str
						case depth == 2 && outer == "metadata" && key == "name":
							id.name = str
						case depth == 2 && outer == "metadata" && key == "uid":
							id.uid = str
						}
					}
					continue
				}
				if near && len(text) < maxString {
					text = append(text, b)
				}
				continue
			}
			switch b {
			case '"':
				inString, text = true, text[:0]
			case ':':
				isValue = true
				switch depth {
				case 1:
					outer = last
				case 2:
					key = last
				}
			case ',':
				isValue = false
			case '{', '[':
				depth++
				isValue = false
			case '}', ']':
				depth--
				done = depth <= 0
			}
		}
		if !big {
			if len(buf)+n > limit {
				big = true
			} else {
				buf = append(buf, chunk[:n]...)
			}
		}
		_, _ = s.r.Discard(n)
		if done {
			return buf, big, nil
		}
	}
}
