// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"bytes"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This reads as much of TOML as Kata configuration files need: tables, arrays
// of tables, dotted and quoted keys, strings, booleans, arrays and inline
// tables. Numbers and dates are kept as text. It refuses what it does not
// understand and anything defined twice.

type tomlTable = map[string]any

// tomlRaw is a number or a date.
type tomlRaw string

// defined marks a table that may not be opened again. A key cannot hold a NUL.
const defined = "\x00"

const (
	maxTOMLDepth = 16
	maxTOMLKey   = 16
)

var errTOML = errors.New("not TOML that node-check reads")

var tomlScalarRe = regexp.MustCompile(`^([-+]?(inf|nan|0x[0-9A-Fa-f_]+|0o[0-7_]+|0b[01_]+|[0-9][0-9_]*(\.[0-9_]+)?([eE][-+]?[0-9_]+)?)|[0-9]{4}-[0-9]{2}-[0-9]{2}([Tt][0-9:.]+([Zz]|[-+][0-9:]+)?)?|[0-9]{2}:[0-9]{2}(:[0-9.]+)?)$`)

type tomlParser struct {
	data  []byte
	pos   int
	depth int
}

func parseTOML(data []byte) (tomlTable, error) {
	data = bytes.ReplaceAll(bytes.TrimPrefix(data, []byte("\ufeff")), []byte("\r\n"), []byte("\n"))
	if !utf8.Valid(data) {
		return nil, errTOML
	}
	for _, c := range data {
		if c != '\n' && c != '\t' && (c < 0x20 || c == 0x7f) {
			return nil, errTOML
		}
	}
	p := &tomlParser{data: data}
	root := tomlTable{}
	current := root
	for {
		p.skip(true)
		if p.pos >= len(p.data) {
			return root, nil
		}
		var err error
		if p.peek() == '[' {
			current, err = p.header(root)
		} else {
			err = p.pair(current)
		}
		if err != nil {
			return nil, err
		}
		p.skip(false)
		if p.pos < len(p.data) && p.peek() != '\n' {
			return nil, errTOML
		}
	}
}

func (p *tomlParser) peek() byte {
	if p.pos < len(p.data) {
		return p.data[p.pos]
	}
	return 0
}

func (p *tomlParser) eat(s string) bool {
	if bytes.HasPrefix(p.data[p.pos:], []byte(s)) {
		p.pos += len(s)
		return true
	}
	return false
}

// skip passes over blanks and comments, and over line ends when lines is set.
func (p *tomlParser) skip(lines bool) {
	for p.pos < len(p.data) {
		switch c := p.data[p.pos]; {
		case c == ' ' || c == '\t' || (c == '\n' && lines):
			p.pos++
		case c == '#':
			for p.pos < len(p.data) && p.data[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

// header reads [a.b] or [[a.b]] and returns the table that follows it.
func (p *tomlParser) header(root tomlTable) (tomlTable, error) {
	p.pos++
	array := p.eat("[")
	keys, err := p.key()
	if err != nil || !p.eat("]") || (array && !p.eat("]")) {
		return nil, errTOML
	}
	parent, err := descend(root, keys[:len(keys)-1])
	if err != nil {
		return nil, err
	}
	name := keys[len(keys)-1]
	old, exists := parent[name]
	if array {
		list, isList := old.([]tomlTable)
		if exists && !isList {
			return nil, errTOML
		}
		t := tomlTable{}
		parent[name] = append(list, t)
		return t, nil
	}
	if !exists {
		old = tomlTable{}
		parent[name] = old
	}
	t, ok := old.(tomlTable)
	if !ok || t[defined] != nil {
		return nil, errTOML
	}
	t[defined] = true
	return t, nil
}

// descend walks to a table, making the ones that are not there.
func descend(t tomlTable, keys []string) (tomlTable, error) {
	for _, k := range keys {
		switch next := t[k].(type) {
		case nil:
			made := tomlTable{}
			t[k], t = made, made
		case tomlTable:
			t = next
		case []tomlTable:
			t = next[len(next)-1]
		default:
			return nil, errTOML
		}
	}
	return t, nil
}

// key reads a key, which may be dotted and quoted.
func (p *tomlParser) key() ([]string, error) {
	var keys []string
	for {
		p.skip(false)
		var k string
		if c := p.peek(); c == '"' || c == '\'' {
			var err error
			if k, err = p.str(false); err != nil {
				return nil, err
			}
		} else {
			start := p.pos
			for isBare(p.peek()) {
				p.pos++
			}
			if k = string(p.data[start:p.pos]); k == "" {
				return nil, errTOML
			}
		}
		if strings.Contains(k, defined) || len(keys) >= maxTOMLKey {
			return nil, errTOML
		}
		keys = append(keys, k)
		p.skip(false)
		if !p.eat(".") {
			return keys, nil
		}
	}
}

func isBare(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func (p *tomlParser) pair(t tomlTable) error {
	keys, err := p.key()
	if err != nil || !p.eat("=") {
		return errTOML
	}
	for _, k := range keys[:len(keys)-1] {
		if t, err = descend(t, []string{k}); err != nil {
			return err
		}
		t[defined] = true
	}
	name := keys[len(keys)-1]
	if _, exists := t[name]; exists {
		return errTOML
	}
	p.skip(false)
	t[name], err = p.value()
	return err
}

func (p *tomlParser) value() (any, error) {
	if p.depth++; p.depth > maxTOMLDepth {
		return nil, errTOML
	}
	defer func() { p.depth-- }()
	switch p.peek() {
	case '"', '\'':
		return p.str(true)
	case '[':
		p.pos++
		list := []any{}
		for {
			p.skip(true)
			if p.eat("]") {
				return list, nil
			}
			v, err := p.value()
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			p.skip(true)
			if !p.eat(",") && p.peek() != ']' {
				return nil, errTOML
			}
		}
	case '{':
		p.pos++
		t := tomlTable{}
		p.skip(false)
		for !p.eat("}") {
			if err := p.pair(t); err != nil {
				return nil, err
			}
			p.skip(false)
			if p.eat(",") {
				p.skip(false)
			} else if p.peek() != '}' {
				return nil, errTOML
			}
		}
		t[defined] = true
		return t, nil
	}
	start := p.pos
	for p.pos < len(p.data) && !strings.ContainsRune(" \t\n,]}#", rune(p.data[p.pos])) {
		p.pos++
	}
	switch s := string(p.data[start:p.pos]); {
	case s == "true":
		return true, nil
	case s == "false":
		return false, nil
	case tomlScalarRe.MatchString(s):
		return tomlRaw(s), nil
	}
	return nil, errTOML
}

// str reads a basic or literal string, on several lines when multi allows it.
func (p *tomlParser) str(multi bool) (string, error) {
	quote := string(p.data[p.pos : p.pos+1])
	end := quote
	long := multi && p.eat(quote+quote+quote)
	if long {
		end = quote + quote + quote
		p.eat("\n")
	} else {
		p.pos++
	}
	var out strings.Builder
	for p.pos < len(p.data) {
		if p.eat(end) {
			// Up to two quotes may sit right before the closing ones.
			for i := 0; long && i < 2 && p.eat(quote); i++ {
				out.WriteString(quote)
			}
			return out.String(), nil
		}
		c := p.data[p.pos]
		p.pos++
		switch {
		case c == '\n' && !long:
			return "", errTOML
		case c == '\\' && quote == `"`:
			if err := p.escape(&out, long); err != nil {
				return "", err
			}
		default:
			out.WriteByte(c)
		}
	}
	return "", errTOML
}

func (p *tomlParser) escape(out *strings.Builder, long bool) error {
	if p.pos >= len(p.data) {
		return errTOML
	}
	c := p.data[p.pos]
	p.pos++
	if i := strings.IndexByte(`btnfr"\`, c); i >= 0 {
		out.WriteByte("\b\t\n\f\r\"\\"[i])
		return nil
	}
	digits := map[byte]int{'u': 4, 'U': 8}[c]
	if digits > 0 {
		if p.pos+digits > len(p.data) {
			return errTOML
		}
		n, err := strconv.ParseUint(string(p.data[p.pos:p.pos+digits]), 16, 32)
		if err != nil || n > utf8.MaxRune || !utf8.ValidRune(rune(n)) {
			return errTOML
		}
		p.pos += digits
		out.WriteRune(rune(n))
		return nil
	}
	// A backslash at the end of a line joins it to the next text.
	p.pos--
	rest := bytes.TrimLeft(p.data[p.pos:], " \t")
	if !long || len(rest) == 0 || rest[0] != '\n' {
		return errTOML
	}
	p.pos = len(p.data) - len(bytes.TrimLeft(rest, " \t\n"))
	return nil
}

// mergeTOML lays a drop-in over a file: tables are merged key by key and
// everything else is replaced.
func mergeTOML(base, over tomlTable) {
	for k, v := range over {
		from, ok1 := v.(tomlTable)
		to, ok2 := base[k].(tomlTable)
		if ok1 && ok2 {
			mergeTOML(to, from)
		} else {
			base[k] = v
		}
	}
}
