// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package sarif_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A small validator for the draft-04 keywords the official SARIF schema uses.
// A keyword it does not know is an error, so it cannot pass a document by
// ignoring part of the schema.
func validate(root, schema map[string]any, doc any, path string) []string {
	if ref, ok := schema["$ref"].(string); ok {
		defs, _ := root["definitions"].(map[string]any)
		target, ok := defs[strings.TrimPrefix(ref, "#/definitions/")].(map[string]any)
		if !ok {
			return []string{path + ": unresolved $ref " + ref}
		}
		return validate(root, target, doc, path)
	}
	var errs []string
	fail := func(format string, a ...any) { errs = append(errs, path+": "+fmt.Sprintf(format, a...)) }
	for key, val := range schema {
		switch key {
		case "$schema", "id", "title", "description", "default", "definitions", "properties":
		case "type":
			types, many := val.([]any)
			if !many {
				types = []any{val}
			}
			known := false
			for _, typ := range types {
				known = known || isType(typ.(string), doc)
			}
			if !known {
				fail("want %s, got %T", val, doc)
			}
		case "enum":
			found := false
			for _, e := range val.([]any) {
				found = found || reflect.DeepEqual(e, doc)
			}
			if !found {
				fail("%v is not one of %v", doc, val)
			}
		case "required":
			if m, ok := doc.(map[string]any); ok {
				for _, r := range val.([]any) {
					if _, present := m[r.(string)]; !present {
						fail("missing required %q", r)
					}
				}
			}
		case "additionalProperties":
			m, ok := doc.(map[string]any)
			if !ok {
				continue
			}
			props, _ := schema["properties"].(map[string]any)
			for k, v := range m {
				if _, known := props[k]; known {
					continue
				}
				if sub, ok := val.(map[string]any); ok {
					errs = append(errs, validate(root, sub, v, path+"."+k)...)
				} else if val == false {
					fail("property %q is not allowed", k)
				}
			}
		case "items":
			if l, ok := doc.([]any); ok {
				for i, e := range l {
					errs = append(errs, validate(root, val.(map[string]any), e, fmt.Sprintf("%s[%d]", path, i))...)
				}
			}
		case "minItems":
			if l, ok := doc.([]any); ok && len(l) < int(val.(float64)) {
				fail("fewer than %v items", val)
			}
		case "uniqueItems":
			if l, ok := doc.([]any); ok && val == true {
				seen := map[string]bool{}
				for _, e := range l {
					b, _ := json.Marshal(e)
					if seen[string(b)] {
						fail("repeated item %s", b)
					}
					seen[string(b)] = true
				}
			}
		case "minimum":
			if n, ok := doc.(float64); ok && n < val.(float64) {
				fail("%v is below %v", n, val)
			}
		case "maximum":
			if n, ok := doc.(float64); ok && n > val.(float64) {
				fail("%v is above %v", n, val)
			}
		case "pattern":
			if s, ok := doc.(string); ok && !regexp.MustCompile(val.(string)).MatchString(s) {
				fail("%q does not match %s", s, val)
			}
		case "format":
			if s, ok := doc.(string); ok && !hasFormat(val.(string), s) {
				fail("%q is not a %s", s, val)
			}
		case "anyOf", "oneOf":
			matched := 0
			for _, sub := range val.([]any) {
				if len(validate(root, sub.(map[string]any), doc, path)) == 0 {
					matched++
				}
			}
			if matched == 0 || (key == "oneOf" && matched > 1) {
				fail("%s matched %d alternatives", key, matched)
			}
		default:
			fail("validator does not know the keyword %q", key)
		}
	}
	if m, ok := doc.(map[string]any); ok {
		props, _ := schema["properties"].(map[string]any)
		for k, v := range m {
			if sub, ok := props[k].(map[string]any); ok {
				errs = append(errs, validate(root, sub, v, path+"."+k)...)
			}
		}
	}
	return errs
}

func isType(typ string, doc any) bool {
	switch v := doc.(type) {
	case map[string]any:
		return typ == "object"
	case []any:
		return typ == "array"
	case string:
		return typ == "string"
	case bool:
		return typ == "boolean"
	case float64:
		return typ == "number" || (typ == "integer" && v == float64(int64(v)))
	}
	return typ == "null"
}

func hasFormat(format, s string) bool {
	switch format {
	case "uri":
		u, err := url.Parse(s)
		return err == nil && u.IsAbs() && !strings.Contains(s, " ")
	case "uri-reference":
		_, err := url.Parse(s)
		return err == nil && !strings.ContainsAny(s, " \\\n")
	case "date-time":
		_, err := time.Parse(time.RFC3339, s)
		return err == nil
	}
	return false
}

func officialSchema(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

func checkSchema(t *testing.T, name string, data []byte) {
	t.Helper()
	schema := officialSchema(t)
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for _, e := range validate(schema, schema, doc, "$") {
		t.Errorf("%s: %s", name, e)
	}
}

func TestSchemaValidatorRejectsBadLogs(t *testing.T) {
	schema := officialSchema(t)
	run := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},`
	for name, doc := range map[string]string{
		"no runs":          `{"version":"2.1.0"}`,
		"bad version":      `{"version":"2.0.0","runs":[]}`,
		"unknown property": `{"version":"2.1.0","runs":[],"extra":1}`,
		"no message":       run + `"results":[{"ruleId":"a"}]}]}`,
		"line zero":        run + `"results":[{"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":0}}}]}]}]}`,
		"bad level":        run + `"results":[{"message":{"text":"m"},"level":"fatal"}]}]}`,
		"space in uri":     run + `"results":[{"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a b"}}}]}]}]}`,
		"no success flag":  run + `"invocations":[{}]}]}`,
	} {
		var d any
		if err := json.Unmarshal([]byte(doc), &d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(validate(schema, schema, d, "$")) == 0 {
			t.Errorf("%s: validator accepted it", name)
		}
	}
}
