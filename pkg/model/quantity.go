// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"math"
	"strconv"
	"strings"
)

var quantitySuffixes = []struct {
	suffix string
	mult   float64
}{
	{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"Pi", 1 << 50}, {"Ei", 1 << 60},
	{"n", 1e-9}, {"u", 1e-6}, {"m", 1e-3}, {"k", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}, {"P", 1e15}, {"E", 1e18},
}

// ParseQuantity reads a Kubernetes quantity: a number (hand written manifests),
// or a string such as "1", "0", "500m", "1k" or "2Gi". The suffixes are n, u,
// m, k, M, G, T, P, E, Ki, Mi, Gi, Ti, Pi and Ei, and a decimal exponent
// ("1e3", "2E2") is a plain number. It is the one quantity
// parser of the scanner. It reports false for anything it cannot read, for
// negative values, and for NaN and infinity: a value that cannot be trusted is
// treated as "not there", never as a request or as a cap.
func ParseQuantity(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case int:
		f = float64(x)
	case int64:
		f = float64(x)
	case uint64:
		f = float64(x)
	case float64:
		f = x
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			f = n
			break
		}
		parsed := false
		for _, sfx := range quantitySuffixes {
			if num, ok := strings.CutSuffix(s, sfx.suffix); ok {
				n, err := strconv.ParseFloat(num, 64)
				if err != nil {
					return 0, false
				}
				f, parsed = n*sfx.mult, true
				break
			}
		}
		if !parsed {
			return 0, false
		}
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, false
	}
	return f, true
}

// QuantityPositive reports whether v is a readable quantity above zero.
func QuantityPositive(v any) bool {
	f, ok := ParseQuantity(v)
	return ok && f > 0
}

// QuantityInt reads a quantity as a whole count. A fraction rounds up, so a
// device count is never understated. ok is false for what ParseQuantity
// rejects.
func QuantityInt(v any) (int, bool) {
	f, ok := ParseQuantity(v)
	if !ok {
		return 0, false
	}
	if f > math.MaxInt32 {
		f = math.MaxInt32
	}
	return int(math.Ceil(f)), true
}

// QuantityPositiveOrUnreadable is the other way to read a GPU request or
// limit value, for the rules where a request raises a finding (quota, queue,
// inventory): a readable quantity counts when it is above zero ("0" is not a
// request), and a value that is there but cannot be read ("lots", "-1")
// counts as a request, because a pod the scheduler may still give a GPU must
// not be taken for one without. Only a missing or empty value is not a
// request. QuantityPositive is the opposite reading, for the rules where a
// request suppresses a finding: an unreadable value is not a request, so the
// finding still fires. Quota caps use QuantityPositive too: an unreadable cap
// is no cap.
func QuantityPositiveOrUnreadable(v any) bool {
	if f, ok := ParseQuantity(v); ok {
		return f > 0
	}
	switch x := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(x) != ""
	}
	return true
}
