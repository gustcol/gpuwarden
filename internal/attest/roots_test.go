// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"encoding/base64"
	"testing"
	"time"
)

// SHA-256 of the DER of each pinned certificate. See roots.go for the sources.
var pinned = map[string][2]string{
	"Milan vcek": {"67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b", "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd"},
	"Milan vlek": {"c5e081f59b7efab1fe2f8b505e159704e72f29cab7ef7cf628a05a42439082f5", "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd"},
	"Genoa vcek": {"5464738c1546aed5f2cecf1dc98c5c960a92e8913238a61711bc90ec6e828521", "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"},
	"Genoa vlek": {"197e610743a917d6b9bb982a5a9226ccc0a15b611be0619e626aca9151457372", "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"},
	"Turin vcek": {"5b77ef5fe7a7a004fd9032668fba9d0fda22f88c4442069a479636a6ae3b3185", "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a"},
	"Turin vlek": {"104e10a8bd060a3c20a434261a57d0588fd65a88915b4f65b08bdecaf8df1a3c", "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a"},
}

func TestPinnedAMDRoots(t *testing.T) {
	roots, err := pinnedAMDRoots()
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != len(pinned) {
		t.Fatalf("%d roots, want %d", len(roots), len(pinned))
	}
	for _, r := range roots {
		kind, name := "vcek", "SEV-"+r.Product
		if r.VLEK {
			kind, name = "vlek", "SEV-VLEK-"+r.Product
		}
		want := pinned[r.Product+" "+kind]
		if got := [2]string{fingerprint(r.Intermediate), fingerprint(r.Root)}; got != want {
			t.Errorf("%s %s: %v", r.Product, kind, got)
		}
		if r.Intermediate.Subject.CommonName != name || r.Root.Subject.CommonName != "ARK-"+r.Product {
			t.Errorf("%s %s: names %s, %s", r.Product, kind, r.Intermediate.Subject.CommonName, r.Root.Subject.CommonName)
		}
		if !signedBy(r.Intermediate, r.Root) || !signedBy(r.Root, r.Root) || !validAt(r.Root, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s %s: the chain does not verify", r.Product, kind)
		}
	}
}

// A key without a key ID is never found.
func TestKeyWithoutID(t *testing.T) {
	roots, err := pinnedAMDRoots()
	if err != nil {
		t.Fatal(err)
	}
	cert := base64.StdEncoding.EncodeToString(roots[0].Root.Raw)
	keys, err := parseKeys([]byte(`{"keys":[{"x5c":["` + cert + `"]},{"kid":"a","x5c":["` + cert + `"]}]}`))
	if err != nil || len(keys[""]) != 0 || len(keys["a"]) != 1 {
		t.Errorf("%v %v", keys, err)
	}
}
