// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	maxCertFile = 64 << 10
	maxCerts    = 8
	maxRSABits  = 8192 // AMD uses 4096
)

var pemStart = []byte("-----BEGIN ")

// parseCert refuses a key so large that using it would take long.
func parseCert(der []byte) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if key, ok := c.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() > maxRSABits {
		return nil, fmt.Errorf("an RSA key of more than %d bits", maxRSABits)
	}
	return c, nil
}

func lower(s string) string { return strings.ToLower(s) }

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func validAt(c *x509.Certificate, t time.Time) bool {
	return !t.Before(c.NotBefore) && !t.After(c.NotAfter)
}

// parseCerts reads PEM certificates, or one DER certificate.
func parseCerts(data []byte) ([]*x509.Certificate, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		c, err := parseCert(data)
		if err != nil {
			return nil, errors.New("not a usable PEM or DER certificate")
		}
		return []*x509.Certificate{c}, nil
	}
	var out []*x509.Certificate
	for rest := data; len(bytes.TrimSpace(rest)) > 0; {
		rest = bytes.TrimSpace(rest)
		block, next := pem.Decode(rest)
		// Decode skips what it cannot read, so what it used must start
		// here and hold one block.
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 ||
			!bytes.HasPrefix(rest, pemStart) || bytes.Count(rest[:len(rest)-len(next)], pemStart) != 1 {
			return nil, errors.New("there is something other than PEM certificates in it")
		}
		c, err := parseCert(block.Bytes)
		if err != nil {
			return nil, errors.New("a certificate in it cannot be used")
		}
		if len(out) == maxCerts {
			return nil, fmt.Errorf("more than %d certificates", maxCerts)
		}
		out, rest = append(out, c), next
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate")
	}
	return out, nil
}

// loadCerts reads certificate files and folders of them.
func loadCerts(paths []string, seen *[]File) ([]*x509.Certificate, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if slices.Contains([]string{".pem", ".crt", ".cer", ".der"}, lower(filepath.Ext(e.Name()))) {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	}
	var out []*x509.Certificate
	for _, f := range files {
		data, err := readFile(f, maxCertFile)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		record(seen, "certificate", f, data)
		certs, err := parseCerts(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, c := range certs {
			if !slices.ContainsFunc(out, c.Equal) {
				out = append(out, c)
			}
		}
		if len(out) > maxCerts {
			return nil, fmt.Errorf("more than %d certificates", maxCerts)
		}
	}
	return out, nil
}
