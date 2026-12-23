// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The HTTP side of the UFM collector. It only sends GET requests, only over
// verified TLS, only to the host it was given, and it follows no redirect.
// Errors are fixed texts: they never hold a header, a body or a redirect
// target.

const (
	ufmDefaultTimeout  = 30 * time.Second
	ufmDefaultMaxBytes = 32 << 20
)

// UFMCredentials is how to log in: a user and password, an access token, or a
// client certificate.
type UFMCredentials struct {
	Username, Password string
	Token              string
	Certificate        *tls.Certificate
}

// Format keeps the secrets out of anything printed or logged.
func (UFMCredentials) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "[UFM credentials]") }

// UFMOptions configures a collection.
type UFMOptions struct {
	URL         string // https://host[:port]
	CAFile      string // certificate authorities to trust instead of the system's
	Out         string // folder for the saved answers
	Credentials UFMCredentials
	Timeout     time.Duration // per request
	MaxBytes    int64         // per response
	Version     string        // of the collector, saved with the answers
}

type ufmClient struct {
	http      *http.Client
	transport *http.Transport
	base      *url.URL
	prefix    string // REST prefix of the authentication method
	creds     UFMCredentials
	maxBytes  int64
}

// getOnly refuses, before anything is sent, a request that is not a GET over
// HTTPS to the configured host.
type getOnly struct {
	host string
	next http.RoundTripper
}

func (g getOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, g.host) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errors.New("only GET requests over HTTPS to the configured UFM are allowed")
	}
	return g.next.RoundTrip(req)
}

func newUFMClient(o UFMOptions) (*ufmClient, error) {
	// The URL is not quoted in the errors: someone may have put a password in it.
	u, err := url.Parse(o.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("the UFM URL must be https://host or https://host:port, without a user, path or query")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		data, err := readLimited(o.CAFile, fabricMaxFile)
		if err != nil {
			return nil, errors.New("the CA file could not be read")
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(data) {
			return nil, errors.New("the CA file holds no PEM certificate")
		}
		tlsConfig.RootCAs = pool
	}
	prefix := "/ufmRest"
	switch c := o.Credentials; {
	case c.Certificate != nil:
		tlsConfig.Certificates = []tls.Certificate{*c.Certificate}
	case c.Token != "":
		prefix = "/ufmRestV3"
	case c.Username == "" || c.Password == "":
		return nil, errors.New("no UFM credentials")
	}
	timeout, maxBytes := o.Timeout, o.MaxBytes
	if timeout <= 0 {
		timeout = ufmDefaultTimeout
	}
	if maxBytes <= 0 {
		maxBytes = ufmDefaultMaxBytes
	}
	// No proxy: the management network is reached directly.
	transport := &http.Transport{
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
	return &ufmClient{
		http: &http.Client{
			Transport:     getOnly{host: u.Host, next: transport},
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		transport: transport, base: u, prefix: prefix, creds: o.Credentials, maxBytes: maxBytes,
	}, nil
}

// ufmError is a failed request.
type ufmError struct {
	status int // HTTP status, 0 when there was no answer
	fatal  bool
	text   string
}

func (e *ufmError) Error() string { return e.text }

// get returns the body of GET <prefix><path>?<query>.
func (c *ufmClient) get(ctx context.Context, path, query string) ([]byte, error) {
	u := url.URL{Scheme: "https", Host: c.base.Host, Path: c.prefix + path, RawQuery: query}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, &ufmError{text: "the request could not be built"}
	}
	req.Header.Set("Accept", "application/json")
	switch {
	case c.creds.Certificate != nil:
	case c.creds.Token != "":
		// The UFM guide sends an access token with the Basic scheme.
		req.Header.Set("Authorization", "Basic "+c.creds.Token)
	default:
		req.SetBasicAuth(c.creds.Username, c.creds.Password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(err)
	}
	defer resp.Body.Close()
	switch code := resp.StatusCode; {
	case code == http.StatusOK:
	case code == http.StatusUnauthorized:
		return nil, &ufmError{status: code, text: "the login was rejected (HTTP 401)"}
	case code == http.StatusForbidden:
		return nil, &ufmError{status: code, text: "refused (HTTP 403), this account may not read it"}
	case code >= 300 && code < 400:
		return nil, &ufmError{status: code, text: fmt.Sprintf("answered with a redirect (HTTP %d), which is not followed", code)}
	default:
		return nil, &ufmError{status: code, text: fmt.Sprintf("answered HTTP %d", code)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil {
		return nil, transportError(err)
	}
	if int64(len(data)) > c.maxBytes {
		return nil, &ufmError{status: resp.StatusCode, text: fmt.Sprintf("the answer is larger than %d bytes and was not parsed", c.maxBytes)}
	}
	return data, nil
}

// transportError puts a network error in words of our own. The original can
// quote bytes the server sent.
func transportError(err error) error {
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return &ufmError{fatal: true, text: "the server certificate could not be verified: " + Printable(cert.Err.Error()) +
			" (use --ca-file for a private certificate authority)"}
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return &ufmError{text: "the request timed out"}
	}
	return &ufmError{text: "the request failed, check the address and that UFM is reachable"}
}
