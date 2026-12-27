// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package send

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/report"
)

// The kinds of target.
const (
	OTLP         = "otlp"
	Webhook      = "webhook"
	Alertmanager = "alertmanager"
)

const (
	attempts = 4
	// The longest wait a server can ask for with Retry-After.
	maxWait = time.Minute
	// The most of an answer that is read.
	maxAnswer = 64 << 10
)

// Target is one place the operator named.
type Target struct {
	Kind  string
	url   *url.URL
	token string
}

// NewTarget checks a URL and a token. Its errors never quote either, because a
// webhook URL can hold a secret. Plain http is for loopback addresses, unless
// insecure is set.
func NewTarget(kind, raw, token string, insecure bool) (Target, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http"):
		return Target{}, errors.New("want a URL that starts with https:// or http:// and names a host")
	case u.User != nil:
		return Target{}, errors.New("a user or password in the URL is refused; give a token in a file or the environment")
	case u.Fragment != "":
		return Target{}, errors.New("a URL with a # part is refused")
	case u.Scheme == "http" && !insecure && !loopback(u.Hostname()):
		return Target{}, errors.New("plain http is only for a loopback address; use https, or --insecure-http to send findings and tokens unencrypted")
	}
	for _, c := range []byte(token) {
		if c <= ' ' || c >= 0x7f {
			return Target{}, errors.New("the token holds a space, a line break or another character that a header cannot carry")
		}
	}
	switch kind {
	case OTLP: // a base URL gets the path of the logs signal
		if u.Path == "" || u.Path == "/" {
			u = u.JoinPath("v1", "logs")
		}
	case Alertmanager:
		u = u.JoinPath("api", "v2", "alerts")
	case Webhook:
	default:
		return Target{}, fmt.Errorf("unknown kind of target %q", kind)
	}
	return Target{Kind: kind, url: u, token: token}, nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Encrypted says that the target is reached with TLS.
func (t Target) Encrypted() bool { return t.url.Scheme == "https" }

// String names the target without its path, query or token.
func (t Target) String() string { return t.Kind + " " + t.url.Scheme + "://" + t.url.Host }

// Client sends reports.
type Client struct {
	http *http.Client
	// Backoff is the first wait before a request is sent again. It doubles.
	Backoff time.Duration
}

// NewClient makes a client. caPEM, when given, is a private CA that is trusted
// beside the system's. timeout bounds one request. No redirect is followed:
// the findings and the token go to the named URL or nowhere. Certificates are
// always checked.
func NewClient(caPEM []byte, timeout time.Duration) (*Client, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPEM != nil {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("the CA file holds no certificate in PEM form")
		}
		config.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	transport.Proxy = proxyFor
	transport.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return proxyRefused(resp.StatusCode)
		}
		return nil
	}
	return &Client{Backoff: time.Second, http: &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// proxyFor is the proxy of the environment, never for a loopback address. The
// standard library knows "localhost" only in lower case. So plain http goes
// through a proxy only to another host, which needs --insecure-http.
func proxyFor(req *http.Request) (*url.URL, error) {
	if loopback(req.URL.Hostname()) {
		return nil, nil
	}
	return http.ProxyFromEnvironment(req)
}

// proxyRefused is the status a proxy answered to CONNECT. Its text is ours, not
// the proxy's.
type proxyRefused int

func (p proxyRefused) Error() string {
	return fmt.Sprintf("the proxy refused the connection with %d %s", int(p), http.StatusText(int(p)))
}

// retryable is the list of the OTLP specification.
func retryable(code int) bool {
	return code == 408 || code == 429 || code == 502 || code == 503 || code == 504
}

// Result says what a target took.
type Result struct {
	// Requests that were accepted, of Total.
	Requests, Total int
	// Sent counts the records or alerts in the accepted requests, less those a
	// collector rejected.
	Sent, Rejected int
	// Warning is what a collector said while accepting everything.
	Warning string
}

// Send delivers a report to one target. An error means that not all of it was
// accepted; the result says how far it got. ttl is how long an alert stays
// active without being sent again.
//
// A request that is sent again after a lost answer can arrive twice.
func (c *Client) Send(ctx context.Context, t Target, r Report, m Meta, ttl time.Duration) (Result, error) {
	var reqs requests
	switch t.Kind {
	case OTLP:
		reqs = otlpRequests(r, m)
	case Alertmanager:
		reqs = alertmanagerRequests(r, m, ttl)
	default:
		reqs = webhookRequests(r, m)
	}
	res := Result{Total: reqs.total}
	said := ""
	for i := range reqs.total {
		body, count, err := reqs.body(i)
		if err != nil {
			return res, err
		}
		header, answer, cut, err := c.post(ctx, t, body)
		if err != nil {
			return res, err
		}
		// Alertmanager answers with an empty body. A login page also answers
		// 200.
		if t.Kind == Alertmanager && (cut || len(answer) > 0) {
			return res, errors.New("the answer has a body or broke off, and Alertmanager sends no body, so this may not be its API")
		}
		if t.Kind == OTLP {
			// What a cut answer lacks may be the rejection.
			if cut {
				return res, errors.New("the collector's answer broke off, so what it took is not known")
			}
			rejected, message, err := partialSuccess(header, answer)
			if err != nil {
				return res, err
			}
			if rejected > 0 {
				// Not sent again: the specification forbids it.
				rejected = min(rejected, count)
				res.Rejected += rejected
				count -= rejected
				said = t.redact(message)
			} else if message != "" {
				res.Warning = t.redact(message)
			}
		}
		res.Requests++
		res.Sent += count
	}
	if res.Rejected > 0 {
		return res, fmt.Errorf("the collector rejected %d records (partial success): %s", res.Rejected, said)
	}
	return res, nil
}

// partialSuccess reads the answer to an OTLP export:
// https://opentelemetry.io/docs/specs/otlp/#partial-success-1
// A login page and an error document also answer 200. So the answer has to be
// an empty JSON object or one with partialSuccess. Field names are the
// lowerCamelCase ones only, as the specification asks.
func partialSuccess(header http.Header, answer []byte) (int, string, error) {
	kind, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	bad := errors.New("the answer is not an OTLP response in JSON, so this may not be a collector's /v1/logs")
	var fields map[string]json.RawMessage
	if kind != "application/json" || json.Unmarshal(answer, &fields) != nil || fields == nil {
		return 0, "", bad
	}
	raw, ok := fields["partialSuccess"]
	if !ok {
		if len(fields) > 0 {
			return 0, "", bad
		}
		return 0, "", nil
	}
	var partial struct {
		Rejected json.RawMessage `json:"rejectedLogRecords"`
		Message  string          `json:"errorMessage"`
	}
	if json.Unmarshal(raw, &partial) != nil {
		return 0, "", bad
	}
	rejected := 0
	if n := strings.Trim(string(partial.Rejected), `"`); n != "" && n != "null" {
		v, err := strconv.ParseInt(n, 10, 64) // a 64-bit number is a string or a number
		if err != nil || v < 0 {
			return 0, "", bad
		}
		// More than any request holds, and it fits an int on every platform.
		rejected = math.MaxInt32
		if v < math.MaxInt32 {
			rejected = int(v)
		}
	}
	return rejected, partial.Message, nil
}

// redact makes text from a server or the network safe to print: cleaned, cut
// and without the token, the path or the query, which can hold a secret.
func (t Target) redact(s string) string {
	for _, secret := range []string{t.token, t.url.RawQuery, t.url.EscapedPath(), t.url.Path} {
		if len(secret) > 1 {
			s = strings.ReplaceAll(s, secret, "[hidden]")
		}
	}
	return report.CleanText(s, 300)
}

// failure says why a request got no answer. The text of an error about a
// malformed answer repeats what the server sent, so only errors whose text is
// the network's or the certificate check's are quoted.
func (t Target) failure(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err // the URL is left out: it can hold a secret
	}
	var refused proxyRefused
	if errors.As(err, &refused) {
		return refused
	}
	var network net.Error
	var cert *tls.CertificateVerificationError
	if errors.As(err, &network) || errors.As(err, &cert) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New(t.redact(err.Error()))
	}
	return errors.New("no answer that can be read as HTTP")
}

// post sends one request, again when the OTLP specification allows it:
// https://opentelemetry.io/docs/specs/otlp/#retryable-response-codes
// The same rule is used for the other targets. The answer's body is never put
// in an error, because a server can repeat the request's headers in it.
func (c *Client) post(ctx context.Context, t Target, body []byte) (http.Header, []byte, bool, error) {
	wait := c.Backoff
	for try := 1; ; try++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url.String(), bytes.NewReader(body))
		if err != nil {
			return nil, nil, false, errors.New("the request could not be made")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "gpuwarden")
		if t.token != "" {
			req.Header.Set("Authorization", "Bearer "+t.token)
		}
		var failed error
		retry := true
		// Jitter, so that many senders do not come back together.
		pause := wait/2 + rand.N(wait/2+1)
		resp, err := c.http.Do(req)
		if err != nil {
			var cert *tls.CertificateVerificationError
			var refused proxyRefused
			retry = !errors.As(err, &cert) && (!errors.As(err, &refused) || retryable(int(refused)))
			failed = t.failure(err)
		} else {
			// What was read counts, also when the rest could not be.
			answer, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
			_ = resp.Body.Close()
			switch code := resp.StatusCode; {
			case code >= 200 && code < 300:
				return resp.Header, answer, readErr != nil, nil
			case code >= 300 && code < 400:
				return nil, nil, false, fmt.Errorf("the server answered %d, a redirect, which is not followed", code)
			default:
				failed = fmt.Errorf("the server answered %d %s", code, http.StatusText(code))
				retry = retryable(code)
				if after, ok := retryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
					if after > maxWait {
						return nil, nil, false, fmt.Errorf("%w and asked to wait longer than %s", failed, maxWait)
					}
					pause = after
				}
			}
		}
		if !retry || try == attempts {
			if try > 1 {
				failed = fmt.Errorf("%w (%d attempts)", failed, try)
			}
			return nil, nil, false, failed
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= pause {
			return nil, nil, false, fmt.Errorf("%w, and there is no time left to try again", failed)
		}
		select {
		case <-ctx.Done():
			return nil, nil, false, fmt.Errorf("%w, and there is no time left to try again", failed)
		case <-time.After(pause):
		}
		wait *= 2
	}
}

// retryAfter reads Retry-After, a number of seconds or an HTTP date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	if v == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		return time.Duration(n) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(at.Sub(now), 0), true
	}
	return 0, false
}
