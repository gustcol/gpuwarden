// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Environment variables that can hold the UFM login.
const (
	UFMEnvUsername = "GPUWARDEN_UFM_USERNAME"
	UFMEnvPassword = "GPUWARDEN_UFM_PASSWORD"
	UFMEnvToken    = "GPUWARDEN_UFM_TOKEN"
)

// LoadUFMCredentials reads the login from exactly one place: a file, the
// environment, or a client certificate and key. Secret files must be private
// to their owner. No error quotes what was read.
func LoadUFMCredentials(file, certFile, keyFile string, getenv func(string) string) (UFMCredentials, error) {
	var none UFMCredentials
	env := UFMCredentials{Username: getenv(UFMEnvUsername), Password: getenv(UFMEnvPassword), Token: getenv(UFMEnvToken)}
	haveEnv := env.Username != "" || env.Password != "" || env.Token != ""
	switch {
	case certFile != "" || keyFile != "":
		if certFile == "" || keyFile == "" {
			return none, errors.New("give both --client-cert and --client-key")
		}
		if file != "" || haveEnv {
			return none, errors.New("give a client certificate or a credentials file or environment variables, not more than one")
		}
		if err := privateFile(keyFile); err != nil {
			return none, fmt.Errorf("client key: %w", err)
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return none, errors.New("the client certificate and key could not be loaded")
		}
		return UFMCredentials{Certificate: &cert}, nil
	case file != "":
		if haveEnv {
			return none, errors.New("give a credentials file or environment variables, not both")
		}
		if err := privateFile(file); err != nil {
			return none, fmt.Errorf("credentials file: %w", err)
		}
		data, err := readLimited(file, 64<<10)
		if err != nil {
			return none, errors.New("credentials file: it could not be read")
		}
		var c UFMCredentials
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSuffix(line, "\r")
			if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			switch key = strings.TrimSpace(key); {
			case ok && key == "username":
				c.Username = value
			case ok && key == "password":
				c.Password = value
			case ok && key == "token":
				c.Token = value
			default:
				return none, fmt.Errorf("credentials file: line %d is not username=, password= or token=", i+1)
			}
		}
		return checkLogin(c)
	case haveEnv:
		return checkLogin(env)
	}
	return none, fmt.Errorf("no UFM credentials: use --credentials-file, %s and %s, %s, or --client-cert and --client-key",
		UFMEnvUsername, UFMEnvPassword, UFMEnvToken)
}

func checkLogin(c UFMCredentials) (UFMCredentials, error) {
	var none UFMCredentials
	switch {
	case c.Token != "" && (c.Username != "" || c.Password != ""):
		return none, errors.New("give a token or a user and password, not both")
	case c.Token != "":
		if strings.IndexFunc(c.Token, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			return none, errors.New("the token holds a space or a character that is not printable ASCII")
		}
	case c.Username == "" || c.Password == "":
		return none, errors.New("a user needs a password, and the other way round")
	case strings.Contains(c.Username, ":"):
		return none, errors.New("a user name can't hold a colon")
	}
	return c, nil
}

// privateFile rejects a secret file that others on the host can read.
func privateFile(path string) error {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("it is not a readable file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return errors.New("others can read it, run chmod 600 on it")
	}
	return nil
}
