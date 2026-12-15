// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
)

// RunHTTP uses a dedicated local test process, never an endpoint discovered in metadata.
// The logical HTTPS issuer and resource are independent of the loopback transport.
func RunHTTP(origin string, key *ecdsa.PrivateKey) (Report, error) {
	return demoFixture().RunHTTP(origin, key)
}

// ServerFixture describes the identities, policy and routes of an isolated server.
type ServerFixture struct {
	Issuer         string `json:"issuer"`
	Audience       string `json:"audience"`
	Resource       string `json:"resource"`
	DeniedResource string `json:"denied-resource"`
	Scope          string `json:"scope"`
	DeniedScope    string `json:"denied-scope"`
	TokenPath      string `json:"token-path"`
	MetadataPath   string `json:"metadata-path"`
	Subject        string `json:"subject"`
	OtherSubject   string `json:"other-subject"`
}

func demoFixture() ServerFixture {
	return ServerFixture{
		Issuer: Issuer, Audience: Audience, Resource: Resource, DeniedResource: "https://billing.example",
		Scope: Read, DeniedScope: Write, Subject: "build/7", OtherSubject: "Build/7",
	}
}

// RunHTTP sends requests only to origin, never to a logical identifier.
func (f ServerFixture) RunHTTP(origin string, key *ecdsa.PrivateKey) (Report, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || origin != "http://"+u.Host {
		return Report{}, errors.New("expected a loopback HTTP origin without a path")
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		return Report{}, errors.New("expected numeric loopback IP and port")
	}
	as, err := url.Parse(f.Audience)
	if err != nil || !wag.Identifier(f.Audience) || !wag.Identifier(f.Issuer) {
		return Report{}, errors.New("expected HTTPS issuer and audience identifiers")
	}
	if !wag.Identifier(f.Resource) || !wag.Identifier(f.DeniedResource) || f.Resource == f.DeniedResource {
		return Report{}, errors.New("provide distinct HTTPS resource and denied-resource identifiers")
	}
	if !wag.ValidScope(f.Scope) || !wag.ValidScope(f.DeniedScope) || strings.Contains(f.Scope+f.DeniedScope, " ") || f.Scope == f.DeniedScope {
		return Report{}, errors.New("provide distinct single scope and denied-scope values")
	}
	if f.Subject == "" && f.OtherSubject == "" {
		id := rand.Text()
		f.Subject, f.OtherSubject = strings.ToLower(id), strings.ToUpper(id)
	}
	if f.Subject == f.OtherSubject || !strings.EqualFold(f.Subject, f.OtherSubject) {
		return Report{}, errors.New("subject and other-subject must differ only in case")
	}
	prefix := strings.TrimSuffix(as.EscapedPath(), "/")
	if f.TokenPath == "" {
		f.TokenPath = prefix + "/token"
	}
	if f.MetadataPath == "" {
		f.MetadataPath = "/.well-known/oauth-authorization-server" + prefix
	}
	for _, route := range []string{f.TokenPath, f.MetadataPath} {
		if !strings.HasPrefix(route, "/") || path.Clean(route) != route || strings.ContainsAny(route, "?#%\\") {
			return Report{}, errors.New("expected absolute endpoint paths without query, fragment or traversal")
		}
	}
	grant, err := wag.Sign(wag.Partition{Issuer: f.Issuer}, key, f.Subject, f.Audience, f.Scope+" "+f.DeniedScope, rand.Text(), time.Now())
	if err != nil {
		return Report{}, err
	}
	client := &http.Client{Transport: &http.Transport{MaxResponseHeaderBytes: 32 << 10}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := f.TokenPath
		if r.Method == http.MethodGet {
			route = f.MetadataPath
		}
		req, err := http.NewRequest(r.Method, origin+route, r.Body)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		req.Header = r.Header.Clone()
		res, err := client.Do(req)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		closeErr := res.Body.Close()
		if err != nil || closeErr != nil || len(data) > 65536 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(res.StatusCode)
		if _, err := w.Write(data); err != nil {
			panic(http.ErrAbortHandler)
		}
	})
	report := Inventory("server")
	f.runServer(report, handler, key, grant, nil)
	return report, nil
}
