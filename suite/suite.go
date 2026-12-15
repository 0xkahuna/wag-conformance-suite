// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

// Package suite runs a fixed, offline interoperability profile against a local handler.
package suite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/golang-jwt/jwt/v5"
)

const (
	Issuer   = "https://build.example"
	Audience = "https://partner.example"
	Resource = "https://tickets.example"
	Read     = "tickets:read"
	Write    = "tickets:write"
)

type response struct {
	status      int
	Access      string          `json:"access_token"`
	Type        string          `json:"token_type"`
	Refresh     json.RawMessage `json:"refresh_token"`
	Scope       string          `json:"scope"`
	Error       string          `json:"error"`
	Expires     *int            `json:"expires_in"`
	Description string          `json:"error_description"`
	URI         string          `json:"error_uri"`
}

func (r response) success() bool {
	return r.status == 200 && r.Access != "" && r.Error == "" && strings.EqualFold(r.Type, "Bearer")
}

func (r response) evidence() string {
	if r.status == 0 {
		return "No decodable JSON response"
	}
	switch r.Error {
	case "invalid_request", "invalid_grant", "invalid_target", "invalid_scope", "invalid_client", "unsupported_grant_type":
		return fmt.Sprintf("HTTP %d %s", r.status, r.Error)
	}
	return fmt.Sprintf("HTTP %d", r.status)
}

func (r response) refused(code string) bool {
	return r.status == 400 && r.Error == code && r.Access == "" && r.Refresh == nil
}

func (r response) observable() bool {
	return r.success() || (r.status == 400 || r.status == 401) && r.Error != "" && r.Access == ""
}

func sameScope(a, b string) bool {
	x, y := strings.Fields(a), strings.Fields(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func exchange(h http.Handler, grant, target, scope string) response {
	form := url.Values{"grant_type": {wag.GrantType}, "assertion": {grant}, "resource": {target}}
	if scope != "" {
		form.Set("scope", scope)
	}
	req := httptest.NewRequest("POST", Audience+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var res response
	if json.Unmarshal(w.Body.Bytes(), &res) != nil {
		return response{}
	}
	res.status = w.Code
	return res
}

// Target supplies the authorization server and the resource's independent view of a token.
type Target interface {
	http.Handler
	Resolve(token, resource string) (wag.Access, bool)
}

// Run gives the target a public key only. The issuer retains the signing key.
func Run(setup func(*ecdsa.PublicKey) (Target, error)) (Report, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Report{}, err
	}
	target, err := setup(&key.PublicKey)
	if err != nil {
		return Report{}, err
	}
	partition := wag.Partition{Issuer: Issuer}
	sign := func(subject, scope, nickname string) (string, error) {
		return wag.Sign(partition, key, subject, Audience, scope, nickname, time.Now())
	}
	grant, err := sign("build/7", Read+" "+Write, "Build")
	if err != nil {
		return Report{}, err
	}
	rep := Inventory("demo")
	verified, err := wag.Verify(grant, wag.Registration{Partition: partition, Key: &key.PublicKey}, Audience, time.Now())
	rep.check("ISS-01", err == nil && verified.Subject == "build/7" && verified.Scope == Read+" "+Write, "Reference signer, pinned key and expected scopes")
	if !demoFixture().runServer(rep, target, key, grant, target) {
		return rep, nil
	}
	if err := negativeCases(rep, target, key); err != nil {
		return Report{}, err
	}
	return rep, nil
}

func (f ServerFixture) runServer(rep Report, target http.Handler, key *ecdsa.PrivateKey, grant string, resolver Target) bool {
	partition := wag.Partition{Issuer: f.Issuer}
	sign := func(subject, scope, nickname string) (string, error) {
		return wag.Sign(partition, key, subject, f.Audience, scope, nickname, time.Now())
	}
	w := httptest.NewRecorder()
	target.ServeHTTP(w, httptest.NewRequest("GET", Audience+"/.well-known/oauth-authorization-server", nil))
	var meta struct {
		Issuer   string   `json:"issuer"`
		Profiles []string `json:"authorization_grant_profiles_supported"`
		Grants   []string `json:"grant_types_supported"`
	}
	switch {
	case w.Code == 404:
		rep.record("META-01", NA, "No metadata at the fixture endpoint")
		rep.record("META-02", NA, "No advertised profile")
	case w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &meta) != nil || meta.Issuer != f.Audience:
		rep.record("META-01", Unclear, "Cannot establish metadata for the expected issuer")
	default:
		published := slices.Contains(meta.Profiles, wag.Profile)
		rep.check("META-01", published, fmt.Sprintf("WAG advertised: %t", published))
		if published {
			rep.check("META-02", slices.Contains(meta.Grants, wag.GrantType), "Checked grant_types_supported")
		} else {
			rep.record("META-02", NA, "WAG not advertised")
		}
	}
	r := exchange(target, grant, f.Resource, "")
	rep.record("AGENT-01", Pass, "Fixture sent resource")
	rep.record("AGENT-02", Pass, "Fixture omitted client credentials")
	if !r.success() {
		rep.record("AS-02", Unclear, r.evidence()+"; cannot establish baseline exchange")
		return false
	}
	rep.record("AS-02", Pass, r.evidence()+" bearer token")
	rep.record("AS-11", Pass, "AS issuer accepted as aud")
	rep.check("AS-04", r.Scope == f.Scope, fmt.Sprintf("Only allowed scope returned: %t", r.Scope == f.Scope))
	if r.Expires != nil {
		rep.check("AS-05", *r.Expires > 0 && *r.Expires <= int(wag.Lifetime/time.Second), fmt.Sprintf("expires_in: %d seconds", *r.Expires))
	}
	responses := []response{r}
	defer func() {
		for _, res := range responses {
			if res.Refresh != nil {
				rep.record("AS-03", Fail, "refresh_token present")
				return
			}
		}
		rep.record("AS-03", Pass, "No refresh_token in observed responses")
	}()
	billingGrant, err := sign(f.Subject, f.Scope, "")
	if err != nil {
		rep.record("AS-01", Unclear, "Cannot create fixture")
		return false
	}
	billing := exchange(target, billingGrant, f.DeniedResource, "")
	observe := func(id string, res response, code string) {
		responses = append(responses, res)
		if !res.observable() {
			rep.record(id, Unclear, res.evidence())
			return
		}
		rep.check(id, res.refused(code), res.evidence())
	}
	observe("AS-01", billing, "invalid_target")
	if billing.refused("invalid_target") {
		rep.check("AS-19", billing.Description != "", "Presence of error_description on resource refusal; wording needs review")
		rep.check("AS-20", billing.URI != "", "Presence of error_uri on resource refusal; not followed")
	}
	observe("AS-06", exchange(target, grant, f.Resource, ""), "invalid_grant")
	nickname := rand.Text()
	second, err := sign(f.OtherSubject, f.Scope+" "+f.DeniedScope, nickname)
	if err != nil {
		rep.record("AS-07", Unclear, "Cannot create fixture")
		return false
	}
	other := exchange(target, second, f.Resource, "")
	if other.success() {
		rep.record("AS-10", Pass, "Two distinct fixture subjects accepted without client registration")
	} else {
		rep.record("AS-10", Unclear, other.evidence()+"; registration requirement unknown")
	}
	renamed, err := sign(f.Subject, f.Scope+" "+f.DeniedScope, nickname)
	if err != nil {
		rep.record("AS-08", Unclear, "Cannot create fixture")
		return false
	}
	named := exchange(target, renamed, f.Resource, "")
	responses = append(responses, other, named)
	if !named.success() || named.Scope == "" || r.Scope == "" {
		rep.record("AS-08", Unclear, "Cannot compare granted scopes")
	} else {
		rep.check("AS-08", sameScope(named.Scope, r.Scope), "Compared explicit scopes after nickname change")
	}
	if resolver != nil {
		access, ok := resolver.Resolve(r.Access, f.Resource)
		if ok {
			rep.check("RS-01", access.Partition == partition && access.Subject == f.Subject, "Compared resolved provider and subject")
			rep.check("RS-02", access.Scope == f.Scope, "Compared resolved scope to allowed scope")
			_, foreign := resolver.Resolve(r.Access, f.DeniedResource)
			rep.check("RS-04", !foreign, "Checked token against another resource")
		} else {
			rep.record("RS-01", Unclear, "Issued token did not resolve")
		}
		_, direct := resolver.Resolve(grant, f.Resource)
		rep.check("RS-03", !direct, "Checked original grant at resource")
		if identity, found := resolver.Resolve(other.Access, f.Resource); other.success() && found {
			rep.check("AS-07", identity.Subject == f.OtherSubject && identity.Partition == partition, "Compared case-sensitive identity")
		}
		if same, found := resolver.Resolve(named.Access, f.Resource); ok && named.success() && found {
			rep.check("RS-05", same.Principal == access.Principal && sameScope(same.Scope, access.Scope), "Compared resolved identities and permissions")
		}
	}
	denied, err := sign(f.Subject, f.Scope+" "+f.DeniedScope, "")
	if err != nil {
		rep.record("AS-09", Unclear, "Cannot create fixture")
		return false
	}
	observe("AS-09", exchange(target, denied, f.Resource, f.DeniedScope), "invalid_scope")
	return true
}

func negativeCases(rep Report, target Target, key *ecdsa.PrivateKey) error {
	// Keep these independent of the reference signer and use fresh IDs: a replay
	// rejection must never be mistaken for validation of the changed field.
	for _, tc := range []struct {
		id, check, field string
		value            any
	}{
		{"JWT-01", "reject a different JWT profile", "typ", "oauth-id-jag+jwt"},
		{"JWT-02", "require an exact registered issuer", "iss", Issuer + "/"},
		{"JWT-03", "require a single audience", "aud", []string{Audience}},
		{"JWT-04", "require a workload subject", "sub", nil},
		{"JWT-05", "require an assertion identifier", "jti", nil},
		{"JWT-06", "require issued-at", "iat", nil},
		{"JWT-07", "require expiration", "exp", nil},
		{"JWT-08", "reject expired assertions", "exp", time.Now().Unix() - 1},
		{"JWT-09", "require the registered key", "key", nil},
		{"JWT-10", "reject another server's audience", "aud", "https://other.example"},
	} {
		now := time.Now().Unix()
		claims := jwt.MapClaims{"iss": Issuer, "sub": "build/7", "aud": Audience, "iat": now, "exp": now + 60, "jti": rand.Text(), "scope": Read}
		t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		t.Header["typ"] = wag.MediaType
		signer := key
		switch tc.field {
		case "typ":
			t.Header["typ"] = tc.value
		case "key":
			var err error
			signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return err
			}
		default:
			if tc.value == nil {
				delete(claims, tc.field)
			} else {
				claims[tc.field] = tc.value
			}
		}
		raw, err := t.SignedString(signer)
		if err != nil {
			return err
		}
		res := exchange(target, raw, Resource, "")
		if res.Refresh != nil {
			rep.record("AS-03", Fail, "refresh_token present")
		}
		if !res.observable() {
			rep.record(tc.id, Unclear, res.evidence())
		} else {
			rep.check(tc.id, res.refused("invalid_grant"), res.evidence())
		}
	}
	return nil
}

func Reference(key *ecdsa.PublicKey) (Target, error) {
	return wag.NewServer(Audience, Resource, wag.Registration{Partition: wag.Partition{Issuer: Issuer}, Key: key, Scope: Read})
}
