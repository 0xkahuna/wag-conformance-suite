// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/golang-jwt/jwt/v5"
)

func TestReference(t *testing.T) {
	report, err := Run(Reference)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, result := range report.Results {
		if seen[result.ID] || result.Status == Fail || result.Status == Unclear || result.Status == Mismatch || (result.Status == Warning && result.ID != "AS-20") {
			t.Errorf("duplicate or failed: %+v", result)
		}
		seen[result.ID] = result.Status == Pass
	}
	if !report.Passed() || !seen["META-02"] || !seen["JWT-10"] {
		t.Fatal("incomplete reference report")
	}
}

type faultyTarget struct {
	Target
	t          *testing.T
	fault      string
	firstGrant string
	firstReply string
}

func (h *faultyTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/token" {
		h.Target.ServeHTTP(w, r)
		return
	}
	rec := httptest.NewRecorder()
	h.Target.ServeHTTP(rec, r)
	grant := r.PostForm.Get("assertion")
	if h.firstGrant == "" {
		h.firstGrant, h.firstReply = grant, rec.Body.String()
	} else if h.fault == "replay" && grant == h.firstGrant {
		if _, err := w.Write([]byte(h.firstReply)); err != nil {
			h.t.Fatal(err)
		}
		return
	}
	var data map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
		h.t.Fatal(err)
	}
	if data["access_token"] != nil {
		switch h.fault {
		case "refresh":
			data["refresh_token"] = "unexpected"
		case "scope":
			data["scope"] = Read + " " + Write
		case "unreadable":
			return // Empty HTTP 200 instead of JSON.
		}
	}
	w.WriteHeader(rec.Code)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		h.t.Fatal(err)
	}
}

func TestSuiteCatchesFaults(t *testing.T) {
	for _, tc := range []struct {
		fault, id string
		status    Status
		exit      int
	}{
		{"refresh", "AS-03", Fail, 1},
		{"scope", "AS-04", Mismatch, 0},
		{"replay", "AS-06", Mismatch, 0},
		{"unreadable", "AS-02", Unclear, 2},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			rep, err := Run(func(k *ecdsa.PublicKey) (Target, error) {
				h, err := Reference(k)
				return &faultyTarget{Target: h, t: t, fault: tc.fault}, err
			})
			if err != nil {
				t.Fatal(err)
			}
			expect(t, rep, tc.id, tc.status)
			if tc.status == Unclear {
				expect(t, rep, "AS-04", Untested)
			}
			if got := rep.ExitCode(false); got != tc.exit {
				t.Errorf("exit %d, want %d", got, tc.exit)
			}
			for _, check := range rep.Results {
				if check.ID != tc.id && (check.Status == Fail || check.Status == Mismatch || check.Status == Unclear) {
					t.Errorf("unexpected finding %+v", check)
				}
			}
		})
	}
}

func TestSharedIssuer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blue := wag.Registration{Partition: wag.Partition{Issuer: Issuer, Claim: "org", Value: "Blue"}, Key: &key.PublicKey, Scope: Read}
	red := blue
	red.Value = "Red"
	red.Scope = Write
	h, err := wag.NewServer(Audience, Resource, blue, red)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []wag.Partition{blue.Partition, {Issuer: Issuer}, {Issuer: Issuer, Claim: "tenant", Value: "Blue"}, {Issuer: Issuer, Claim: "nickname", Value: "Blue"}} {
		if _, err := wag.NewServer(Audience, Resource, blue, wag.Registration{Partition: p, Scope: Read, Key: blue.Key}); err == nil {
			t.Errorf("accepted overlapping or reserved selector %#v", p)
		}
	}
	now := time.Now().Unix()
	for _, tc := range []struct{ org, scope string }{{"", ""}, {"blue", ""}, {"Blue", Read}, {"Red", Write}, {"Blue", ""}} {
		claims := jwt.MapClaims{"iss": Issuer, "sub": "build/7", "aud": Audience, "iat": now, "exp": now + 60, "jti": "same-id"}
		if tc.org != "" {
			claims["org"] = tc.org
		}
		token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		token.Header["typ"] = "application/OAuth-WAG+JWT"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		got := exchange(h, raw, Resource, "")
		if tc.scope == "" {
			if !got.refused("invalid_grant") {
				t.Errorf("expected rejection for %s", tc.org)
			}
			continue
		}
		a, ok := h.Resolve(got.Access, Resource)
		if !ok || a.Value != tc.org || a.Scope != tc.scope {
			t.Errorf("wrong authority for %s", tc.org)
		}
	}
}

func TestConcurrentRedemption(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := Reference(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := wag.Sign(wag.Partition{Issuer: Issuer}, key, "build/7", Audience, Read, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan response, 16)
	for range cap(results) {
		go func() { results <- exchange(h, grant, Resource, "") }()
	}
	count := 0
	for range cap(results) {
		r := <-results
		if r.status == 200 {
			count++
		} else if !r.refused("invalid_grant") {
			t.Fatal("unexpected response")
		}
	}
	if count != 1 {
		t.Errorf("got %d successful redemptions, want one", count)
	}
}

func TestIssuerLimits(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		issuer, scope, name string
		valid               bool
	}{
		{Issuer, "", "", true},
		{Issuer, Read, strings.Repeat("λ", 64), true},
		{Issuer, Read, strings.Repeat("λ", 65), false},
		{Issuer + "?", Read, "", false},
		{Issuer + "#", Read, "", false},
		{"http://build.example", Read, "", false},
		{Issuer, "read  write", "", false},
		{Issuer, "read\twrite", "", false},
	} {
		_, err := wag.Sign(wag.Partition{Issuer: tc.issuer}, key, "build/7", Audience, tc.scope, tc.name, time.Now())
		if (err == nil) != tc.valid {
			t.Errorf("unexpected issuance for %+v", tc)
		}
	}
}
