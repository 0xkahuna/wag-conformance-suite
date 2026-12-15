// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/golang-jwt/jwt/v5"
)

func TestScopeIntersection(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := wag.Partition{Issuer: Issuer}
	const readAll = "tickets:read-all"
	// Each index is a permission mask. Index zero encodes omission on the wire.
	scopes := []string{"", Read, Write, Read + " " + Write, readAll, Read + " " + readAll, Write + " " + readAll, Read + " " + Write + " " + readAll}
	mask := func(index int) int {
		if index == 0 {
			return 7
		}
		return index
	}
	check := func(t *testing.T, h Target, asserted, requested, nickname string, want int) {
		t.Helper()
		grant, err := wag.Sign(p, key, "build/7", Audience, asserted, nickname, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		r := exchange(h, grant, Resource, requested)
		if want == 0 {
			if !r.refused("invalid_scope") {
				t.Fatalf("want invalid_scope, got %s", r.evidence())
			}
			return
		}
		if !r.success() || r.Refresh != nil {
			t.Fatalf("want bearer token only, got %s", r.evidence())
		}
		a, ok := h.Resolve(r.Access, Resource)
		if !ok || a.Partition != p || a.Subject != "build/7" {
			t.Fatal("token did not resolve to the issuing principal")
		}
		if _, ok := h.Resolve(r.Access, "https://billing.example"); ok {
			t.Fatal("token resolved at another resource")
		}
		for source, value := range map[string]string{"response": r.Scope, "resource": a.Scope} {
			got := 0
			for permission := range strings.SplitSeq(value, " ") {
				switch permission {
				case Read:
					got |= 1
				case Write:
					got |= 2
				case readAll:
					got |= 4
				default:
					t.Fatalf("%s: unexpected permission %q", source, permission)
				}
			}
			if got != want {
				t.Errorf("%s: got %q, want %q", source, value, scopes[want])
			}
		}
	}
	for registered := 1; registered < len(scopes); registered++ {
		h, err := wag.NewServer(Audience, Resource, wag.Registration{Partition: p, Key: &key.PublicKey, Scope: scopes[registered]})
		if err != nil {
			t.Fatal(err)
		}
		for i, asserted := range scopes {
			for j, requested := range scopes {
				t.Run(fmt.Sprintf("registered=%d/asserted=%d/requested=%d", registered, i, j), func(t *testing.T) {
					check(t, h, asserted, requested, "Build", registered&mask(i)&mask(j))
				})
			}
		}
		t.Run(fmt.Sprintf("variants/%d", registered), func(t *testing.T) {
			check(t, h, Write+" "+Read, Read+" "+Read, "Build", registered&1)
			check(t, h, Read+" "+Write, Read, "Administrator", registered&1)
			check(t, h, Read, "tickets:Read", "Build", 0)
			check(t, h, "tickets:Read", Read, "Build", 0)
		})
	}
}

func TestScopeIntersectionExplicitEmpty(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, err := Reference(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// Sign and exchange normally omit empty strings. Send present-but-empty values instead.
	now := time.Now().Unix()
	claims := jwt.MapClaims{"iss": Issuer, "sub": "build/7", "aud": Audience, "iat": now, "exp": now + 60, "jti": "empty", "scope": ""}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = wag.MediaType
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if !exchange(h, raw, Resource, "").refused("invalid_grant") {
		t.Error("empty assertion scope must return invalid_grant")
	}
	grant, err := wag.Sign(wag.Partition{Issuer: Issuer}, key, "build/7", Audience, Read, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {wag.GrantType}, "assertion": {grant}, "resource": {Resource}, "scope": {""}}
	req := httptest.NewRequest("POST", Audience+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	r := response{status: w.Code}
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || !r.refused("invalid_scope") {
		t.Error("empty request scope must return invalid_scope")
	}
}
