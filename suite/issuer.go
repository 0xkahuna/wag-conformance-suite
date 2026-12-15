// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/golang-jwt/jwt/v5"
)

// Sample pairs a grant with a harness label independent of sub. A repeated label
// represents the same workload. A new instance after retirement needs a new label.
type Sample struct {
	Label     string `json:"workload"`
	Assertion string `json:"assertion"`
	Rotated   bool   `json:"rotated"`
	Retired   bool   `json:"retire_after"`
}

func Qualify(samples []Sample, reg wag.Registration, audience string, next *ecdsa.PublicKey, now time.Time) (Report, error) {
	if len(samples) == 0 || reg.Key == nil || reg.Key.Curve != elliptic.P256() || !reg.Valid() || !wag.Identifier(audience) {
		return Report{}, errors.New("expected samples, valid provider registration, P-256 key and HTTPS audience")
	}
	if next != nil && (next.Curve != elliptic.P256() || next.Equal(reg.Key)) {
		return Report{}, errors.New("rotation needs a distinct P-256 key")
	}
	rep := Inventory("issuer")
	ids, retired := map[string]bool{}, map[string]bool{}
	subjects, owners := map[string]string{}, map[string]string{}
	beforeRotation := map[string]string{}
	stable, unique, unused, short, limited := true, true, true, true, true
	rotation, switched, hasName, hasScope, hasRetirement := false, false, false, false, false
	rotationStable := true
	repeated := false
	failed := map[string]bool{}
	for i, s := range samples {
		if s.Label == "" || s.Assertion == "" || len(s.Assertion) > 65536 || s.Rotated && next == nil || switched && !s.Rotated {
			return Report{}, fmt.Errorf("invalid fixture at sample %d", i+1)
		}
		if s.Rotated {
			switched = true
			reg.Key = next
		}
		c := jwt.MapClaims{}
		// Inspect signed observations separately from the server's local age policy.
		token, err := jwt.ParseWithClaims(s.Assertion, c, func(*jwt.Token) (any, error) { return reg.Key, nil }, jwt.WithValidMethods([]string{"ES256"}), jwt.WithStrictDecoding(), jwt.WithoutClaimsValidation())
		if err != nil {
			if token != nil && token.Method != nil && token.Method.Alg() != "ES256" && token.Method.Alg() != "none" {
				rep.record("ISS-18", Mismatch, "Unsupported algorithm; signature not evaluated")
				rep.record("ISS-11", Unclear, "Need an ES256 sample to evaluate the signature")
				return rep, nil
			}
			rep.record("ISS-11", Fail, fmt.Sprintf("Sample %d: signature or encoding invalid for pinned key", i+1))
			return rep, nil
		}
		typ, _ := token.Header["typ"].(string)
		sub, _ := c["sub"].(string)
		jti, _ := c["jti"].(string)
		issued, ie := c.GetIssuedAt()
		exp, ee := c.GetExpirationTime()
		validTime := ie == nil && ee == nil && issued != nil && exp != nil && exp.After(issued.Time)
		checks := map[string]bool{
			"ISS-11": strings.EqualFold(typ, wag.MediaType) || strings.EqualFold(typ, "application/"+wag.MediaType),
			"ISS-12": c["iss"] == reg.Issuer && (reg.Claim == "" || c[reg.Claim] == reg.Value),
			"ISS-13": sub != "", "ISS-14": c["aud"] == audience, "ISS-15": validTime && jti != "",
		}
		if raw, ok := c["scope"]; ok {
			scope, _ := raw.(string)
			checks["ISS-16"] = wag.ValidScope(scope)
			hasScope = true
		}
		if raw, ok := c["nickname"]; ok {
			name, ok := raw.(string)
			checks["ISS-19"] = ok
			limited = limited && utf8.RuneCountInString(name) <= 64
			hasName = true
		}
		for id, ok := range checks {
			if !ok && !failed[id] {
				failed[id] = true
				rep.record(id, Fail, fmt.Sprintf("Sample %d did not match", i+1))
			}
		}
		if len(failed) > 0 {
			continue
		}
		nbf, ne := c.GetNotBefore()
		if ne != nil {
			rep.record("ISS-02", Unclear, fmt.Sprintf("Sample %d has an invalid nbf claim", i+1))
			return rep, nil //nolint:nilerr // Claim errors belong in the redacted report, not a setup error.
		}
		if (nbf != nil && nbf.After(now)) || issued.After(now) || !now.Before(exp.Time) {
			rep.record("ISS-02", Unclear, fmt.Sprintf("Sample %d outside validity window; collect fresh samples", i+1))
			return rep, nil
		}
		short = short && exp.Sub(issued.Time) <= wag.Lifetime
		if ids[jti] {
			unique = false
		}
		ids[jti] = true
		repeated = repeated || subjects[s.Label] != ""
		if subjects[s.Label] != "" && subjects[s.Label] != sub || owners[sub] != "" && owners[sub] != s.Label {
			stable = false
		}
		if len(retired) > 0 {
			hasRetirement = true
			if retired[sub] {
				unused = false
			}
		}
		if s.Retired {
			retired[sub] = true
		}
		previous, seen := beforeRotation[s.Label]
		if !s.Rotated {
			if !seen {
				beforeRotation[s.Label] = sub
			} else if previous != sub {
				// Valid subjects are nonempty. No later subject can match both.
				beforeRotation[s.Label] = ""
			}
		} else if seen {
			rotation = true
			rotationStable = rotationStable && previous == sub
		}
		subjects[s.Label] = sub
		owners[sub] = s.Label
	}
	if len(failed) > 0 {
		return rep, nil
	}
	evidence := fmt.Sprintf("%d signed samples, %d workloads", len(samples), len(subjects))
	for _, id := range []string{"ISS-01", "ISS-02", "ISS-11", "ISS-12", "ISS-13", "ISS-14", "ISS-15", "ISS-18"} {
		rep.record(id, Pass, evidence)
	}
	if hasScope {
		rep.record("ISS-16", Pass, "Checked asserted scope syntax")
	} else {
		rep.record("ISS-16", NA, "No scope claim")
	}
	if hasName {
		rep.record("ISS-19", Pass, "Display string supplied")
		rep.check("ISS-06", limited, "Checked Unicode character count")
	} else {
		rep.record("ISS-19", NA, "No nickname claim")
		rep.record("ISS-06", NA, "No nickname claim")
	}
	rep.check("ISS-07", short, "Compared exp minus iat with 60 seconds")
	if !stable || repeated && len(subjects) > 1 {
		rep.check("ISS-03", stable, evidence)
	}
	if len(samples) > 1 {
		rep.check("ISS-09", unique, evidence)
	}
	if hasRetirement {
		rep.check("ISS-04", unused, "Compared subsequent subjects with retired subjects")
	}
	if next != nil {
		if !rotation {
			rep.record("ISS-10", Unclear, "Need the same workload before and after rotation")
		} else {
			rep.check("ISS-10", rotationStable, "Compared same workload across both pinned keys")
		}
	}
	return rep, nil
}

// CheckPublication compares a captured JWKS with independent pins. The capture
// is evidence only: it cannot add a trusted signer or trigger a network request.
func (r Report) CheckPublication(data []byte, issuer string, current, next *ecdsa.PublicKey) error {
	var snapshot struct {
		Issuer string `json:"issuer"`
		URI    string `json:"jwks_uri"`
		JWKS   struct {
			Keys []struct {
				Kty, Crv, X, Y, Alg, Use string
				D                        json.RawMessage
			} `json:"keys"`
		} `json:"jwks"`
	}
	if r.Mode != "issuer" || current == nil || json.Unmarshal(data, &snapshot) != nil || snapshot.JWKS.Keys == nil {
		return errors.New("expected an issuer key publication snapshot")
	}
	u, err := url.Parse(snapshot.URI)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || issuer != snapshot.Issuer {
		r.record("ISS-08", Unclear, "Cannot attribute HTTPS key snapshot to the configured issuer")
		return nil //nolint:nilerr // Report unusable evidence without exposing the supplied URL.
	}
	match := func(pin *ecdsa.PublicKey) bool {
		if pin.Curve != elliptic.P256() {
			return false
		}
		point, err := pin.Bytes()
		if err != nil {
			return false
		}
		// SEC 1 uncompressed P-256: 0x04 followed by two 32-byte coordinates.
		x := base64.RawURLEncoding.EncodeToString(point[1:33])
		y := base64.RawURLEncoding.EncodeToString(point[33:])
		for _, k := range snapshot.JWKS.Keys {
			if k.Kty == "EC" && k.Crv == "P-256" && (k.Alg == "" || k.Alg == "ES256") && (k.Use == "" || k.Use == "sig") &&
				k.X == x && k.Y == y {
				return true
			}
		}
		return false
	}
	for _, k := range snapshot.JWKS.Keys {
		if k.D != nil {
			return errors.New("supply only public keys in the snapshot")
		}
	}
	r.check("ISS-08", match(current) && (next == nil || match(next)), "Compared supplied signing pins with captured public keys at the declared URL")
	return nil
}
