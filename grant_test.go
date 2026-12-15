// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package wag

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func FuzzGrantWindow(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	reg := Registration{Partition: Partition{Issuer: "https://build.example", Claim: "org", Value: "Blue"}, Key: &key.PublicKey}
	const audience = "https://partner.example"
	now := time.Unix(1800000000, 0)
	for _, seed := range [][3]int8{{0, 59, 0}, {0, 60, 0}, {0, 61, 0}, {-59, 1, -1}, {-60, 0, 0}, {1, 60, 0}, {0, 60, 1}} {
		f.Add(seed[0], seed[1], seed[2], true)
	}
	f.Add(int8(0), int8(60), int8(1), false)
	f.Fuzz(func(t *testing.T, issued, expires, active int8, hasStart bool) {
		claims := jwt.MapClaims{
			"iss": reg.Issuer, "org": "Blue", "sub": "build/7", "jti": "window", "aud": audience,
			"iat": now.Unix() + int64(issued), "exp": now.Unix() + int64(expires),
		}
		if hasStart {
			claims["nbf"] = now.Unix() + int64(active)
		}
		token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
		token.Header["typ"] = MediaType
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		want := issued <= 0 && expires > 0 && int(expires)-int(issued) <= 60 && (!hasStart || active <= 0)
		if _, err := Verify(raw, reg, audience, now); (err == nil) != want {
			t.Fatalf("want valid=%t, verification error: %v", want, err)
		}
		if !want {
			return
		}
		if _, err := Verify(raw, reg, audience+"/", now); err == nil {
			t.Error("accepted another audience")
		}
		other := reg
		other.Value = "blue"
		if _, err := Verify(raw, other, audience, now); err == nil {
			t.Error("accepted another partition")
		}
	})
}
