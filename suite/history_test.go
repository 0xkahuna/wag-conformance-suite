// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/golang-jwt/jwt/v5"
)

func historyKey(f testing.TB) *ecdsa.PrivateKey {
	f.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	return key
}

// Choose jti independently of the signature so histories can repeat an ID.
func historyGrant(t *testing.T, key *ecdsa.PrivateKey, now time.Time, org, subject, id string) string {
	t.Helper()
	claims := jwt.MapClaims{"iss": Issuer, "org": org, "sub": subject, "aud": Audience, "iat": now.Unix(), "exp": now.Unix() + 60, "jti": id}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = wag.MediaType
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func FuzzIssuerHistory(f *testing.F) {
	current, next := historyKey(f), historyKey(f)
	reg := wag.Registration{Partition: wag.Partition{Issuer: Issuer, Claim: "org", Value: "Blue"}, Key: &current.PublicKey}
	now := time.Unix(1800000000, 0)
	// Low three bits select jti. The other bits independently vary identity and lifecycle.
	const (
		label   = 8
		subject = 16
		retire  = 32
		rotate  = 64
	)
	for _, seed := range [][]byte{
		{0},
		{retire},
		{0, 0},
		{0, label | 1},
		{0, subject | 1},
		{retire, label | 1},
		{0, rotate | subject | 1},
		{0, rotate | retire | 1, label | subject | 2},
		{0, subject | 1, rotate | subject | 2},          // Last old sample alone would hide the change.
		{0, subject | 1, label | 2, rotate | label | 3}, // Only the stable workload spans keys.
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) == 0 || len(events) > 8 {
			return
		}
		var samples []Sample
		key := current
		for _, e := range events {
			if e&rotate != 0 {
				key = next
			}
			samples = append(samples, Sample{
				Label: "private-label-" + strconv.Itoa(int(e&label)), Rotated: key == next, Retired: e&retire != 0,
				Assertion: historyGrant(t, key, now, "Blue", "subject-"+strconv.Itoa(int(e&subject)), strconv.Itoa(int(e&7))),
			})
		}
		rep, err := Qualify(samples, reg, Audience, &next.PublicKey, now)
		if err != nil {
			t.Fatal(err)
		}
		// Compare all pairs instead of tracking the last owner of each identifier.
		var repeat, distinct, unstable, reused, duplicate, retired, crossed, changed bool
		for i, a := range events {
			for j := i + 1; j < len(events); j++ {
				diff := a ^ events[j]
				sameLabel, sameSubject := diff&label == 0, diff&subject == 0
				repeat = repeat || sameLabel
				distinct = distinct || !sameLabel
				unstable = unstable || sameLabel != sameSubject
				duplicate = duplicate || diff&7 == 0
				if a&retire != 0 {
					retired = true
					reused = reused || sameSubject
				}
				if sameLabel && !samples[i].Rotated && samples[j].Rotated {
					crossed = true
					changed = changed || !sameSubject
				}
			}
		}
		check := func(id string, observed, violation bool, missing, bad Status) {
			t.Helper()
			want := Pass
			if violation {
				want = bad
			} else if !observed {
				want = missing
			}
			expect(t, rep, id, want)
		}
		check("ISS-03", repeat && distinct, unstable, Untested, Fail)
		check("ISS-04", retired, reused, Untested, Fail)
		check("ISS-09", len(events) > 1, duplicate, Untested, Fail)
		check("ISS-10", crossed, changed, Unclear, Mismatch)
		data, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range samples {
			if bytes.Contains(data, []byte(s.Label)) || bytes.Contains(data, []byte(s.Assertion)) || bytes.Contains(data, []byte("subject-")) {
				t.Fatal("report exposed private fixture data")
			}
		}
	})
}

func FuzzRedemptionTrace(f *testing.F) {
	key := historyKey(f)
	blue := wag.Registration{Partition: wag.Partition{Issuer: Issuer, Claim: "org", Value: "Blue"}, Key: &key.PublicKey, Scope: Read}
	red := blue
	red.Value = "Red"
	// Bits 0 and 1 select the partition and ID. Bits 2 and 3 select the request.
	const (
		wrongTarget  = 4
		wrongScope   = 8
		lostReply    = 12
		otherSubject = 16
	)
	for _, seed := range [][]byte{{0, 0}, {0, 1, 2, 3, 0}, {wrongTarget, 0}, {wrongScope, 0}, {lostReply, 0}, {0, otherSubject}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) == 0 || len(events) > 12 {
			return
		}
		h, err := wag.NewServer(Audience, Resource, blue, red)
		if err != nil {
			t.Fatal(err)
		}
		var used [4]bool
		// Cache each signed grant separately, but track replay by partition and ID alone.
		var grants [2][4]string
		for i, e := range events {
			pair := e & 3
			org := [2]string{"Blue", "Red"}[e&1]
			index := (e & otherSubject) >> 4
			sub := [2]string{"build/7", "Build/7"}[index]
			if grants[index][pair] == "" {
				grants[index][pair] = historyGrant(t, key, time.Now(), org, sub, strconv.Itoa(int(pair>>1)))
			}
			target, scope, denial := Resource, Read, ""
			switch e & 12 {
			case wrongTarget:
				target, denial = "https://billing.example", "invalid_target"
			case wrongScope:
				scope, denial = Write, "invalid_scope"
			default:
				if used[pair] {
					denial = "invalid_grant"
				}
			}
			r := exchange(h, grants[index][pair], target, scope)
			if denial != "" {
				if !r.refused(denial) {
					t.Fatalf("step %d: want %s, got %s", i, denial, r.evidence())
				}
				continue
			}
			if !r.success() || r.Refresh != nil {
				t.Fatalf("step %d: expected successful redemption, got %s", i, r.evidence())
			}
			used[pair] = true
			if e&12 == lostReply {
				continue
			}
			a, ok := h.Resolve(r.Access, Resource)
			if !ok || a.Value != org || a.Subject != sub || a.Scope != Read {
				t.Fatalf("step %d: expected read access in %s, got %s", i, org, r.evidence())
			}
		}
	})
}
