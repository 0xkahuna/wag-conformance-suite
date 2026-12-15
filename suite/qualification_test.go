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
	"sync/atomic"
	"testing"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
)

func expect(t *testing.T, r Report, id string, status Status) {
	t.Helper()
	for _, row := range r.Results {
		if row.ID == id {
			if row.Status != status {
				t.Errorf("%s: expected %s, got %s (%s)", id, status, row.Status, row.Evidence)
			}
			return
		}
	}
	t.Fatalf("missing %s", id)
}

func TestIssuerEvidence(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := wag.Registration{Partition: wag.Partition{Issuer: Issuer}, Key: &key.PublicKey}
	now := time.Now().Truncate(time.Second)
	raw, err := wag.Sign(reg.Partition, key, "subject", Audience, Read, "", now)
	if err != nil {
		t.Fatal(err)
	}
	s := Sample{Label: "private-label", Assertion: raw}
	for _, tc := range []struct {
		samples []Sample
		at      time.Time
		id      string
		status  Status
		exit    int
	}{
		{[]Sample{s}, now, "ISS-03", Untested, 0},
		{[]Sample{s, s}, now, "ISS-09", Fail, 1},
		{[]Sample{s}, now.Add(wag.Lifetime), "ISS-02", Unclear, 2},
		{[]Sample{{Label: s.Label, Assertion: "not-a-jwt"}}, now, "ISS-11", Fail, 1},
	} {
		r, err := Qualify(tc.samples, reg, Audience, nil, tc.at)
		if err != nil || r.ExitCode(false) != tc.exit {
			t.Fatalf("%s: exit %d, %v", tc.id, r.ExitCode(false), err)
		}
		expect(t, r, tc.id, tc.status)
		data, _ := json.Marshal(r)
		if strings.Contains(string(data), s.Label) || strings.Contains(string(data), raw) {
			t.Fatal("sensitive evidence")
		}
	}
}

func TestHTTPMetadata(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		meta          string
		first, second Status
		exit          int
	}{
		{"", NA, NA, 0},
		{`{"issuer":"https://partner.example"}`, Warning, NA, 0},
		{`{"issuer":"https://partner.example","authorization_grant_profiles_supported":["urn:ietf:params:oauth:grant-profile:wag"]}`, Pass, Fail, 1},
		{`{}`, Unclear, Untested, 2},
	} {
		target, err := Reference(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				if tc.meta == "" {
					http.NotFound(w, r)
					return
				}
				if _, err := w.Write([]byte(tc.meta)); err != nil {
					t.Error(err)
				}
				return
			}
			target.ServeHTTP(w, r)
		}))
		rep, err := RunHTTP(srv.URL, key)
		srv.Close()
		if err != nil || rep.ExitCode(false) != tc.exit {
			t.Fatalf("%s: exit %d, %v", tc.meta, rep.ExitCode(false), err)
		}
		expect(t, rep, "META-01", tc.first)
		expect(t, rep, "META-02", tc.second)
		expect(t, rep, "AS-02", Pass)
		expect(t, rep, "RS-01", Untested)
	}
}

func TestHTTPLimits(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"http://localhost:1234", "http://192.0.2.5:80", "http://127.0.0.1:0", "http://user@127.0.0.1:80", "http://127.0.0.1:80/path"} {
		if _, err := RunHTTP(origin, key); err == nil {
			t.Fatal(origin)
		}
	}
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/unexpected":
			followed.Store(true)
		case "/token":
			if _, err := w.Write([]byte(`{"access_token":"private-token"}`)); err != nil {
				t.Error(err)
			}
		default:
			http.Redirect(w, r, "/unexpected", http.StatusFound)
		}
	}))
	defer srv.Close()
	rep, err := RunHTTP(srv.URL, key)
	if err != nil || followed.Load() || rep.ExitCode(false) != 2 {
		t.Fatal("expected inconclusive baseline without following redirect", err)
	}
	expect(t, rep, "AS-02", Unclear)
	expect(t, rep, "AS-03", Untested)
	data, _ := json.Marshal(rep)
	if strings.Contains(string(data), "private-token") {
		t.Fatal("token leaked")
	}
}
