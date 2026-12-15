// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/0xkahuna/wag-conformance-suite/suite"
)

func TestPlan(t *testing.T) {
	if run([]string{"plan"}, nil, new(bytes.Buffer)) != 0 {
		t.Fatal("text plan failed")
	}
	if run([]string{"plan"}, nil, failingWriter{}) != 2 {
		t.Fatal("failed output reported success")
	}
	var out bytes.Buffer
	if run([]string{"plan", "-plan", "unknown"}, nil, &out) != 2 {
		t.Fatal("unknown plan accepted")
	}
	var report suite.Report
	if run([]string{"plan", "-json", "-plan", suite.Plan02}, nil, &out) != 0 || json.Unmarshal(out.Bytes(), &report) != nil || report.Plan != suite.Plan02 || len(report.Results) == 0 {
		t.Fatal("missing plan")
	}
	seen := map[string]bool{}
	for _, row := range report.Results {
		if seen[row.ID] || row.ID == "" || row.Section == "" || row.Role == "" || row.Strength == "" || row.Check == "" || row.Status != suite.Untested {
			t.Errorf("bad plan row: %+v", row)
		}
		seen[row.ID] = true
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestCheck(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "public.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	grant, err := wag.Sign(wag.Partition{Issuer: suite.Issuer}, key, "private-subject", suite.Audience, suite.Read, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		aud  string
		code int
	}{{suite.Audience, 0}, {suite.Resource, 1}} {
		var out bytes.Buffer
		code := run([]string{"check", "-json", "-key", path, "-issuer", suite.Issuer, "-audience", tc.aud}, strings.NewReader(grant+"\n"), &out)
		var report suite.Report
		if code != tc.code || json.Unmarshal(out.Bytes(), &report) != nil || report.Draft != wag.Draft || report.Plan != suite.Plan02 || report.Passed() != (tc.code == 0) {
			t.Errorf("incorrect report for %s", tc.aud)
		}
		if strings.Contains(out.String(), grant) || strings.Contains(out.String(), "private-subject") {
			t.Fatal("report disclosed assertion data")
		}
	}
}
