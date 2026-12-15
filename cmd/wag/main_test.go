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
	"encoding/xml"
	"os"
	"path/filepath"
	"strconv"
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

func TestJUnit(t *testing.T) {
	if run([]string{"plan", "-json", "-junit"}, nil, new(bytes.Buffer)) != 2 || run([]string{"plan", "-junit"}, nil, failingWriter{}) != 2 {
		t.Fatal("conflicting formats and failed writes must stop the run")
	}
	for _, strict := range []bool{false, true} {
		args := []string{"demo", "-junit"}
		wantExit, wantFailures := 0, 0
		if strict {
			args = append(args, "-strict")
			wantExit, wantFailures = 1, 1
		}
		var out bytes.Buffer
		if code := run(args, nil, &out); code != wantExit {
			t.Fatalf("strict=%t: exit %d", strict, code)
		}
		var report struct {
			XMLName  xml.Name `xml:"testsuite"`
			Tests    int      `xml:"tests,attr"`
			Failures int      `xml:"failures,attr"`
			Skipped  int      `xml:"skipped,attr"`
			Rows     []struct {
				Name    string  `xml:"name,attr"`
				Failure *string `xml:"failure"`
				Skipped *string `xml:"skipped"`
			} `xml:"testcase"`
		}
		if err := xml.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Tests != len(report.Rows) || report.Failures != wantFailures || report.Skipped == 0 {
			t.Fatal("incorrect JUnit counts")
		}
		found := false
		for _, row := range report.Rows {
			if strings.HasPrefix(row.Name, "AS-20:") {
				found = (row.Failure != nil) == strict && (row.Skipped != nil) != strict
			}
		}
		if !found {
			t.Fatal("remediation warning must be skipped by default and fail in strict mode")
		}
	}
}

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
	workspace := t.TempDir()
	t.Chdir(workspace)
	t.Setenv("GITHUB_WORKSPACE", workspace)
	t.Setenv("RUNNER_TEMP", t.TempDir())
	t.Setenv("GITHUB_OUTPUT", filepath.Join(workspace, "outputs"))
	if err := os.WriteFile("test grant.jwt", []byte(grant), 0o600); err != nil {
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
		inputs, err := json.Marshal(map[string]string{
			"mode": "check", "format": "junit", "strict": "false", "plan": suite.Plan02,
			"input-file": "test grant.jwt", "key": path, "issuer": suite.Issuer, "audience": tc.aud,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("inputs.json", inputs, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := action("inputs.json"); got != tc.code {
			t.Fatalf("action exit %d, expected %d", got, tc.code)
		}
		outputs, err := os.ReadFile("outputs")
		if err != nil {
			t.Fatal(err)
		}
		line, exit, _ := strings.Cut(string(outputs), "\n")
		data, err := os.ReadFile(strings.TrimPrefix(line, "report="))
		if err != nil || !strings.HasPrefix(exit, "exit-code="+strconv.Itoa(tc.code)+"\n") || !bytes.Contains(data, []byte("<testsuite")) || bytes.Contains(data, []byte(grant)) {
			t.Fatal("missing or invalid action outputs", err)
		}
	}
}
