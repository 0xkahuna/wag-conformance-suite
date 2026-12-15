// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	wag "github.com/0xkahuna/wag-conformance-suite"
	"github.com/0xkahuna/wag-conformance-suite/suite"
	"github.com/golang-jwt/jwt/v5"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "action" {
		os.Exit(action(os.Args[2]))
	}
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}

func run(args []string, in io.Reader, out io.Writer) int {
	f := flag.NewFlagSet("wag", flag.ContinueOnError)
	plan := f.String("plan", suite.Plan02, "versioned test plan")
	strict := f.Bool("strict", false, "also fail on warnings and profile differences")
	origin := f.String("origin", "", "isolated loopback test server origin")
	config := f.String("server-config", "", "server identities, policy and endpoint paths (JSON)")
	signing := f.String("signing-key", "", "disposable test issuer private key PEM")
	nextPath := f.String("next-key", "", "pinned post-rotation public key PEM")
	publication := f.String("publication", "", "issuer HTTPS JWKS snapshot JSON file")
	asJSON := f.Bool("json", false, "print machine-readable results")
	asJUnit := f.Bool("junit", false, "print JUnit XML instead of text or JSON")
	keyPath := f.String("key", "", "trusted ES256 public key file (PEM)")
	issuer := f.String("issuer", "", "expected provider identifier")
	audience := f.String("audience", "", "expected authorization server issuer")
	claim := f.String("claim", "", "shared issuer partition claim")
	value := f.String("value", "", "expected partition value")
	f.Usage = func() {
		fmt.Fprintln(os.Stderr, `Usage: wag plan | demo | check | issuer | server [flags]
check: one compact JWT on stdin; issuer: JSON sample array on stdin. Both require -issuer, -audience and -key.
server: -origin http://127.0.0.1:PORT -signing-key FILE`)
		f.PrintDefaults()
	}
	if len(args) == 0 {
		f.Usage()
		return 2
	}
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 || *plan != suite.Plan02 || (*asJSON && *asJUnit) {
		f.Usage()
		return 2
	}
	mode := args[0]
	if (mode != "issuer" && (*nextPath != "" || *publication != "")) || (mode != "server" && (*origin != "" || *signing != "" || *config != "")) ||
		(mode != "issuer" && mode != "check" && (*keyPath != "" || *issuer != "" || *audience != "" || *claim != "" || *value != "")) {
		f.Usage()
		return 2
	}
	var report suite.Report
	var err error
	switch mode {
	case "plan":
		report = suite.Inventory("plan")
	case "server":
		var pem []byte
		var e error
		if *signing == "-" {
			pem, e = io.ReadAll(io.LimitReader(in, 65536))
		} else {
			pem, e = os.ReadFile(*signing)
		}
		if e != nil {
			fmt.Fprintln(os.Stderr, "expected disposable signing key")
			return 2
		}
		key, e := jwt.ParseECPrivateKeyFromPEM(pem)
		if e != nil {
			fmt.Fprintln(os.Stderr, "invalid EC signing key")
			return 2
		}
		if *config == "" {
			report, err = suite.RunHTTP(*origin, key)
			break
		}
		file, e := os.Open(*config)
		if e != nil {
			fmt.Fprintln(os.Stderr, "expected a readable server-config JSON file")
			return 2
		}
		defer func() { _ = file.Close() }()
		var fixture suite.ServerFixture
		dec := json.NewDecoder(file)
		dec.DisallowUnknownFields()
		if dec.Decode(&fixture) != nil || dec.Decode(new(any)) != io.EOF {
			fmt.Fprintln(os.Stderr, "expected a single server-config object with known fields")
			return 2
		}
		report, err = fixture.RunHTTP(*origin, key)
	case "demo":
		report, err = suite.Run(suite.Reference)
	case "issuer", "check":
		if *keyPath == "" || *issuer == "" || *audience == "" || (*claim == "") != (*value == "") {
			f.Usage()
			return 2
		}
		readKey := func(path string) (*ecdsa.PublicKey, error) {
			data, e := os.ReadFile(path)
			if e != nil {
				return nil, e
			}
			return jwt.ParseECPublicKeyFromPEM(data)
		}
		key, e := readKey(*keyPath)
		if e != nil {
			fmt.Fprintln(os.Stderr, "expected public EC key PEM")
			return 2
		}
		var next *ecdsa.PublicKey
		if *nextPath != "" {
			next, e = readKey(*nextPath)
			if e != nil {
				fmt.Fprintln(os.Stderr, "expected rotated EC key PEM")
				return 2
			}
		}
		raw, e := io.ReadAll(io.LimitReader(in, 1<<20+1))
		if e != nil || len(raw) > 1<<20 {
			fmt.Fprintln(os.Stderr, "input must fit in 1 MiB")
			return 2
		}
		var samples []suite.Sample
		if mode == "check" {
			samples = []suite.Sample{{Label: "single", Assertion: string(bytes.TrimSpace(raw))}}
		} else {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if dec.Decode(&samples) != nil || dec.Decode(new(any)) != io.EOF {
				fmt.Fprintln(os.Stderr, "expected a JSON array of workload samples")
				return 2
			}
		}
		reg := wag.Registration{Partition: wag.Partition{Issuer: *issuer, Claim: *claim, Value: *value}, Key: key}
		report, err = suite.Qualify(samples, reg, *audience, next, time.Now())
		if err == nil && *publication != "" {
			data, e := os.ReadFile(*publication)
			if e != nil || len(data) > 1<<20 {
				fmt.Fprintln(os.Stderr, "expected publication snapshot up to 1 MiB")
				return 2
			}
			err = report.CheckPublication(data, *issuer, key, next)
		}
	default:
		f.Usage()
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	switch {
	case *asJUnit:
		if writeJUnit(out, report, *strict) != nil {
			return 2
		}
	case *asJSON:
		if json.NewEncoder(out).Encode(report) != nil {
			return 2
		}
	default:
		var text bytes.Buffer
		fmt.Fprintln(&text, report.Draft, report.Plan, report.Mode)
		counts := map[suite.Status]int{}
		for _, r := range report.Results {
			counts[r.Status]++
			if mode == "plan" {
				fmt.Fprintf(&text, "%-8s %-9s §%-10s %-12s %s\n", r.ID, r.Role, r.Section, r.Strength, r.Check)
				continue
			}
			if r.Status == suite.Untested {
				continue
			}
			fmt.Fprintf(&text, "%-16s %-8s §%s %s %s\n  %s\n", r.Status, r.ID, r.Section, r.Strength, r.Check, r.Evidence)
		}
		if mode != "plan" {
			for _, s := range []suite.Status{suite.Pass, suite.Fail, suite.Warning, suite.Mismatch, suite.NA, suite.Untested, suite.Unclear} {
				fmt.Fprintf(&text, "%s=%d ", s, counts[s])
			}
			fmt.Fprintln(&text)
		}
		if _, err := text.WriteTo(out); err != nil {
			return 2
		}
	}
	return report.ExitCode(*strict)
}
