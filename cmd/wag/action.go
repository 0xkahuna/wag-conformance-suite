// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/0xkahuna/wag-conformance-suite/suite"
)

// GitHub writes the inputs as JSON to its temporary script file. Go reads it as
// data; paths and identifiers never become executable commands.
func action(path string) int {
	data, err := os.ReadFile(path)
	var inputs map[string]string
	if err != nil || json.Unmarshal(data, &inputs) != nil {
		fmt.Fprintln(os.Stderr, "Cannot read WAG action inputs")
		return 2
	}
	var output bytes.Buffer
	code := runAction(inputs, &output)
	fmt.Fprintf(&output, "exit-code=%d\n", code)
	if err := os.WriteFile(os.Getenv("GITHUB_OUTPUT"), output.Bytes(), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot save GitHub outputs")
		return 2
	}
	return code
}

func runAction(inputs map[string]string, output io.Writer) int {
	invalid := func(message string) int {
		fmt.Fprintln(os.Stderr, message)
		return 2
	}
	mode := inputs["mode"]
	file := inputs["input-file"]
	args := []string{mode}
	for _, name := range []string{"issuer", "audience", "key", "next-key", "publication", "claim", "value", "origin", "signing-key", "server-config"} {
		if value := inputs[name]; value != "" {
			args = append(args, "-"+name+"="+value)
		}
	}
	if mode == "setup" {
		if len(args) != 1 || file != "" || inputs["strict"] != "false" || inputs["format"] != "json" || inputs["plan"] != suite.Plan02 {
			return invalid("Specify mode: check, issuer, server, demo or plan to run WAG checks")
		}
		bin, err := os.MkdirTemp(os.Getenv("RUNNER_TEMP"), "wag-bin-")
		if err != nil {
			return invalid("Cannot create WAG install directory")
		}
		cmd := exec.Command("go", "build", "-trimpath", "-o", bin+string(os.PathSeparator), "./cmd/wag")
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return invalid("Cannot build wag")
		}
		if err := os.WriteFile(os.Getenv("GITHUB_PATH"), []byte(bin+"\n"), 0o600); err != nil {
			return invalid("Cannot add wag to PATH")
		}
		fmt.Println("Installed wag. No checks requested.")
		return 0
	}
	if err := os.Chdir(os.Getenv("GITHUB_WORKSPACE")); err != nil {
		return invalid("Cannot open the workflow workspace")
	}
	var in io.Reader
	switch mode {
	case "check", "issuer":
		if inputs["issuer"] == "" || inputs["audience"] == "" || inputs["key"] == "" {
			return invalid("Set issuer, audience and key for the provider under test")
		}
		f, err := os.Open(file)
		if err != nil {
			return invalid("Provide a readable input-file with a fresh grant or issuer samples")
		}
		defer func() { _ = f.Close() }()
		in = f
	case "server", "plan", "demo":
		if file != "" {
			return invalid("input-file requires check or issuer mode")
		}
		if mode == "server" && (inputs["server-config"] == "" || inputs["origin"] == "" || inputs["signing-key"] == "" || inputs["signing-key"] == "-") {
			return invalid("Set server-config, origin and signing-key for the isolated test server")
		}
	default:
		return invalid("Unknown mode: choose check, issuer, server, demo, plan or setup")
	}
	if inputs["strict"] != "true" && inputs["strict"] != "false" {
		return invalid("strict must be true or false")
	}
	args = append(args, "-strict="+inputs["strict"], "-plan="+inputs["plan"])
	ext := map[string]string{"json": "json", "junit": "xml", "text": "txt"}[inputs["format"]]
	if ext == "" {
		return invalid("Choose json, junit or text for format")
	}
	if ext != "txt" {
		args = append(args, "-"+inputs["format"])
	}
	var report bytes.Buffer
	code := run(args, in, &report)
	if report.Len() != 0 {
		dir, err := os.MkdirTemp(os.Getenv("RUNNER_TEMP"), "wag-report-")
		if err != nil {
			return invalid("Cannot create report directory")
		}
		path := filepath.Join(dir, "wag."+ext)
		if err := os.WriteFile(path, report.Bytes(), 0o600); err != nil {
			return invalid("Cannot save WAG report")
		}
		if _, err := fmt.Fprintln(output, "report="+path); err != nil {
			return invalid("Cannot set WAG report output")
		}
		fmt.Println(report.String())
	}
	return code
}
