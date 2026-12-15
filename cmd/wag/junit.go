// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/xml"
	"io"

	"github.com/0xkahuna/wag-conformance-suite/suite"
)

func writeJUnit(out io.Writer, report suite.Report, strict bool) error {
	type detail struct {
		Status   suite.Status `xml:"message,attr"`
		Evidence string       `xml:",chardata"`
	}
	type testCase struct {
		Class   string  `xml:"classname,attr"`
		Name    string  `xml:"name,attr"`
		Failure *detail `xml:"failure"`
		Error   *detail `xml:"error"`
		Skipped *detail `xml:"skipped"`
	}
	result := struct {
		XMLName  xml.Name   `xml:"testsuite"`
		Name     string     `xml:"name,attr"`
		Tests    int        `xml:"tests,attr"`
		Failures int        `xml:"failures,attr"`
		Errors   int        `xml:"errors,attr"`
		Skipped  int        `xml:"skipped,attr"`
		Cases    []testCase `xml:"testcase"`
	}{Name: report.Plan + " " + report.Mode, Tests: len(report.Results)}
	for _, row := range report.Results {
		test := testCase{Class: row.Role, Name: row.ID + ": " + row.Check}
		d := &detail{row.Status, row.Evidence}
		switch {
		case row.Status == suite.Pass:
		case row.Status == suite.Unclear:
			test.Error = d
			result.Errors++
		case row.Status == suite.Fail || strict && (row.Status == suite.Warning || row.Status == suite.Mismatch):
			test.Failure = d
			result.Failures++
		default:
			test.Skipped = d
			result.Skipped++
		}
		result.Cases = append(result.Cases, test)
	}
	return xml.NewEncoder(out).Encode(result)
}
