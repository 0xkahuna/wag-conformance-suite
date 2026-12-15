// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import wag "github.com/0xkahuna/wag-conformance-suite"

type Status string

const (
	Pass     Status = "PASS"
	Fail     Status = "FAIL"
	Warning  Status = "WARNING"
	Mismatch Status = "PROFILE_MISMATCH"
	NA       Status = "NOT_APPLICABLE"
	Untested Status = "NOT_TESTED"
	Unclear  Status = "INCONCLUSIVE"
)

type Result struct {
	Requirement
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`
}
type Report struct {
	Draft   string   `json:"draft"`
	Plan    string   `json:"plan"`
	Mode    string   `json:"mode"`
	Results []Result `json:"results"`
}

func Inventory(mode string) Report {
	r := Report{Draft: wag.Draft, Plan: Plan02, Mode: mode}
	for _, spec := range draft02 {
		if (mode == "issuer" && spec.Role != "issuer") || (mode == "server" && spec.Role == "issuer") {
			continue
		}
		r.Results = append(r.Results, Result{spec, Untested, "No observation in this run"})
	}
	return r
}

func (r Report) record(id string, status Status, evidence string) {
	for i := range r.Results {
		row := &r.Results[i]
		if row.ID != id {
			continue
		}
		if status == Fail {
			switch row.Strength {
			case "PROFILE", "MAY", "OPTIONAL":
				status = Mismatch
			case "SHOULD", "SHOULD NOT", "RECOMMENDED":
				status = Warning
			}
		}
		row.Status = status
		row.Evidence = evidence
		return
	}
	panic("unknown plan ID: " + id)
}

func (r Report) check(id string, ok bool, evidence string) {
	if ok {
		r.record(id, Pass, evidence)
	} else {
		r.record(id, Fail, evidence)
	}
}

// ExitCode distinguishes a violation from missing evidence and optional policy differences.
func (r Report) ExitCode(strict bool) int {
	if r.Mode == "plan" {
		return 0
	}
	observed, unclear := false, false
	for _, row := range r.Results {
		switch row.Status {
		case Fail:
			return 1
		case Warning, Mismatch:
			if strict {
				return 1
			}
			observed = true
		case Pass:
			observed = true
		case Unclear:
			unclear = true
		}
	}
	if !observed || unclear {
		return 2
	}
	return 0
}
func (r Report) Passed() bool { return r.ExitCode(false) == 0 }
