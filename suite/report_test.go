// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"slices"
	"testing"
)

func TestReportExitCode(t *testing.T) {
	statuses := []Status{Pass, Fail, Warning, Mismatch, NA, Untested, Unclear}
	for subset := range 1 << len(statuses) {
		var selected []Status
		var rows []Result
		for i, status := range statuses {
			if subset&(1<<i) != 0 {
				selected = append(selected, status)
				rows = append(rows, Result{Status: status})
			}
		}
		optional := slices.Contains(selected, Warning) || slices.Contains(selected, Mismatch)
		reversed := slices.Clone(rows)
		slices.Reverse(reversed)
		for _, strict := range []bool{false, true} {
			want := 0
			switch {
			case slices.Contains(selected, Fail) || strict && optional:
				want = 1
			case slices.Contains(selected, Unclear) || !optional && !slices.Contains(selected, Pass):
				want = 2
			}
			for _, results := range [][]Result{rows, reversed, slices.Concat(rows, rows)} {
				r := Report{Mode: "demo", Results: results}
				before := slices.Clone(results)
				if got := r.ExitCode(strict); got != want {
					t.Errorf("%v strict=%t: got %d, want %d", results, strict, got, want)
				}
				r.Mode = "plan"
				if r.ExitCode(strict) != 0 {
					t.Errorf("inventory with %v strict=%t must exit 0", results, strict)
				}
				if !slices.Equal(before, results) {
					t.Fatal("exit code calculation changed report rows")
				}
			}
		}
	}
}

func TestReportPartialEvidence(t *testing.T) {
	r := Inventory("server")
	r.record("AS-02", Pass, "baseline")
	if !r.Passed() || r.ExitCode(true) != 0 {
		t.Fatal("untested rows should not block a passing observation")
	}
	expect(t, r, "AS-02", Pass)
	expect(t, r, "AS-04", Untested)
}
