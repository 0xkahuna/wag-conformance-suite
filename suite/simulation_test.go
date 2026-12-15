// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"testing"
	"testing/synctest"
	"time"
)

// Virtual time advances only when all goroutines in the bubble are blocked.
// Which caller wins is immaterial; the observable history must be identical.
func TestRedemptionTimeline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key := historyKey(t)
		h, err := Reference(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		grant := historyGrant(t, key, start, "Blue", "build/7", "contested")
		unused := historyGrant(t, key, start, "Blue", "build/7", "unused")
		if !exchange(h, grant, Resource, Write).refused("invalid_scope") {
			t.Fatal("write was not denied")
		}

		results := make(chan response, 2)
		for range cap(results) {
			go func() {
				time.Sleep(59 * time.Second)
				results <- exchange(h, grant, Resource, Read)
			}()
		}
		winner, loser := <-results, <-results
		if loser.success() {
			winner, loser = loser, winner
		}
		if !winner.success() || !loser.refused("invalid_grant") || winner.Expires == nil || *winner.Expires != 1 {
			t.Fatal("expected one redemption with one second left and one replay denial")
		}
		later := historyGrant(t, key, time.Now(), "Blue", "build/7", "later")
		other := exchange(h, later, Resource, Read)
		if !other.success() {
			t.Fatal("independent grant denied")
		}
		time.Sleep(time.Second - time.Nanosecond)
		if _, ok := h.Resolve(winner.Access, Resource); !ok {
			t.Fatal("early expiration")
		}
		if !exchange(h, grant, Resource, Read).refused("invalid_grant") {
			t.Fatal("replay before expiry")
		}
		time.Sleep(time.Nanosecond)
		if _, ok := h.Resolve(winner.Access, Resource); ok {
			t.Fatal("access survived expiry")
		}
		if !exchange(h, unused, Resource, Read).refused("invalid_grant") {
			t.Fatal("unused assertion accepted at expiry")
		}
		if _, ok := h.Resolve(other.Access, Resource); !ok {
			t.Fatal("unrelated access expired")
		}
		if !exchange(h, later, Resource, Read).refused("invalid_grant") {
			t.Fatal("live replay state lost")
		}
	})
}
