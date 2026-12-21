// SPDX-FileCopyrightText: 2026 Joachim Strömbergson at Assured
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"testing"
)

func TestContextualUSS(t *testing.T) {
	t.Parallel()

	input := []byte{0, 'u', '\n', 0xff}
	for i, curve := range []string{"p256", "p384", "p521"} {
		prefix := "tkey-ecdsa-ssh-agent:v1:" + curve + "\x00"
		if got := contextualUSS(curves[i], nil); string(got) != prefix {
			t.Errorf("%s without user USS: got %q, want %q", curve, got, prefix)
		}
		got := contextualUSS(curves[i], input)
		want := append([]byte(prefix), input...)
		if !bytes.Equal(got, want) {
			t.Errorf("%s with user USS: got %x, want %x", curve, got, want)
		}
	}
}
