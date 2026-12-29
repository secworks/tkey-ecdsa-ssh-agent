// SPDX-FileCopyrightText: 2026 Joachim Strömbergson at Assured
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"testing"

	"github.com/tillitis/tkeyclient"
)

type signatureReplies struct {
	r, s []byte
}

func (signatureReplies) Write([]byte) error { return nil }

func (f signatureReplies) ReadFrame(cmd tkeyclient.Cmd, _ int) ([]byte, tkeyclient.FramingHdr, error) {
	component := f.r
	if cmd.Code() == rspSignatureS {
		component = f.s
	}
	return append(make([]byte, framePayloadOffset), component...), tkeyclient.FramingHdr{}, nil
}

func TestSignVerifiesAgainstRequestKey(t *testing.T) {
	t.Parallel()
	spec := curves[1]
	key, err := ecdsa.GenerateKey(spec.curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ecdsa.GenerateKey(spec.curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	hash := spec.hash.New()
	hash.Write([]byte("SSH signature test"))
	digest := hash.Sum(nil)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	width := (spec.curve.Params().BitSize + 7) / 8
	device := ecdsaDevice{
		device: signatureReplies{r.FillBytes(make([]byte, width)), s.FillBytes(make([]byte, width))},
		spec:   spec,
	}
	der, err := device.sign(&key.PublicKey, digest, spec.hash)
	if err != nil || !ecdsa.VerifyASN1(&key.PublicKey, digest, der) {
		t.Fatalf("signature for requested key did not verify: %v", err)
	}
	if _, err := device.sign(&otherKey.PublicKey, digest, spec.hash); err == nil {
		t.Fatal("accepted a signature from a different key")
	}
}
