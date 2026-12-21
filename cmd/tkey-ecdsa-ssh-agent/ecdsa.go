// SPDX-FileCopyrightText: 2026 Joachim Strömbergson at Assured
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/tillitis/tkeyclient"
)

type curveSpec struct {
	name  string
	id    byte
	curve elliptic.Curve
	hash  crypto.Hash
}

var curves = []curveSpec{
	{"P-256", 1, elliptic.P256(), crypto.SHA256},
	{"P-384", 2, elliptic.P384(), crypto.SHA384},
	{"P-521", 3, elliptic.P521(), crypto.SHA512},
}

type command struct {
	code byte
	size tkeyclient.CmdLen
}

func (c command) Code() byte                    { return c.code }
func (c command) CmdLen() tkeyclient.CmdLen     { return c.size }
func (c command) Endpoint() tkeyclient.Endpoint { return tkeyclient.DestApp }
func (c command) String() string                { return fmt.Sprintf("ECDSA command 0x%02x", c.code) }

type ecdsaDevice struct {
	device      *tkeyclient.TillitisKey
	id          int
	curveID     byte
	spec        curveSpec
	expectedKey *ecdsa.PublicKey
}

// send creates a zero-padded frame and advances the transaction ID.
func (s *ecdsaDevice) send(cmd command, payload []byte) error {
	s.id = (s.id + 1) & 3
	frame, err := tkeyclient.NewFrameBuf(cmd, s.id)
	if err != nil {
		return fmt.Errorf("create frame for %s: %w", cmd, err)
	}
	if len(payload) > len(frame)-2 {
		return errors.New("request payload too large")
	}
	copy(frame[2:], payload)
	if err := s.device.Write(frame); err != nil {
		return fmt.Errorf("send %s: %w", cmd, err)
	}
	return nil
}

// receive reads one reply matching the current transaction.
func (s *ecdsaDevice) receive(cmd command) ([]byte, error) {
	frame, _, err := s.device.ReadFrame(cmd, s.id)
	if err != nil {
		return nil, fmt.Errorf("receive %s: %w", cmd, err)
	}
	return frame[2:], nil
}

// identify checks that the device is running the expected app protocol.
func (s *ecdsaDevice) identify() error {
	if err := s.send(command{9, tkeyclient.CmdLen1}, nil); err != nil {
		return err
	}
	reply, err := s.receive(command{10, tkeyclient.CmdLen32})
	if err != nil {
		return err
	}
	if string(reply[:8]) != "tk1 ecds" || binary.LittleEndian.Uint32(reply[8:12]) != 1 {
		return errors.New("unexpected app identity; unplug and reconnect the TKey")
	}
	s.curveID = reply[16]
	return nil
}

// publicKey reads and validates the compressed SEC 1 point.
func (s *ecdsaDevice) publicKey() (*ecdsa.PublicKey, error) {
	if err := s.send(command{1, tkeyclient.CmdLen4}, []byte{s.spec.id}); err != nil {
		return nil, err
	}
	reply, err := s.receive(command{2, tkeyclient.CmdLen128})
	if err != nil {
		return nil, err
	}
	width := (s.spec.curve.Params().BitSize + 7) / 8
	key, err := decodePublicKey(s.spec.curve, reply[:1+width])
	if err != nil {
		return nil, err
	}
	return key, nil
}

// acceptIdentity pins the key after our own load and checks it on reconnect.
func (s *ecdsaDevice) acceptIdentity(key *ecdsa.PublicKey, loaded bool) error {
	if s.expectedKey == nil {
		if !loaded {
			return errors.New("unplug and reconnect the TKey to load the SSH identity")
		}
		s.expectedKey = key
		return nil
	}
	if !s.expectedKey.Equal(key) {
		return errors.New("TKey public key does not match the pinned SSH identity")
	}
	return nil
}

// decodePublicKey validates the compressed SEC 1 point returned by the device.
func decodePublicKey(curve elliptic.Curve, point []byte) (*ecdsa.PublicKey, error) {
	x, y := elliptic.UnmarshalCompressed(curve, point)
	if x == nil {
		return nil, errors.New("invalid device public key")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// verifyRawSignature checks fixed-width r || s and encodes a valid signature as DER.
func verifyRawSignature(key *ecdsa.PublicKey, digest, signature []byte) ([]byte, error) {
	width := (key.Curve.Params().BitSize + 7) / 8
	if len(signature) != 2*width {
		return nil, errors.New("invalid device signature length")
	}
	r := new(big.Int).SetBytes(signature[:width])
	s := new(big.Int).SetBytes(signature[width:])
	if !ecdsa.Verify(key, digest, r, s) {
		return nil, errors.New("device signature failed verification")
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		return nil, fmt.Errorf("encode ECDSA signature as DER: %w", err)
	}
	return der, nil
}

// sign requests a touch-authorized signature and verifies it before returning DER.
func (s *ecdsaDevice) sign(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != s.spec.hash || len(digest) != s.spec.hash.Size() {
		return nil, errors.New("unexpected digest length")
	}
	if s.expectedKey == nil {
		return nil, errors.New("no public key selected")
	}
	if err := s.send(command{7, tkeyclient.CmdLen128}, append([]byte{s.spec.id}, digest...)); err != nil {
		return nil, err
	}
	first, err := s.receive(command{8, tkeyclient.CmdLen128})
	if err != nil {
		return nil, fmt.Errorf("wait for signature (touch timeout or device error): %w", err)
	}
	second, err := s.receive(command{12, tkeyclient.CmdLen128})
	if err != nil {
		return nil, err
	}
	width := (s.spec.curve.Params().BitSize + 7) / 8
	signature := make([]byte, 2*width)
	copy(signature[:width], first[:width])
	copy(signature[width:], second[:width])
	der, err := verifyRawSignature(s.expectedKey, digest, signature)
	if err != nil {
		return nil, err
	}
	return der, nil
}
