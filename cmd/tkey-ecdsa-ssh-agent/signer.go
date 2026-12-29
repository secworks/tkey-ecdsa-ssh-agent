// SPDX-FileCopyrightText: 2022 Tillitis AB <tillitis.se>
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tillitis/tkeyclient"
	"github.com/tillitis/tkeyutil"
	"golang.org/x/crypto/ssh"
)

var notify = func(msg string) {
	tkeyutil.Notify(progname, msg)
}

const (
	idleDisconnect           = 3 * time.Second
	deviceReadTimeoutSeconds = 90
	// 4 chars each.
	wantFWName0 = "tk1 "
	wantFWName1 = "mkdf"
)

type Signer struct {
	tk              *tkeyclient.TillitisKey
	ecdsa           ecdsaDevice
	port            Port
	uss             UssConfig
	mu              sync.Mutex
	connected       bool
	disconnectTimer *time.Timer
	remindDelay     int
}

func NewSigner(port Port, uss UssConfig, remindDelay int, exitFunc func(int), spec curveSpec) *Signer {
	var signer Signer

	tkeyclient.SilenceLogging()

	tk := tkeyclient.New()

	signer = Signer{
		tk:          tk,
		ecdsa:       ecdsaDevice{device: tk, spec: spec},
		port:        port,
		uss:         uss,
		remindDelay: remindDelay,
	}

	// Do nothing on HUP, in case old udev rule is still in effect
	handleSignals(func() {}, syscall.SIGHUP)

	// Start handling signals here to catch abort during USS entering
	handleSignals(func() {
		signer.closeNow()
		exitFunc(1)
	}, os.Interrupt, syscall.SIGTERM)

	return &signer
}

func (s *Signer) connect() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.disconnectTimer != nil {
		s.disconnectTimer.Stop()
		s.disconnectTimer = nil
	}

	if s.connected {
		return true
	}

	devPath := s.port.Path
	if devPath == "" {
		var err error
		devPath, err = tkeyclient.DetectSerialPort(false)
		if err != nil {
			switch {
			case errors.Is(err, tkeyclient.ErrNoDevice):
				notify("Could not find any TKey plugged in.")
			case errors.Is(err, tkeyclient.ErrManyDevices):
				notify("Cannot work with more than 1 TKey plugged in.")
			default:
				notify(fmt.Sprintf("TKey detection failed: %s\n", err))
			}
			le.Printf("Failed to detect port: %v\n", err)
			return false
		}
		le.Printf("Auto-detected serial port %s\n", devPath)
	}

	options := []func(*tkeyclient.TillitisKey){}

	if s.port.Speed != 0 {
		options = append(options, tkeyclient.WithSpeed(s.port.Speed))
	}

	if s.uss.ForceFullUSS {
		options = append(options, tkeyclient.WithFullUss())
	}

	le.Printf("Connecting to TKey on serial port %s\n", devPath)
	if err := s.tk.Connect(devPath, options...); err != nil {
		notify(fmt.Sprintf("Could not connect to a TKey on port %v.", devPath))
		le.Printf("Failed to connect: %v", err)
		return false
	}

	if s.isFirmwareMode() {
		le.Printf("TKey is in firmware mode.\n")

		udi, err := s.tk.GetUDI()
		if err != nil {
			le.Printf("Failed to get UDI: %v\n", err)
			s.closeNow()
			return false
		}

		if err := s.loadApp(ecdsaAppBinary, *udi); err != nil {
			le.Printf("Failed to load app: %v\n", err)
			s.closeNow()
			return false
		}
	}

	if !s.isWantedApp() {
		// Notifying because we're kinda stuck if we end up here
		notify("Please remove and plug in your TKey again\n— it might be running the wrong app.")
		le.Printf("No TKey on the serial port, or it's running wrong app (and is not in firmware mode)")
		s.closeNow()
		return false
	}

	s.connected = true
	return true
}

func (s *Signer) isFirmwareMode() bool {
	nameVer, err := s.tk.GetNameVersion()
	if err != nil {
		return false
	}
	// not caring about nameVer.Version
	return nameVer.Name0 == wantFWName0 &&
		nameVer.Name1 == wantFWName1
}

func (s *Signer) isWantedApp() bool {
	s.tk.SetReadTimeoutNoErr(deviceReadTimeoutSeconds)
	if err := s.ecdsa.identify(); err != nil {
		le.Printf("Identify ECDSA app: %s", err)
		return false
	}
	if s.ecdsa.curveID != 0 && s.ecdsa.curveID != s.ecdsa.spec.id {
		le.Printf("TKey is using a different curve. Unplug and reconnect it to select %s.", s.ecdsa.spec.name)
		return false
	}
	return true
}

// contextualUSS encodes the SSH purpose and curve before the optional raw USS.
func contextualUSS(spec curveSpec, userUSS []byte) []byte {
	curve := strings.ToLower(strings.ReplaceAll(spec.name, "-", ""))
	return append([]byte("tkey-ecdsa-ssh-agent:v1:"+curve+"\x00"), userUSS...)
}

func (s *Signer) loadApp(devApp []byte, udi tkeyclient.UDI) error {
	var secret []byte
	var err error

	if s.uss.EnterManually {
		secret, err = getSecret(udi.String(), s.uss.PinentryPath)
		if err != nil {
			notify(fmt.Sprintf("Could not show USS prompt: %s", errors.Unwrap(err)))
			return fmt.Errorf("failed to get USS: %w", err)
		}
	} else if s.uss.Path != "" {
		var err error
		secret, err = tkeyutil.ReadUSS(s.uss.Path)
		if err != nil {
			notify(fmt.Sprintf("Could not read USS file: %s", err))
			return fmt.Errorf("failed to read uss-file %s: %w", s.uss.Path, err)
		}
	}

	defer clear(secret)
	input := contextualUSS(s.ecdsa.spec, secret)
	defer clear(input)
	le.Printf("Loading signer app...\nSHA512: %s\n", AppDigest(devApp))
	if err := s.tk.LoadApp(devApp, input); err != nil {
		return fmt.Errorf("LoadApp: %w", err)
	}
	le.Printf("Signer app loaded.\n")

	return nil
}

func (s *Signer) printAuthorizedKey() error {
	pub := s.Public()
	if pub == nil {
		return errors.New("could not read TKey public key")
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return fmt.Errorf("encode SSH public key: %w", err)
	}
	if _, err := os.Stdout.Write(ssh.MarshalAuthorizedKey(sshPub)); err != nil {
		return fmt.Errorf("write SSH public key: %w", err)
	}
	return nil
}

func (s *Signer) disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected {
		return
	}

	if s.disconnectTimer != nil {
		s.disconnectTimer.Stop()
		s.disconnectTimer = nil
	}

	s.disconnectTimer = time.AfterFunc(idleDisconnect, func() {
		s.mu.Lock()
		defer s.mu.Unlock()

		s.closeNow()
		s.connected = false
		s.disconnectTimer = nil
		le.Printf("Disconnected from TKey\n")
	})
}

func (s *Signer) closeNow() {
	if err := s.tk.Close(); err != nil {
		le.Printf("Close failed: %s\n", err)
	}
}

// Public reads the public key from the signer app currently running on the TKey.
func (s *Signer) Public() *ecdsa.PublicKey {
	if !s.connect() {
		return nil
	}
	defer s.disconnect()

	key, err := s.ecdsa.publicKey()
	if err != nil {
		le.Printf("Read TKey public key: %v", err)
		s.resetConnection()
		return nil
	}
	return key
}

// sshRequestSigner binds crypto.Signer to the key checked for one SSH request.
type sshRequestSigner struct {
	signer *Signer
	key    *ecdsa.PublicKey
}

func (s sshRequestSigner) Public() crypto.PublicKey {
	return s.key
}

func (s sshRequestSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !s.signer.connect() {
		return nil, errors.New("connect failed")
	}
	defer s.signer.disconnect()

	signature, err := s.signer.ecdsa.sign(s.key, digest, opts)
	if err != nil {
		s.signer.resetConnection()
	}
	return signature, err
}

// resetConnection closes a failed exchange so the next operation reconnects.
func (s *Signer) resetConnection() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeNow()
	s.connected = false
}

func handleSignals(action func(), sig ...os.Signal) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sig...)
	go func() {
		for {
			<-ch
			action()
		}
	}()
}
