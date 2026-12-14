# Check for OS
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
	shasum = shasum -a 512
	BUILD_CGO_ENABLED ?= 1
else
	shasum = sha512sum
	BUILD_CGO_ENABLED ?= 0
endif

IMAGE=ghcr.io/tillitis/tkey-builder:5rc2

.PHONY: all
all: tkey-ecdsa-ssh-agent

.PHONY: windows
windows: tkey-ecdsa-ssh-agent.exe tkey-ecdsa-ssh-agent-tray.exe

DESTDIR=/
PREFIX=/usr/local
SYSTEMDDIR=/etc/systemd
UDEVDIR=/etc/udev
destbin=$(DESTDIR)/$(PREFIX)/bin
destman1=$(DESTDIR)/$(PREFIX)/share/man/man1
destunit=$(DESTDIR)/$(SYSTEMDDIR)/user
destrules=$(DESTDIR)/$(UDEVDIR)/rules.d
.PHONY: install
install:
	install -Dm755 tkey-ecdsa-ssh-agent $(destbin)/tkey-ecdsa-ssh-agent
	strip $(destbin)/tkey-ecdsa-ssh-agent
	install -Dm644 system/tkey-ecdsa-ssh-agent.1 $(destman1)/tkey-ecdsa-ssh-agent.1
	gzip -n9f $(destman1)/tkey-ecdsa-ssh-agent.1
	install -Dm644 system/tkey-ssh-agent.service.tmpl $(destunit)/tkey-ecdsa-ssh-agent.service
	sed -i -e "s,##BINDIR##,$(PREFIX)/bin," $(destunit)/tkey-ecdsa-ssh-agent.service
	install -Dm644 system/60-tkey.rules $(destrules)/60-tkey.rules
.PHONY: uninstall
uninstall:
	rm -f \
	$(destbin)/tkey-ssh-agent \
	$(destunit)/tkey-ecdsa-ssh-agent.service \
	$(destrules)/60-tkey.rules \
	$(destman1)/tkey-ecdsa-ssh-agent.1.gz
.PHONY: reload-rules
reload-rules:
	udevadm control --reload
	udevadm trigger

.PHONY: podman
podman:
	podman run --rm --mount type=bind,source=$(CURDIR),target=/src -w /src -it $(IMAGE) make -j

.PHONY: check-signer-hash
check-signer-hash:
	cd cmd/tkey-ecdsa-ssh-agent/device-app && $(shasum) -c signers.sha512

TKEY_SSH_AGENT_VERSION ?=
# .PHONY to let go-build handle deps and rebuilds
AGENT_OUTPUT = tkey-ecdsa-ssh-agent
.PHONY: tkey-ecdsa-ssh-agent
tkey-ecdsa-ssh-agent: check-signer-hash
	CGO_ENABLED=$(BUILD_CGO_ENABLED) go build -ldflags "-X main.version=$(TKEY_SSH_AGENT_VERSION) -X main.signerAppNoTouch=$(TKEY_SIGNER_APP_NO_TOUCH)" -trimpath -buildvcs=false -o $(AGENT_OUTPUT) ./cmd/tkey-ecdsa-ssh-agent

.PHONY: tkey-ecdsa-ssh-agent.exe
tkey-ecdsa-ssh-agent.exe:
	$(MAKE) -C gotools go-winres
	cd ./cmd/tkey-ecdsa-ssh-agent && ../../gotools/go-winres make --arch amd64
	$(MAKE) GOOS=windows GOARCH=amd64 AGENT_OUTPUT=tkey-ecdsa-ssh-agent.exe tkey-ecdsa-ssh-agent

# .PHONY to let go-build handle deps and rebuilds
.PHONY: tkey-ecdsa-ssh-agent-tray.exe
tkey-ecdsa-ssh-agent-tray.exe:
	$(MAKE) -C gotools go-winres
	cd ./cmd/tkey-ssh-agent-tray && ../../gotools/go-winres make --arch amd64
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-H windowsgui -X main.version=$(TKEY_SSH_AGENT_VERSION)" -trimpath -buildvcs=false -o $@ ./cmd/tkey-ssh-agent-tray

.PHONY: man
man: system/tkey-ecdsa-ssh-agent.1

system/tkey-ecdsa-ssh-agent.1: system/tkey-ecdsa-ssh-agent.scd
	scdoc < $^ > $@

.PHONY: clean
clean:
	rm -f \
	tkey-ecdsa-ssh-agent \
	tkey-ssh-agent \
	tkey-ecdsa-ssh-agent.exe tkey-ecdsa-ssh-agent-tray.exe \
	tkey-ssh-agent.exe cmd/tkey-ecdsa-ssh-agent/rsrc_windows_amd64.syso \
	tkey-ssh-agent-tray.exe cmd/tkey-ssh-agent-tray/rsrc_windows_amd64.syso

.PHONY: lint
lint:
	GOOS=linux   golangci-lint run
	GOOS=windows golangci-lint run
