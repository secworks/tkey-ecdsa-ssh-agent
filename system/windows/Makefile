
.PHONY: msi
msi:
	@[ -n "$$SEMVER" ] || { printf "Run like: make SEMVER=0.0.6 msi\n"; false; }
	podman run --rm -it --mount type=bind,source=$$(pwd),target=/build -w /build \
	  ghcr.io/tillitis/msi-builder:1 \
	  build-msi.sh "$$SEMVER" tkey-ssh-agent.wxs
	ls -l *.msi

.PHONY: exes
exes:
	make -C ../../ windows
	cp -af ../../tkey-ecdsa-ssh-agent.exe ../../tkey-ecdsa-ssh-agent-tray.exe .

.PHONY: build-msi-builder
build-msi-builder:
	podman build -f Dockerfile -t msi-builder

.PHONY: clean
clean:
	rm -f tkey-ecdsa-ssh-agent.exe tkey-ecdsa-ssh-agent-tray.exe \
	  tkey-ecdsa-ssh-agent-*.msi tkey-ecdsa-ssh-agent-*.wixpdb tkey-ssh-agent.wixobj
