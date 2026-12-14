# TKey ECDSA SSH Agent

`tkey-ecdsa-ssh-agent` is an OpenSSH-compatible agent for the Tillitis
TKey USB security token. It loads the
[tkey-ecdsa-signer](https://github.com/secworks/tkey-ecdsa-signer)
device app. The private key stays on the TKey, and signing requires a
physical touch.

This project is a fork of
[Tillitis tkey-ssh-agent](https://github.com/tillitis/tkey-ssh-agent).
The modifications in this fork were made by Joachim Strömbergson at
Assured.

## Build and start

Build the device app using the instructions in the
[tkey-ecdsa-signer README](https://github.com/secworks/tkey-ecdsa-signer#build).
Then build and start the agent from this repository:

```sh
go build -o ./tkey-ecdsa-ssh-agent ./cmd/tkey-ssh-agent

./tkey-ecdsa-ssh-agent \
  --ecdsa-app ../tkey-ecdsa-signer/build/tkey-ecdsa-signer.bin \
  --agent-path /tmp/tkey-ecdsa-agent.sock
```

The example assumes the signer and agent are checked out in sibling
directories. Connect the TKey in loader mode so the agent can load the
device app. The agent detects the serial port automatically. Use
`--port` to select a device explicitly.

With `--ecdsa-app`, the agent defaults to P-384
(`ecdsa-sha2-nistp384`). Use `--curve p256` for `ecdsa-sha2-nistp256` or
`--curve p521` for `ecdsa-sha2-nistp521`. The app uses one curve per
load. Unplug and reconnect the TKey before switching curves.

The agent retains Tillitis's embedded Ed25519 mode when started
without `--ecdsa-app`. See the [upstream README](https://github.com/tillitis/tkey-ssh-agent#readme)
for the inherited packaging and platform integration.

## Test with OpenSSH

With the agent running, use a second terminal:

```sh
export SSH_AUTH_SOCK=/tmp/tkey-ecdsa-agent.sock
ssh-add -L > tkey-ecdsa.pub
ssh-keygen -lf tkey-ecdsa.pub
ssh-add -T tkey-ecdsa.pub
```

Touch the TKey when it flashes green. `ssh-add -T` uses the agent to
sign a test message and verifies the signature.

To test a local login, add the public key from `tkey-ecdsa.pub` to the
test account's `~/.ssh/authorized_keys` and make sure a local SSH server
is listening. For a server on the default port, run:

```sh
ssh -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes \
  -i ./tkey-ecdsa.pub localhost true
```

To print the public key without starting the agent, use `--show-pubkey`
with the same `--ecdsa-app` and curve options. The agent also supports
`--uss` and `--uss-file` for a User Supplied Secret (USS). The SSH
identity depends on the TKey, device app binary, USS, and curve.
Changing any of them can require updating `authorized_keys`.

## Hardware verification

- P-256, P-384, and P-521 passed `ssh-add -T` and a local OpenSSH
  login using a physical TKey.
- After a touch timeout with P-256, the next signing request
  succeeded with the same key without restarting the agent
  or unplugging the TKey.
- With P-384 and `--uss-file`, reloading the same USS reproduced
  the same public key, a different USS produced a different key,
  and `ssh-add -T` verified a signature with the original USS.
- Interactive `--uss` is supported but has yet to be tested
  on hardware.

## License and attribution

This fork is licensed under BSD-2-Clause. The original code is
copyright Tillitis AB. Joachim Strömbergson at Assured made the
modifications for this fork. See [LICENSE](LICENSE) for the full
license and [REUSE.toml](REUSE.toml) for SPDX metadata.
