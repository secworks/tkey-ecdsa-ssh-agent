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

Build and start the agent from this repository:

```sh
make
./tkey-ecdsa-ssh-agent --agent-path /tmp/tkey-ecdsa-agent.sock
```

The agent embeds a prebuilt binary of the `tkey-ecdsa-signer` device app.
The binary is included in the `tkey-ecdsa-ssh-agent` repository.
`make` verifies its SHA-512 and builds the host agent.

To update the embedded device app, build it separately using the
[tkey-ecdsa-signer build instructions](https://github.com/secworks/tkey-ecdsa-signer#build).
Replace `cmd/tkey-ecdsa-ssh-agent/device-app/tkey-ecdsa-signer.bin`,
update `signers.sha512` in the same directory, and rebuild the agent.
A change to the device app binary changes the derived SSH identity.

Connect the TKey in loader mode so the agent can load the device app.
Use `--port` to select a device explicitly.

The agent defaults to P-384
(`ecdsa-sha2-nistp384`). Use `--curve p256` for `ecdsa-sha2-nistp256` or
`--curve p521` for `ecdsa-sha2-nistp521`. The app uses one curve per
load. Unplug and reconnect the TKey before switching curves.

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
with the same curve option. The agent also supports
`--uss` and `--uss-file` for a User Supplied Secret (USS). The SSH
identity depends on the TKey, device app binary, USS, and curve.
The agent constructs a USS context to separate SSH identities from
other uses of the same device app. It includes the selected curve
so each curve also has its own context.

The USS context is `tkey-ecdsa-ssh-agent:v1:<curve>`, with `p256`,
`p384`, or `p521` as the curve name. The host hashes the context, a NUL
byte, and any user USS bytes with BLAKE2s before sending the digest
to the TKey. The context is public and applies even without a user USS.
The firmware uses the digest together with the device app measurement
and its device secret to derive the identity.

The agent can reuse a compatible signer app that is already running on the
selected curve. It reads the app's public key when SSH requests it and
verifies each signature against the key requested by the SSH client.
The USS prefix and user USS apply only at load time. Reconnect the TKey
before changing the USS or loading the app with this agent's prefix.

This changes identities derived by earlier versions. Register the new
SSH public key in `authorized_keys`.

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
