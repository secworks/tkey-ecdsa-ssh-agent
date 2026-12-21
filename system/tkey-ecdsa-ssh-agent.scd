tkey-ecdsa-ssh-agent(1)

# NAME

tkey-ecdsa-ssh-agent – An SSH agent backed by Tillitis TKey

# SYNOPSIS

*tkey-ecdsa-ssh-agent* -h | --help

*tkey-ecdsa-ssh-agent* --version

*tkey-ecdsa-ssh-agent* -p | --show-pubkey

*tkey-ecdsa-ssh-agent* -L | --list-ports

*tkey-ecdsa-ssh-agent* [-a | --agent-path path] [--curve p256|p384|p521] [--force-full-uss] [-p | --show-pubkey] [--pinentry command] [--port path] [--speed bit_speed] [--uss] [--uss-file path]

# DESCRIPTION

*tkey-ecdsa-ssh-agent* is an OpenSSH-compatible agent for the Tillitis
TKey. It loads its embedded ECDSA device app. Use *--curve* to select
p256, p384 (the default), or p521.

It works as an OpenSSH-compatible agent for all SSH programs,
supporting a necessary subset of the OpenSSH agent protocol. You can
use it to login to other systems or to sign Git commits, for example.
Your ephemeral private key never leaves the TKey.

The act of uploading the signer app, with an optional User Supplied
Secret, creates a new unique, stable but ephemeral identity for that
specific combination of TKey, signer app binary, curve, and USS.

The options are as follows:

*-L | --list-ports*

	List possible serial ports to use with *--port* and exit.

*-a | --agent-path path*

	Bind the agent to the UNIX-domain socket at path.

*--curve p256|p384|p521*

	Select the ECDSA curve. The default is p384.

*--force-full-uss*

	Use all 32 bytes of the USS digest on Bellatrix and earlier
	instead of the compatibility format containing the last 31 bytes
	followed by zero. Castor and later already use all 32 bytes.

	Only usable with *--uss* or *--uss-file*.

*--help*

	Output help text and exit.

*-p | --show-pubkey*

	Print the ECDSA public key in OpenSSH format and exit.

*--pinentry command*

	Specify pinentry command for use by --uss. The default is found by
	looking in your *gpg-agent.conf* for pinentry-program. If this is not
	found, the *pinentry(1)* command is used.

*--port path*

	Set serial port device path. If this is not set, auto-detection will
	be attempted.

*--remind-delay seconds*

	Delay in seconds before sending a notification reminding the
	user to touch the TKey to confirm SSH login. Default is 4
	seconds.

*--speed bit_speed*

	Set serial port speed in bits per second. Default is 62500 b/s.

*--uss*

	Prompt for a User Supplied Secret (USS) and append it to the USS
	context before hashing.

*--uss-file path*

	Read the user USS from a file, or use '-' to read from stdin.
	The file bytes are appended to the USS context as read, including
	any trailing newline.

*--version*

	Output version information.

## User Supplied Secret

The USS context is *tkey-ecdsa-ssh-agent:v1:<curve>*, with p256, p384,
or p521 as the curve name. The host hashes the context, a NUL byte,
and any user USS bytes with BLAKE2s. It sends the digest to the TKey
when loading the device app. The context applies even without a user USS.
The firmware uses the digest, the app measurement, and the device
secret to derive the identity.

## systemd-based systems

With the source code we provide a systemd unit file that can be used
to automatically start the tkey-ecdsa-ssh-agent when a user logs in. If this
unit file is installed (for instance with a package for your operating
system) you can run the following (as your own user) to start the
agent right now and enable it for future logins:

```
$ systemctl --user enable --now tkey-ecdsa-ssh-agent
```

# ENVIRONMENT

To make *ssh(1)*, *ssh-add(1)* and other tools use *tkey-ecdsa-ssh-agent*
you must set the *SSH_AUTH_SOCK* environment variable for them, so
they can find and communicate with the SSH agent. For your current
shell this can be done like this (bash/zsh):

```
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/tkey-ecdsa-ssh-agent/sock"
```

This line can also be added to the startup file for your shell, e.g.
in .bashrc. This would make all tools that honour SSH_AUTH_SOCK use
tkey-ecdsa-ssh-agent.

With SSH_AUTH_SOCK correctly set you can see the current SSH ECDSA
public key by running:

```
$ ssh-add -L
```

# FILES

*tkey-ecdsa-ssh-agent* does not have a configuration file.

You might, however, want to configure ssh(1) to use a specific SSH agent
("IdentityAgent") depending on the host you want to access. Add the
following to ~/.ssh/config to make it use tkey-ecdsa-ssh-agent when connecting
to "example.com":

```
Host example.com
  IdentityAgent ${XDG_RUNTIME_DIR}/tkey-ecdsa-ssh-agent/sock
```

Or use tkey-ecdsa-ssh-agent for all hosts except "example.com":

```
Host example.com
  IdentityAgent $SSH_AUTH_SOCK

Host *
  IdentityAgent ${XDG_RUNTIME_DIR}/tkey-ecdsa-ssh-agent/sock
```

# EXAMPLES

Running manually against a TKey with automatic port detection and
interactively ask for the User Supplied Secret:

```
$ tkey-ecdsa-ssh-agent -a ./agent.sock --uss
```

Running manually against qemu (look when qemu is starting what device it
uses) and interactively ask for the User Supplied Secret:

```
$ tkey-ecdsa-ssh-agent -a ./agent.sock --port /dev/pts/1 --uss
```

Ask the agent about the TKey public key:

```
$ SSH_AUTH_SOCK=./agent.sock ssh-add -L
```

Login to localhost using the agent (copy the public key to
*~/.ssh/authorized_key* first):

```
$ SSH_AUTH_SOCK=./agent.sock ssh -F /dev/null localhost
```

# SEE ALSO

*ssh(1)* *ssh-add(1)* *ssh-agent(1)*

# STANDARDS

*tkey-ecdsa-ssh-agent* attempts to follow a subset of the OpenSSH Agent
protocol. It doesn't do anything on calls to add/remove keys, or to
lock/unlock it with a passphrase.

# AUTHORS

Tillitis AB, https://tillitis.se/

# CAVEATS

The *tkey-ecdsa-ssh-agent* only connects to the TKey when an SSH agent
operation is requested (e.g. when you attempt to log in somewhere or
request the public key) and disconnects soon afterwards. The first
operation requires firmware loader mode. Unplug and reconnect the TKey
if an app is already running. The agent loads its embedded app and pins
its public key for the life of the agent process.

On reconnect, the agent compares the public key with the pinned key
and rejects a mismatch. It verifies every signature against the pinned
key before returning it.

With *--uss*, the agent prompts for the user USS when it needs to load
the device app.
