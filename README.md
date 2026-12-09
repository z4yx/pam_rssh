# PAM-RSSH

[![Rust](https://github.com/z4yx/pam_rssh/actions/workflows/rust.yml/badge.svg)](https://github.com/z4yx/pam_rssh/actions/workflows/rust.yml)

This PAM module provides ssh-agent based authentication. The primary design goal is to avoid typing password when you `sudo` on remote servers. Instead, you can simply touch your hardware security key (e.g. Yubikey/Canokey) to fulfill user verification. The process is done by forwarding the remote authentication request to client-side ssh-agent as a signature request.

This project is developed in Rust language to minimize security flaws.

## Development Status

It's ready for production use, and has been tested on production servers for over a year. More tests and feedback are welcome.

Currently supported SSH public key types:
- RSA (with SHA256 digest)
- DSA
- ECDSA 256/384/521
- ECDSA-SK (FIDO2/U2F)
- ED25519
- ED25519-SK (FIDO2)
- ML-DSA-44 + ED25519 (`ssh-mldsa44-ed25519`, post-quantum, OpenSSH 10.6+; needs pam_rssh built against OpenSSL 3.5+)

## Build and Install

Prerequisites:

- OpenSSL (>=1.1.1) 
- libpam
- Rust (with Cargo)

Clone this repo with **a submodule**.

```
git clone --recurse-submodule https://github.com/z4yx/pam_rssh.git
cd pam_rssh
```

Then build it using Cargo.

```
cargo build --release
cp target/release/libpam_rssh.so <pam module path>
```

The `<pam module path>` is specific to certain Linux distributions.

| OS           | Destination                         |
| ------------ | ----------------------------------- |
| Arch Linux   | `/usr/lib/security/`                |
| Debian       | `/lib/x86_64-linux-gnu/security/`   |
| openSUSE     | `/lib/security/`                    |


## Build using Docker (for cross compilation)
Clone this repo with **a submodule**.

```
git clone --recurse-submodule https://github.com/z4yx/pam_rssh.git
cd pam_rssh
```

Then build it using Docker. It creates a x86_64 Linux binary (on any platform, tested on Apple Silicon macOS). The resulting library depends on Glibc version 2.34 or newer.

```
./build.sh
cp out/libpam_rssh.so <pam module path>
```


The `<pam module path>` is specific to certain Linux distributions.

| OS           | Destination                         |
| ------------ | ----------------------------------- |
| Arch Linux   | `/usr/lib/security/`                |
| Debian       | `/lib/x86_64-linux-gnu/security/`   |
| openSUSE     | `/lib/security/`                    |


## Build RPM package (Fedora / RHEL)

An RPM spec (`packaging/rpm/pam-rssh.spec`) and a helper script
(`packaging/rpm/build.sh`) are provided. The spec vendors all Cargo
dependencies so the build runs fully offline.

On a Fedora/RHEL host with `rpm-build` and the Rust toolchain installed:

```
sudo dnf install rpm-build cargo rustc openssl-devel pam-devel pkgconfig \
                 openssh-clients make gcc diffutils tar gzip
./packaging/rpm/build.sh
```

The resulting `.rpm` files are written to `./rpm-artifacts/`. The module is
installed to `/usr/lib64/security/libpam_rssh.so`. CI builds for Fedora
(42/43/44/45) are handled by `.github/workflows/rpm-release.yml`.


## Config

Add the following line to `/etc/pam.d/sudo` (place it before existing rules):

```
auth sufficient libpam_rssh.so
```

Then edit sudoers with `visudo` command. Add the following line: (It makes `sudo` keep the environment variable, so this module can communicate with ssh-agent)
```
Defaults        env_keep += "SSH_AUTH_SOCK"
```


Start a ssh-agent on your client, then add your keys with `ssh-add`. 

Try to ssh to your server with forwarded agent (-A option), and make a `sudo` there. 


## Security Notice

The default public key authorization file used by pam_rssh is `~/.ssh/authorized_keys`. Typically, this file is writable to users, meaning any program executed by the user can modify it. This enables malicious programs to exploit the file and gain root privileges via `sudo` without the user's knowledge.

To mitigate this risk, you may configure the `auth_key_file` to a file only writable by root. This prevents unauthorized modifications and enhances system security. For example:

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys
```

## Optional Arguments

The following arguments are supported:

- `loglevel=<off|error|warn|info|debug|trace>` Select the level of messages logged to syslog. Defaults to `warn`.
- `debug` Equivalent to `loglevel=debug`. 
- `ssh_agent_addr=<IP:port or UNIX domain address>` The address of ssh-agent. Defaults to the value of `SSH_AUTH_SOCK` environment variable, which is set by ssh automatically.
- `auth_key_file=<Path to authorized_keys>` Public keys allowed for user authentication. Defaults to `<home>/.ssh/authorized_keys`. `<home>` is read from system configuration, usually it expands to `/home/<username>`.
- `authorized_keys_command=<Path to command>` A command to generate the authorized_keys. It takes a single argument, the username of the user being authenticated. The standard output of this command will be parsed as authorized_keys. The `auth_key_file` will be ignored if you specify this argument.
- `authorized_keys_command_user=<Username>` The `authorized_keys_command` will be run as the user specified here. If this argument is omitted, the `authorized_keys_command` will be run as the user being authenticated.
- `cue` Enable device interaction prompt. When enabled, displays a message reminding the user to touch their device during authentication.
- `[cue_prompt=<message>]` Set custom prompt message for device interaction. Default: "Please touch the device". Use square brackets to include spaces in the message.
- `challenge=<random|pam_ssh_agent_auth>` What the ssh-agent is asked to sign. Defaults to `random`, 32 random bytes. `pam_ssh_agent_auth` sends the details of the request instead; see [Request Details for the Agent](#request-details-for-the-agent).
- `export_key[=<name>]` Export the public key that passed authentication to the PAM environment, under `<name>` or `PAM_RSSH_AUTH_KEY` if omitted. Disabled by default; see [Exported Authentication Key](#exported-authentication-key).

Arguments should be appended to the PAM rule. For example:

```
auth sufficient libpam_rssh.so debug authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys authorized_keys_command_user=nobody cue [cue_prompt=The prompt message here]
```

## Authorized Keys File Options

The key file (`auth_key_file` or the output of `authorized_keys_command`) uses
the OpenSSH `authorized_keys` format, so options may precede the key on the
same line. Unknown options are ignored as before; the following one changes
how a signature is verified:

- `no-touch-required` Accept a security-key signature whose FIDO user-presence
  bit is clear, i.e. a key created with `ssh-keygen -O no-touch-required` and
  signed without a touch. Applies to `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com` keys; other key types are unaffected.

  Without this option (the default, which matches OpenSSH's sshd) such a
  signature is rejected and an error mentioning the missing user presence is
  logged. This keeps the touch as the human-presence step of the authentication.

```
no-touch-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk= user@host
```

Only use this for keys that were intentionally created without touch
protection. Once the option is set, pam_rssh logs at debug level that user
presence is not enforced for that key. If the same key appears on several
lines, the first matching line decides. As with sshd, whoever can write the
key file decides this option, so keep the file only writable by root (see
the Security Notice above).

## Request Details for the Agent

By default the ssh-agent is asked to sign random bytes, so it can't tell what it is approving. With `challenge=pam_ssh_agent_auth`, it is asked to sign the details of the request instead, in the format used by [pam_ssh_agent_auth](https://github.com/jbeverly/pam_ssh_agent_auth):

- the user being authenticated (PAM_USER) and the user requesting it (PAM_RUSER, or the user running the program);
- the PAM service, such as `sudo`;
- the command line of the program, which for `sudo` is the command being run;
- the working directory, the hostname and the time;
- a random cookie, so that every request is different.

An agent which confirms each signature, such as one forwarded from a phone or another machine, can then show the user which command they are approving, and log it. Agents which already understand pam_ssh_agent_auth's requests understand these too, and any other agent signs them as usual.

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys challenge=pam_ssh_agent_auth
```

The command line is taken from the process's own arguments and the host name from `gethostname()`, so the request is filled in wherever the module builds, including macOS (which has no `/proc`). Requests longer than 64 KiB are refused rather than cut short. Unlike pam_ssh_agent_auth, empty arguments are kept, so the command the agent sees is the command being run.

## Exported Authentication Key

With `export_key`, the module publishes the public key that actually signed the
challenge into the PAM environment, in `authorized_keys` format (`<key-type>
<base64 blob>`, without options or comment). A PAM client can read it right
after `pam_authenticate()` with `pam_getenv()`, or via `pam_getenvlist()` the
way sshd and sudo collect the PAM environment for the session.

This lets a helper that edits a root-owned `authorized_keys` file verify that
the user is not removing the very key they just authenticated with:

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys export_key
```

```c
const char *used = pam_getenv(pamh, "PAM_RSSH_AUTH_KEY");
```

The option is off by default, so existing setups keep their environment
untouched. `export_key=<name>` picks a different variable name, with the same
variable substitution as other arguments:

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys export_key=RSSH_KEY_${user}
```

The variable is set only when authentication succeeds, and it always describes
the key whose signature was verified — not merely the first key the agent
offered. Since any PAM client can set environment variables, treat it as a hint
for the program that ran the PAM transaction itself, not as a trusted value in
an arbitrarily inherited environment.

## Use Variables in Arguments

Certain variables can be used in arguments. Supported formats are `$var`, `${var}` and `${var:default value}`. For example:

```
auth sufficient libpam_rssh.so auth_key_file=/data/${user}.keys
```

Variables are mapped to PAM items. Currently, the following variables are available:

- `service` - PAM_SERVICE. The service name (which identifies the PAM stack that will be used).
- `user` - PAM_USER. The username of the entity under whose identity service will be given.
- `tty` - PAM_TTY. The terminal name.
- `rhost` - PAM_RHOST. The requesting hostname.
- `ruser` - PAM_RUSER. The requesting entity.

For detailed descriptions of PAM items, read man page pam_get_item(3).
