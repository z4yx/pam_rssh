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

To build for another architecture label than the host default, set
`RPM_TARGET`, which is passed to `rpmbuild --target`. For example, on
AlmaLinux 10's x86-64-v2 variant this produces an `x86_64_v2` package:

```
RPM_TARGET=x86_64_v2 ./packaging/rpm/build.sh
```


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


## Optional Arguments

The following arguments are supported:

- `loglevel=<off|error|warn|info|debug|trace>` Select the level of messages logged to syslog. Defaults to `warn`.
- `debug` Equivalent to `loglevel=debug`. 
- `ssh_agent_addr=<IP:port or UNIX domain address>` The address of ssh-agent, configured by the administrator and trusted as-is. If omitted, the value of `SSH_AUTH_SOCK` is used; that address must be an absolute Unix socket owned by the invoking user (see the Security Notice).
- `auth_key_file=<Path to authorized_keys>` Public keys allowed for user authentication. Defaults to `<home>/.ssh/authorized_keys`. `<home>` is read from system configuration, usually it expands to `/home/<username>`.
- `authorized_keys_command=<Path to command>` A command to generate the authorized_keys. It must be an absolute path to an executable owned by root and not writable by group or others. It takes a single argument, the username of the user being authenticated. The standard output of this command will be parsed as authorized_keys. The command is started with a cleared environment and a fixed `PATH`. The `auth_key_file` will be ignored if you specify this argument.
- `authorized_keys_command_user=<Username>` The `authorized_keys_command` will be run as the user specified here. If this argument is omitted, the `authorized_keys_command` will be run as the user being authenticated and a warning is logged; using a dedicated unprivileged user is recommended.
- `cue[=<error_msg|info_msg>]` Enable device interaction prompt. When enabled, displays a message reminding the user to touch their device during authentication. Without a value it defaults to `error_msg`. `error_msg` sends the prompt as `PAM_ERROR_MSG` (so clients without a terminal, such as `sudo` without a tty, write it to stderr instead of the command's stdout); `info_msg` sends it as `PAM_TEXT_INFO`. Note that some graphical PAM clients display `error_msg` messages as errors.
- `cue_prompt=<message>` Set custom prompt message for device interaction. Default: "Please touch the device". If the message contains spaces, enclose the whole argument in square brackets in the PAM rule, e.g. `[cue_prompt=The prompt message here]`.
- `challenge=<random|pam_ssh_agent_auth>` What the ssh-agent is asked to sign. Defaults to `random`, 32 random bytes. `pam_ssh_agent_auth` sends the details of the request instead; see [Request Details for the Agent](#request-details-for-the-agent).

Arguments should be appended to the PAM rule. For example:

```
auth sufficient libpam_rssh.so debug authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys authorized_keys_command_user=nobody cue [cue_prompt=The prompt message here]
```

## Security Notice

The default public key authorization file used by pam_rssh is `~/.ssh/authorized_keys`. Typically, this file is writable to users, meaning any program executed by the user can modify it. This enables malicious programs to exploit the file and gain root privileges via `sudo` without the user's knowledge.

To mitigate this risk, you may configure the `auth_key_file` to a file only writable by root. This prevents unauthorized modifications and enhances system security. For example:

```
auth sufficient libpam_rssh.so auth_key_file=/etc/authorized_keys/${user}.keys
```

When `authorized_keys_command` is used, the command must be an absolute path to an executable owned by root and not writable by group or other users. The invoking user's environment is not passed to the command. If `authorized_keys_command_user` is omitted, the command still runs as the user being authenticated (a warning is logged); configure a dedicated unprivileged user such as `nobody`.

`SSH_AUTH_SOCK` is only accepted when it is an absolute Unix socket owned by the invoking user. pam_rssh switches its filesystem credential (fsuid on Linux, effective uid elsewhere) to that user for the connection. TCP addresses are only accepted from the administrator-configured `ssh_agent_addr`.

## Authorized Keys File Options

The key file (`auth_key_file` or the output of `authorized_keys_command`) uses
the OpenSSH `authorized_keys` format, so options may precede the key on the
same line. Option names are matched case-insensitively. The following options
change how a signature is verified:

- `no-touch-required` Accept a security-key signature whose FIDO user-presence
  bit is clear, i.e. a key created with `ssh-keygen -O no-touch-required` and
  signed without a touch. Applies to `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com` keys; other key types are unaffected.

  Without this option (the default, which matches OpenSSH's sshd) such a
  signature is rejected and an error mentioning the missing user presence is
  logged. This keeps the touch as the human-presence step of the authentication.

  Only use `no-touch-required` for keys that were intentionally created without
  touch protection. Once this option is set, pam_rssh logs at debug level that
  user presence is not enforced for that key. If the same key appears on
  several lines, the first matching line decides. As with sshd, whoever can
  write the key file decides these options, so keep the file only writable by
  root (see the Security Notice above).

- `verify-required` Require the FIDO user-verification bit (for example, a PIN
  or biometric check) in security-key signatures. This applies to
  `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys;
  other key types are unaffected. It can be combined with
  `no-touch-required`.

```
# allow signing without a touch
no-touch-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk= user@host
# require user verification, but allow signing without a touch
verify-required,no-touch-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk= user@host
```

The following options only control sshd session features and are recognized
but ignored for pam_rssh authentication: `no-pty`, `pty`,
`no-port-forwarding`, `port-forwarding`, `no-agent-forwarding`,
`agent-forwarding`, `no-X11-forwarding`, `X11-forwarding`, `no-user-rc`,
`user-rc`, `permitopen`, `permitlisten`, `tunnel` and `environment`.

Any other option causes the whole line to be skipped with a warning. This
includes `command`, `restrict`, `from`, `expiry-time`, `cert-authority`,
`principals` and any unknown option. A clearly malformed option (a flag with a
value, or a value-taking option without a value) also causes the line to be
skipped. The intent is to avoid turning a key that sshd confines into an
unrestricted `sudo` credential. Empty comma-separated items are tolerated.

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
