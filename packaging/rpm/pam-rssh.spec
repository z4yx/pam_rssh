# RPM spec for pam-rssh
#
# The build is fully offline: the source tarball (Source0) must already
# contain the vendored Cargo dependencies. The `packaging/rpm/build.sh`
# script (and .github/workflows/rpm-release.yml) takes care of that.

Name:           pam-rssh
Version:        1.3.0
Release:        1%{?dist}
Summary:        PAM module for SSH-agent based authentication

License:        MIT
URL:            https://github.com/z4yx/pam_rssh
Source0:        %{name}-%{version}.tar.gz

# rustc-generated DWARF cannot be processed by find-debuginfo, which leads to
# an empty debugsourcefiles.list ("Empty %files file" error) during rpmbuild.
# Disable the automatic -debuginfo/-debugsource subpackages.
%global debug_package %{nil}

# --- Rust toolchain ---
BuildRequires:  cargo
BuildRequires:  rustc
# --- Native build tools ---
BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pkgconfig
BuildRequires:  diffutils
# --- Native library headers (needed by openssl-sys / pam-bindings) ---
BuildRequires:  openssl-devel
BuildRequires:  pam-devel
# --- libclang (needed by libsyslog-sys to generate FFI bindings via bindgen) ---
BuildRequires:  clang-devel
# --- Needed by the test-suite (ssh-keygen / ssh-agent / ssh-add) ---
BuildRequires:  openssh-clients

# --- Runtime dependencies ---
Requires:       pam
Requires:       openssl-libs

%description
This PAM module provides ssh-agent based authentication. It allows
authentication using SSH keys forwarded through ssh-agent instead of
typing passwords. This is particularly useful for remote sudo access
with hardware security keys like Yubikey or Canokey.

Supported SSH key types:
- RSA (with SHA256 digest)
- DSA
- ECDSA 256/384/521
- ECDSA-SK (FIDO2/U2F)
- ED25519
- ED25519-SK (FIDO2)
- ML-DSA-44 + ED25519 (ssh-mldsa44-ed25519, if built against OpenSSL 3.5+)

%prep
%autosetup -n pam-rssh-%{version}

%build
# Dependencies are vendored into the source tarball, so the build runs
# fully offline (no access to crates.io required).
cargo build --release --offline

%install
install -D -m 0755 target/release/libpam_rssh.so \
    %{buildroot}%{_libdir}/security/libpam_rssh.so

%check
# The unit tests need an ssh-agent loaded with one key of each supported type.
# Everything happens in a throwaway directory: the build must neither use nor
# modify the build user's ~/.ssh, and a failing test must not leave an agent or
# the keys behind.
set -e
workdir=$(mktemp -d)
export SSH_AUTH_SOCK="$workdir/agent.sock"
cleanup() {
    ssh-agent -k >/dev/null 2>&1 || true
    rm -rf "$workdir" || true
}
trap cleanup EXIT

ssh-keygen -q -N "" -t ecdsa -b 521 -f "$workdir/id_ecdsa521"
ssh-keygen -q -N "" -t ecdsa -b 384 -f "$workdir/id_ecdsa384"
ssh-keygen -q -N "" -t ecdsa -b 256 -f "$workdir/id_ecdsa256"
ssh-keygen -q -N "" -t ed25519 -f "$workdir/id_ed25519"
ssh-keygen -q -N "" -t rsa -b 3072 -f "$workdir/id_rsa"

eval "$(ssh-agent -a "$SSH_AUTH_SOCK")"
ssh-add "$workdir/id_ecdsa521"
ssh-add "$workdir/id_ecdsa384"
ssh-add "$workdir/id_ecdsa256"
ssh-add "$workdir/id_ed25519"
ssh-add "$workdir/id_rsa"
cargo test --release --offline

%files
%{_libdir}/security/libpam_rssh.so
%doc README.md
%license LICENSE

%changelog
* Sat Jan 02 2027 Yuxiang Zhang <z4yx@users.noreply.github.com> - 1.3.0-1
- Harden authorized_keys_command environment, command path and credentials
- Harden SSH_AUTH_SOCK ownership checks and credential switching
- Apply an authorized_keys option whitelist and implement verify-required
- Add cue[=error_msg|info_msg] to select the PAM message style (#37)

* Sun Dec 27 2026 Yuxiang Zhang <z4yx@users.noreply.github.com> - 1.2.4-1
- Add support for ssh-mldsa44-ed25519 keys (OpenSSL 3.5+ needed) (#44, #45)
- Allow setting the rpmbuild target with RPM_TARGET (#46)
- Log the touch cue being sent and why it failed (#37)

* Thu Dec 03 2026 Yuxiang Zhang <z4yx@users.noreply.github.com> - 1.2.3-2
- Run the test suite in a throwaway directory instead of the build user's home (#43)

* Sun Nov 22 2026 Yuxiang Zhang <z4yx@users.noreply.github.com> - 1.2.3-1
- Reject security-key signatures without the FIDO user-presence flag (#38, #39)
- Add the no-touch-required authorized_keys option (#38, #39)
- Add challenge=pam_ssh_agent_auth to sign the request details (#40)
- Read the command line and host name without /proc, for macOS
- Log to LOG_USER on macOS, where LOG_AUTH does not exist (#41)

* Thu Aug 27 2026 Yuxiang Zhang <z4yx@users.noreply.github.com> - 1.2.2-1
- Replace syslog crate with libsyslog (native system syslog)
- Add RPM packages for more distributions (Fedora, RHEL-compatible Rocky Linux)

* Wed Aug 26 2026 Yuxiang Zhang <z4yx@users.noreply.github.com> - 1.2.0-1
- Initial RPM package
