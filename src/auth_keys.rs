use base64::{engine::general_purpose, Engine as _};
use log::*;
use pwd::Passwd;
use ssh_agent::proto::from_bytes;
use ssh_agent::proto::public_key::PublicKey;

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::error::RsshErr;

type ErrType = Box<dyn std::error::Error>;

/// One entry of an `authorized_keys` file: the public key together with the
/// options that precede it on the same line.
#[derive(Debug, Clone)]
pub struct AuthorizedKey {
    pub pubkey: PublicKey,
    /// The entry carries the OpenSSH `no-touch-required` option, meaning a
    /// security-key (FIDO2/U2F) signature may be accepted even when its
    /// user-presence bit is clear, i.e. the key was created with
    /// `ssh-keygen -O no-touch-required` and signed without a touch.
    pub no_touch_required: bool,
    /// The entry carries the OpenSSH `verify-required` option, meaning a
    /// security-key signature must have its user-verification bit set, e.g.
    /// after entering a PIN.
    pub verify_required: bool,
}

impl AuthorizedKey {
    /// Whether the signature of this key must carry the FIDO user-presence
    /// bit. This mirrors sshd, which requires it unless the matching
    /// `authorized_keys` entry says `no-touch-required`.
    pub fn requires_user_presence(&self) -> bool {
        !self.no_touch_required
    }

    /// Whether the signature of this key must carry the FIDO
    /// user-verification bit.
    pub fn requires_user_verification(&self) -> bool {
        self.verify_required
    }
}

fn parse_pubkey_fields(line: &str) -> Result<PublicKey, ErrType> {
    let mut fields = line.split_whitespace();
    if let Some(algo) = fields.next() {
        if let Some(b64key) = fields.next() {
            let b64trimmed = b64key.trim_end();
            debug!("parse_pubkey_fields: {} {}", algo, b64trimmed);
            let key = general_purpose::STANDARD
                .decode(b64trimmed)
                .map_err(|_| RsshErr::ParsePubkeyErr)
                .and_then(|blob| from_bytes(&blob).map_err(|_| RsshErr::ParsePubkeyErr))?;
            return Ok(key);
        }
    }
    warn!("At least two fields are required: `{}`", line);
    return Err(RsshErr::ParsePubkeyErr.into_ptr());
}

// Based on sshkey_advance_past_options() in https://github.com/openssh/openssh-portable/blob/master/authfile.c
// Returns the options part of the line and the rest that starts with the key.
fn split_options(line: &str) -> Result<(&str, &str), ErrType> {
    let mut it = line.char_indices();
    let mut quote = false;
    while let Some((idx, ch)) = it.next() {
        if (ch == ' ' || ch == '\t') && !quote {
            return Ok((&line[..idx], &line[idx + ch.len_utf8()..]));
        }
        if ch == '\\' {
            // skip one character after escape symbol
            it.next();
        } else if ch == '"' {
            quote = !quote;
        }
    }
    if quote {
        Err(RsshErr::ParsePubkeyErr.into_ptr())
    } else {
        Ok((line, ""))
    }
}

// Split the comma separated options of an authorized_keys entry, honoring
// quotes and backslash escapes the same way sshd's opt_dequote() does. Values
// are kept with their `name=value` form; only names are interpreted here.
fn parse_key_options(options: &str) -> Result<Vec<String>, ErrType> {
    let mut tokens: Vec<String> = vec![];
    let mut current = String::new();
    let mut quote = false;
    let mut it = options.chars();
    while let Some(ch) = it.next() {
        match ch {
            '\\' => match it.next() {
                Some(escaped) => current.push(escaped),
                None => return Err(RsshErr::ParsePubkeyErr.into_ptr()),
            },
            '"' => quote = !quote,
            ',' if !quote => tokens.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    if quote {
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    tokens.push(current);
    Ok(tokens)
}

/// Options that only control sshd session features. They do not change which
/// key authenticates or when the key is valid, so pam_rssh accepts and
/// otherwise ignores them.
const IGNORED_FLAG_OPTIONS: &[&str] = &[
    "no-pty",
    "pty",
    "no-port-forwarding",
    "port-forwarding",
    "no-agent-forwarding",
    "agent-forwarding",
    "no-x11-forwarding",
    "x11-forwarding",
    "no-user-rc",
    "user-rc",
];

const IGNORED_VALUE_OPTIONS: &[&str] = &["permitopen", "permitlisten", "tunnel", "environment"];

/// Options that would confine or change what the key may authenticate for.
/// Accepting such a key as an unrestricted sudo credential would be unsafe.
const REJECTED_OPTIONS: &[&str] = &[
    "command",
    "restrict",
    "from",
    "expiry-time",
    "cert-authority",
    "principals",
];

fn parse_line(line: &str) -> Result<AuthorizedKey, ErrType> {
    let (options, rest) = split_options(line)?;
    // A line without options starts with the key type itself.
    if let Ok(pubkey) = parse_pubkey_fields(line) {
        return Ok(AuthorizedKey {
            pubkey,
            no_touch_required: false,
            verify_required: false,
        });
    }
    if rest.trim_start().is_empty() {
        // Options without a key, or a malformed line: skip it.
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    let pubkey = parse_pubkey_fields(rest.trim_start())?;
    let options = parse_key_options(options)?;
    let mut no_touch_required = false;
    let mut verify_required = false;

    for option in options {
        let option = option.trim();
        if option.is_empty() {
            // Be tolerant of stray commas, matching the historical parser.
            continue;
        }
        let mut fields = option.splitn(2, '=');
        let raw_name = fields.next().unwrap_or("").trim();
        let value = fields.next();
        let name = raw_name.to_ascii_lowercase();

        match name.as_str() {
            "no-touch-required" => {
                if value.is_some() {
                    return Err(RsshErr::AuthorizedKeyOptionErr(format!(
                        "`{}` does not take a value",
                        raw_name
                    ))
                    .into_ptr());
                }
                no_touch_required = true;
            }
            "verify-required" => {
                if value.is_some() {
                    return Err(RsshErr::AuthorizedKeyOptionErr(format!(
                        "`{}` does not take a value",
                        raw_name
                    ))
                    .into_ptr());
                }
                verify_required = true;
            }
            name if IGNORED_VALUE_OPTIONS.contains(&name) => {
                if value.map(|v| v.is_empty()).unwrap_or(true) {
                    return Err(RsshErr::AuthorizedKeyOptionErr(format!(
                        "`{}` requires a value",
                        raw_name
                    ))
                    .into_ptr());
                }
            }
            name if IGNORED_FLAG_OPTIONS.contains(&name) => {
                if value.is_some() {
                    return Err(RsshErr::AuthorizedKeyOptionErr(format!(
                        "`{}` does not take a value",
                        raw_name
                    ))
                    .into_ptr());
                }
            }
            name if REJECTED_OPTIONS.contains(&name) => {
                return Err(RsshErr::AuthorizedKeyOptionErr(format!(
                    "`{}` is not allowed here",
                    raw_name
                ))
                .into_ptr());
            }
            _ => {
                return Err(RsshErr::AuthorizedKeyOptionErr(format!(
                    "unknown option `{}`",
                    raw_name
                ))
                .into_ptr());
            }
        }
    }

    Ok(AuthorizedKey {
        pubkey,
        no_touch_required,
        verify_required,
    })
}

pub fn parse_content_of_authorized_keys(content: &String) -> Result<Vec<AuthorizedKey>, ErrType> {
    let mut res: Vec<AuthorizedKey> = vec![];
    for line in content.lines() {
        let trimed = line.trim_start();
        if trimed.is_empty() || trimed.starts_with("#") {
            continue;
        }
        match parse_line(trimed) {
            Ok(entry) => res.push(entry),
            Err(e) => {
                if e.downcast_ref::<RsshErr>()
                    .map(|e| matches!(e, RsshErr::AuthorizedKeyOptionErr(_)))
                    .unwrap_or(false)
                {
                    warn!("Skipping authorized_keys line: {}", e);
                } else {
                    debug!("Failed to parse authorized_keys line: {}", e.as_ref());
                }
            }
        }
    }
    Ok(res)
}

pub fn parse_authorized_keys(filename: &str) -> Result<Vec<AuthorizedKey>, ErrType> {
    let content =
        fs::read_to_string(filename).map_err(|_| RsshErr::FileReadErr(filename.to_string()))?;
    parse_content_of_authorized_keys(&content)
}

/// Home directory of `username` from the user database, or `/home/<username>` when the user
/// cannot be looked up.
fn home_dir(username: &str) -> String {
    Passwd::from_name(username)
        .ok()
        .flatten()
        .map(|passwd| {
            debug!("Got home dir of user {}: {}", username, passwd.dir);
            passwd.dir
        })
        .unwrap_or_else(|| format!("/home/{}", username))
}

/// Reads `<home>/.ssh/authorized_keys`.
///
/// Kept separate from `parse_user_authorized_keys` so tests can point it at a temporary
/// directory instead of the home directory of the user running the tests.
pub fn parse_authorized_keys_in_home(home: &str) -> Result<Vec<AuthorizedKey>, ErrType> {
    debug!("Searching for authorized_keys in {}", home);
    let path: PathBuf = [home, ".ssh", "authorized_keys"].iter().collect();
    parse_authorized_keys(path.to_str().ok_or(RsshErr::GetHomeErr)?)
}

pub fn parse_user_authorized_keys(username: &str) -> Result<Vec<AuthorizedKey>, ErrType> {
    parse_authorized_keys_in_home(&home_dir(username))
}

/// The PATH given to `authorized_keys_command`; the invoking user's PATH is
/// never inherited.
const FIXED_COMMAND_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Validates the configured command before it is started. The command and
/// every directory leading to it must be root-owned and not writable by a
/// group or other users, so an unprivileged caller cannot replace it between
/// the check and the exec.
fn validate_authorized_keys_command(path: &str) -> Result<PathBuf, ErrType> {
    // On normal systems this is uid 0. Comparing against the owner of `/`
    // rather than a hard-coded 0 keeps the check meaningful inside user
    // namespaces, where the superuser may be mapped to another uid.
    let root_uid = fs::metadata("/").map(|meta| meta.uid()).unwrap_or(0);
    let requested = Path::new(path);
    if !requested.is_absolute() {
        return Err(RsshErr::CmdPathErr(path.to_string()).into_ptr());
    }
    let canonical = fs::canonicalize(requested)
        .map_err(|_| RsshErr::CmdPathErr(path.to_string()).into_ptr())?;
    let meta = fs::metadata(&canonical)
        .map_err(|_| RsshErr::CmdPathErr(canonical.display().to_string()).into_ptr())?;
    if !meta.is_file() {
        return Err(RsshErr::CmdUntrustedErr(format!(
            "`{}` is not a regular file",
            canonical.display()
        ))
        .into_ptr());
    }
    if meta.uid() != root_uid {
        return Err(RsshErr::CmdUntrustedErr(format!(
            "`{}` is not owned by root",
            canonical.display()
        ))
        .into_ptr());
    }
    if meta.mode() & 0o022 != 0 {
        return Err(RsshErr::CmdUntrustedErr(format!(
            "`{}` is group- or world-writable",
            canonical.display()
        ))
        .into_ptr());
    }
    if meta.mode() & 0o111 == 0 {
        return Err(RsshErr::CmdUntrustedErr(format!(
            "`{}` is not executable",
            canonical.display()
        ))
        .into_ptr());
    }
    for dir in canonical.ancestors().skip(1) {
        let dir_meta = fs::metadata(dir).map_err(|_| {
            RsshErr::CmdUntrustedErr(format!("cannot inspect `{}`", dir.display())).into_ptr()
        })?;
        if !dir_meta.is_dir() {
            return Err(RsshErr::CmdUntrustedErr(format!(
                "`{}` is not a directory",
                dir.display()
            ))
            .into_ptr());
        }
        if dir_meta.uid() != root_uid {
            return Err(RsshErr::CmdUntrustedErr(format!(
                "directory `{}` is not owned by root",
                dir.display()
            ))
            .into_ptr());
        }
        if dir_meta.mode() & 0o022 != 0 {
            return Err(RsshErr::CmdUntrustedErr(format!(
                "directory `{}` is group- or world-writable",
                dir.display()
            ))
            .into_ptr());
        }
    }
    Ok(canonical)
}

#[cfg(not(target_os = "macos"))]
fn supplementary_groups(passwd: &Passwd) -> Result<Vec<libc::gid_t>, ErrType> {
    let cname = CString::new(passwd.name.as_str()).map_err(|_| {
        RsshErr::CredentialErr(format!("invalid user name `{}`", passwd.name)).into_ptr()
    })?;
    let base_gid = passwd.gid as libc::gid_t;
    let mut ngroups: libc::c_int = 16;
    loop {
        let mut groups = vec![0 as libc::gid_t; ngroups as usize];
        let mut count = ngroups;
        let ret = unsafe {
            libc::getgrouplist(cname.as_ptr(), base_gid, groups.as_mut_ptr(), &mut count)
        };
        if ret >= 0 {
            let count = count.max(0) as usize;
            groups.truncate(count);
            if !groups.contains(&base_gid) {
                groups.push(base_gid);
            }
            return Ok(groups);
        }
        if count <= ngroups || count > 65536 {
            return Err(RsshErr::CredentialErr(format!(
                "cannot determine groups for `{}`",
                passwd.name
            ))
            .into_ptr());
        }
        ngroups = count;
    }
}

#[cfg(target_os = "macos")]
fn supplementary_groups(passwd: &Passwd) -> Result<Vec<libc::gid_t>, ErrType> {
    let cname = CString::new(passwd.name.as_str()).map_err(|_| {
        RsshErr::CredentialErr(format!("invalid user name `{}`", passwd.name)).into_ptr()
    })?;
    let base_gid = passwd.gid as libc::c_int;
    let mut ngroups: libc::c_int = 16;
    loop {
        let mut groups = vec![0 as libc::c_int; ngroups as usize];
        let mut count = ngroups;
        let ret = unsafe {
            libc::getgrouplist(cname.as_ptr(), base_gid, groups.as_mut_ptr(), &mut count)
        };
        if ret >= 0 {
            let count = count.max(0) as usize;
            groups.truncate(count);
            let mut groups: Vec<libc::gid_t> =
                groups.into_iter().map(|gid| gid as libc::gid_t).collect();
            if !groups.contains(&(passwd.gid as libc::gid_t)) {
                groups.push(passwd.gid as libc::gid_t);
            }
            return Ok(groups);
        }
        if count <= ngroups || count > 65536 {
            return Err(RsshErr::CredentialErr(format!(
                "cannot determine groups for `{}`",
                passwd.name
            ))
            .into_ptr());
        }
        ngroups = count;
    }
}

pub fn run_authorized_keys_cmd(
    auth_key_cmd: &str,
    auth_user: &str,
    run_user: &str,
) -> Result<String, ErrType> {
    let program = validate_authorized_keys_command(auth_key_cmd)?;
    let passwd = match Passwd::from_name(run_user)? {
        Some(passwd) => passwd,
        None => {
            warn!("Failed to get the uid of `{}`", run_user);
            return Err(RsshErr::GetUidErr.into_ptr());
        }
    };
    let uid = passwd.uid;
    let gid = passwd.gid;
    let euid = unsafe { libc::geteuid() };
    // Only root can switch users. If this process is not root, the command
    // runs as the current user, so advertise that identity rather than the
    // requested (but unapplied) run_user.
    let current = if euid == 0 {
        None
    } else {
        Passwd::current_user()
    };
    let env_user = current.as_ref().unwrap_or(&passwd);

    let mut cmd = Command::new(&program);
    cmd.arg(auth_user);
    cmd.env_clear();
    cmd.env("PATH", FIXED_COMMAND_PATH);
    cmd.env("HOME", &env_user.dir);
    cmd.env("USER", &env_user.name);
    cmd.env("LOGNAME", &env_user.name);

    if euid == 0 {
        // current user is root, setuid() is allowed
        debug!("Current user is root, set uid to {}", uid);
        let groups = supplementary_groups(&passwd)?;
        // SAFETY: the closure only calls async-signal-safe credential syscalls
        // and owns its precomputed group list.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setgroups(groups.len() as _, groups.as_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let result = cmd.output()?;
    let status = result.status;
    if !status.success() {
        return Err(RsshErr::CmdExitErr(status.code()).into_ptr());
    }
    if let Ok(t) = String::from_utf8(result.stdout) {
        debug!("Got authorized keys from command output, len={}", t.len());
        Ok(t)
    } else {
        Err(RsshErr::CmdOutputDecodeErr.into_ptr())
    }
}

#[test]
fn test_split_options() {
    let skip = |line: &str| split_options(line).map(|(_, rest)| rest.to_string());
    assert_eq!(
        split_options("opt key comment").unwrap(),
        ("opt", "key comment")
    );
    assert_eq!(skip("opt key comment").unwrap(), "key comment");
    assert_eq!(skip("a=b,c=d key comment").unwrap(), "key comment");
    assert_eq!(
        skip("a=b,x=\"\t\",c=\"d key\"\t key2 comment").unwrap(),
        " key2 comment"
    );
    assert_eq!(skip("ee").unwrap(), "");
    assert_eq!(skip("").unwrap(), "");
    assert_eq!(skip("a=\"").is_err(), true);
    assert_eq!(skip("a=\" k").is_err(), true);
    assert_eq!(skip("a=\\\"").unwrap(), "");
    assert_eq!(skip("a=\"\\\"\" k").unwrap(), "k");
    assert_eq!(skip("a=\"\\\\\" k").unwrap(), "k");
}

#[test]
fn test_parse_key_options() {
    assert_eq!(
        parse_key_options("no-touch-required").unwrap(),
        vec!["no-touch-required".to_string()]
    );
    assert_eq!(
        parse_key_options("a=b,c=\"d,e\",no-touch-required").unwrap(),
        vec![
            "a=b".to_string(),
            "c=d,e".to_string(),
            "no-touch-required".to_string()
        ]
    );
    // The option name inside a value must not enable it.
    assert_eq!(
        parse_key_options("command=\"no-touch-required\"").unwrap(),
        vec!["command=no-touch-required".to_string()]
    );
    assert!(parse_key_options("a=\"unterminated").is_err());
    assert!(parse_key_options("a=c\\").is_err());
}

#[test]
fn test_no_touch_required_option() {
    let sk = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk=";
    let plain = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV";
    let content = format!(
        "{sk}\n\
         no-touch-required {sk}\n\
         command=\"echo no-touch-required\",no-touch-required {sk}\n\
         command=\"no-touch-required\" {plain}\n\
         ,,no-touch-required,, {plain}\n"
    );
    let entries = parse_content_of_authorized_keys(&content).unwrap();
    // The two `command=` entries are rejected; the stray-comma entry is kept.
    assert_eq!(entries.len(), 3);
    let no_touch: Vec<bool> = entries.iter().map(|e| e.no_touch_required).collect();
    assert_eq!(no_touch, vec![false, true, true]);
    // Only the entries without the option require the presence bit.
    assert!(entries[0].requires_user_presence());
    assert!(!entries[1].requires_user_presence());
    assert!(!entries[2].requires_user_presence());
}

#[test]
fn test_parse_authorized_keys() {
    let _ = log::set_boxed_logger(Box::new(super::logger::ConsoleLogger))
        .map(|()| log::set_max_level(log::LevelFilter::Debug));
    let mut content = concat!(
        "ssh-ed25519  InvalidBase64\n",
        "ssh-ed25519  AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV   \n",
        "  some_opt   ssh-ed25519  AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV my key\n",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV\tmy key\n",
        " ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV\tmy key\n",
        "  #ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV\tmy key\n",
        "#comment\n",
    );
    let path = "/tmp/pam_rssh.test";
    fs::write(path, content).unwrap();
    // `some_opt` is now an unknown option, so that line is skipped.
    assert_eq!(parse_authorized_keys(path).unwrap().len(), 3);

    content = concat!(
        "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBOs1kRdss9EmY9MPMA/e5HC10mtxnkXbU6wSdlIMugAweQc7ckFPvY+y1F86Z2eR4X42Qo/85bMDjlM/2BAJqbYAAAAEc3NoOg== test@n\n",
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk=    \n",
        "ssh-rsa              AAAAB3NzaC1yc2EAAAADAQABAAABgQCx3nZIDXpjn68tl0McPq8WCoTio1iVaAlAE7NnQRn9js8+T/dhiE1s4T7qMqf3iSNDzfq/qY8paAWips5z8t/Soy2x5xTcSWBX2zoCcM1H4R/jYcnfUTvfsTfjCVkUiQxX3wkyThe5biU/NjrB92NbQH6ZFf53SjXL6ax/9Q1e5938uKQnE+bBBHDBPBixRQzGT6NbTiegjDf6tyQaKNzPhATTlAqDaQzUIVHvoVPuJ2hT7OiDr72wwdrnIkobKtykbrGITobd4XujhIMje024gqlTucWUzA91m2LgBx4pfOzYlVUZcXorVAL0wpTPN4ursiEEtU/kYZN5xUDX1anp0GeNK74SBvUfq8mm9nx7evPMEH9Cdl3SFa9oQsqOSOHJNICW6svfaDweGTsI51KJptSuF1jq/V9VlLZmIOFezPEXiM13Q6ZqAigzPBggzNI4KgtSzztFnEKwvV1RO/GfaMn5xp2Cdovpfb0FhIsZ7i6wTXCk4ZqfvUDuKRoDE+k=\n",
        "ecdsa-sha2-nistp256  AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF279yp1qnjADnYs+muktz26HuNwznkDf6vQT6WKJ42GwD4GHhFLCj2CIL26qkroEynLAqt19XUMBnb/JGPCThw=    test\n",
        "ssh-dss AAAAB3NzaC1kc3MAAACBAOPA1udikQuPhCemarDkDj5ZIinN3quZty5Y0/APTdhOVQ8Ad5aJ7Bz0cCNzjeaTYrZh92nT8PJzIFnn/bT0sPcao8ApLu3OgeYdXx9tofw53o5bcUEkcVaKiSgVTYXIYTJmDFTTgTaQWNAjag+zcfZGRXVyuHfhOLYzIUuJEZmjAAAAFQDq6w2ThuInZSY3FEAynryDfNjAuwAAAIALvNCORC5qigYfNpqJ68P21GDQ3II9FeOa3zo4vV2h0htJb9OY8MpUEAMFyOuhtJ97OvbjjTBQY6WLycOwoJnsf8wZcVJFR5/R0DrVzil9sPLduAVkzrHGbH0ESAxWsymlLDWYywycCtCEFEGouyBNgsgzMgRycDPH2akQeX+vGAAAAIEAurSBK5tyWFvdGQUlhPQwmGnT4iGaYsElDLjRSFe4qNFJ1vJ+m8FEaoNudR0JLx/AtlyP2GNdDddnsxNvusr2x+uXzyc5PRKhZ82xSlGDSkrPPxDl4s24KE3c6jY8Lu5JZ/dEjjW2SsydY3nrlY12toLCtFAMMojcf0pNQMqnh6s= \n",
    );
    fs::write(path, content).unwrap();
    assert_eq!(parse_authorized_keys(path).unwrap().len(), 5);
}

#[test]
fn test_parse_authorized_keys_in_home() {
    let home = std::env::temp_dir().join(format!("pam_rssh_home_{}", std::process::id()));
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    let content = concat!(
        "no-touch-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk=\n",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV\n",
    );
    fs::write(ssh_dir.join("authorized_keys"), content).unwrap();
    let keys = parse_authorized_keys_in_home(home.to_str().unwrap()).unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys[0].no_touch_required);
    assert!(!keys[1].no_touch_required);
    fs::remove_dir_all(&home).ok();
}

#[test]
fn test_parse_user_authorized_keys_unknown_user() {
    // Unknown users fall back to /home/<name>, which has no authorized_keys file here.
    assert!(parse_user_authorized_keys("pam-rssh-no-such-user").is_err());
}

#[test]
fn test_run_authorized_keys_cmd() {
    let _ = log::set_boxed_logger(Box::new(super::logger::ConsoleLogger))
        .map(|()| log::set_max_level(log::LevelFilter::Debug));
    // let whoami = Passwd::current_user().unwrap().name;
    let test_user = String::from("nobody");

    let mut ret = run_authorized_keys_cmd("/bin/non-exist", "root", "root");
    assert!(ret.is_err());
    info!("err message: {}", ret.unwrap_err());

    ret = run_authorized_keys_cmd("/bin/echo", "sb", "root");
    assert!(ret.is_ok());
    assert_eq!(ret.unwrap(), "sb\n");

    ret = run_authorized_keys_cmd("/bin/echo", test_user.as_str(), test_user.as_str());
    assert!(ret.is_ok());
    assert_eq!(ret.unwrap(), test_user.clone() + "\n");

    ret = run_authorized_keys_cmd("/bin/echo", "sb", "no_such_user");
    assert!(ret.is_err());
    let mut err = ret.unwrap_err();
    info!("err message: {}", err);
    assert!(matches!(
        err.downcast::<RsshErr>().unwrap().as_ref(),
        RsshErr::GetUidErr
    ));

    ret = run_authorized_keys_cmd("/bin/false", "sb", test_user.as_str());
    assert!(ret.is_err());
    err = ret.unwrap_err();
    info!("err message: {}", err);
    assert!(
        matches!(err.downcast::<RsshErr>().unwrap().as_ref(), RsshErr::CmdExitErr(Some(n)) if *n==1)
    );
}

#[test]
fn test_run_authorized_keys_cmd_clears_environment() {
    let me = Passwd::current_user().expect("current user");
    let marker = "PAM_RSSH_POC_INJECTED";
    std::env::set_var(marker, "attacker-controlled-value");
    std::env::set_var("BASH_ENV", "/tmp/pam_rssh_attacker_env");

    // `/usr/bin/env env` prints the environment inherited by the command.
    let result = run_authorized_keys_cmd("/usr/bin/env", "env", &me.name);

    std::env::remove_var(marker);
    std::env::remove_var("BASH_ENV");

    let output = result.expect("env command should run");
    assert!(
        !output
            .lines()
            .any(|line| line.starts_with(&format!("{marker}="))),
        "the command inherited a caller-controlled variable: {}",
        output
    );
    assert!(
        !output.lines().any(|line| line.starts_with("BASH_ENV=")),
        "the command inherited BASH_ENV: {}",
        output
    );
    assert!(
        output
            .lines()
            .any(|line| line == format!("PATH={FIXED_COMMAND_PATH}")),
        "the command did not receive the fixed PATH: {}",
        output
    );
}

#[test]
fn test_run_authorized_keys_cmd_rejects_unsafe_paths() {
    use std::os::unix::fs::PermissionsExt;

    let me = Passwd::current_user().expect("current user");

    assert!(run_authorized_keys_cmd("echo", "sb", &me.name).is_err());
    assert!(run_authorized_keys_cmd("/bin/non-exist", "sb", &me.name).is_err());
    assert!(run_authorized_keys_cmd("/bin", "sb", &me.name).is_err());

    let dir = std::env::temp_dir().join(format!("pam_rssh_cmd_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let script = dir.join("cmd.sh");
    fs::write(&script, "#!/bin/sh\nprintf 'ssh-ed25519 AAAA\\n'\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

    let result = run_authorized_keys_cmd(script.to_str().unwrap(), "sb", &me.name);
    fs::remove_dir_all(&dir).ok();
    assert!(
        result.is_err(),
        "a command in a user-writable directory must be rejected"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_run_authorized_keys_cmd_drops_credentials_as_root() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: not running as root");
        return;
    }
    let nobody = match Passwd::from_name("nobody").unwrap() {
        Some(user) => user,
        None => {
            eprintln!("skipped: no nobody user");
            return;
        }
    };

    // `/usr/bin/env id` runs `id` as the configured run user.
    let output = run_authorized_keys_cmd("/usr/bin/env", "id", &nobody.name).expect("id command");
    assert!(
        output
            .lines()
            .any(|line| line.starts_with(&format!("uid={}(", nobody.uid))),
        "command did not run as nobody: {}",
        output
    );
    assert!(
        output
            .lines()
            .any(|line| line.contains(&format!("gid={}(", nobody.gid))),
        "command did not receive nobody's primary gid: {}",
        output
    );
    assert!(
        output.contains("groups="),
        "no supplementary groups reported: {}",
        output
    );
}

#[test]
fn test_authorized_keys_option_policy() {
    let plain = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV";

    let accepted = format!(
        "NO-TOUCH-REQUIRED {plain}\n\
         Verify-Required {plain}\n\
         no-touch-required,VERIFY-REQUIRED {plain}\n\
         no-pty,pty,no-port-forwarding,port-forwarding,no-agent-forwarding,agent-forwarding,no-X11-forwarding,X11-forwarding,no-user-rc,user-rc {plain}\n\
         permitopen=\"host:22\",permitlisten=\"127.0.0.1:80\",tunnel=\"0\",environment=\"FOO=bar\" {plain}\n"
    );
    let entries = parse_content_of_authorized_keys(&accepted).unwrap();
    assert_eq!(entries.len(), 5);
    assert!(entries[0].no_touch_required && !entries[0].verify_required);
    assert!(!entries[1].no_touch_required && entries[1].verify_required);
    assert!(entries[2].no_touch_required && entries[2].verify_required);
    assert!(!entries[3].no_touch_required && !entries[3].verify_required);
    assert!(!entries[4].no_touch_required && !entries[4].verify_required);

    for line in [
        format!("command=\"echo x\" {plain}"),
        format!("restrict {plain}"),
        format!("from=\"10.0.0.0/8\" {plain}"),
        format!("expiry-time=\"20200101\" {plain}"),
        format!("cert-authority {plain}"),
        format!("principals=\"user\" {plain}"),
        format!("unknown-option {plain}"),
        format!("no-touch-required=yes {plain}"),
        format!("environment= {plain}"),
        format!("permitopen {plain}"),
    ] {
        let entries = parse_content_of_authorized_keys(&line).unwrap();
        assert!(entries.is_empty(), "line should be rejected: {}", line);
    }
}
