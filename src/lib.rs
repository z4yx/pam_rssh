#[macro_use]
extern crate pam;

mod auth_keys;
mod error;
mod logger;
mod sign_verify;
mod ssh_agent_auth;
mod pam_items;
mod pam_env;
mod request;

use log::*;
use pam::constants::{PamFlag, PamResultCode, PAM_TEXT_INFO};
use pam::items::User;
use pam::module::{PamHandle, PamHooks, PamResult};
use ssh_agent::proto::KeyTypeEnum;
use ssh_agent::proto::public_key::PublicKey;
use libsyslog::{Facility, Logopt};

use std::ffi::CStr;
use std::str::FromStr;
use base64::Engine as _;
use pam::conv::Conv;
use subst::VariableMap;
use self::error::RsshErr;
use self::logger::ConsoleLogger;

/// Default name of the PAM environment variable that carries the public key
/// which passed authentication, in `authorized_keys` format
/// (`<type> <base64>`). Used by the `export_key` option.
const ENV_AUTH_KEY: &str = "PAM_RSSH_AUTH_KEY";

type ErrType = Box<dyn std::error::Error>;

struct PamRssh;
pam_hooks!(PamRssh);

fn is_key_authorized<'a>(
    key: &PublicKey,
    authorized_keys: &'a [auth_keys::AuthorizedKey],
) -> Option<&'a auth_keys::AuthorizedKey> {
    authorized_keys.iter().find(|item| &item.pubkey == key)
}

fn get_username_from_pam(pamh: &PamHandle) -> Result<&str, ErrType> {
    let user_item: User = pamh.get_item().map_err(|_| RsshErr::GetUserErr)?.ok_or(RsshErr::GetUserErr)?;
    let user = user_item.to_str().map_err(|_| RsshErr::UsernameDecodeErr)?;
    Ok(user)
}

/// Renders a public key the way it appears in an `authorized_keys` file, minus
/// the options and comment: `<key-type> <base64 blob>`.
fn pubkey_to_authorized_keys_line(key: &PublicKey) -> Result<String, ErrType> {
    let blob = ssh_agent::proto::to_bytes(key)?;
    Ok(format!(
        "{} {}",
        key.key_type(),
        base64::engine::general_purpose::STANDARD.encode(blob)
    ))
}

/// Whether `name` is usable as an environment variable name, so that we never
/// hand `pam_putenv` something like `A B` or an empty string, which the PAM
/// client would either reject or store under a name nobody can look up.
fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn read_authorized_keys(
    pamh: &PamHandle,
    auth_key_file: &str,
) -> Result<Vec<auth_keys::AuthorizedKey>, ErrType> {
    if auth_key_file.is_empty() {
        let user = get_username_from_pam(pamh)?;
        info!("Reading authorized_keys of user `{}`", user);
        auth_keys::parse_user_authorized_keys(&user)
    } else {
        info!("Reading configured authorized_keys file: {}", auth_key_file);
        auth_keys::parse_authorized_keys(auth_key_file)
    }
}

fn retrieve_authorized_keys_from_cmd(
    pamh: &PamHandle,
    auth_key_cmd: &str,
    run_as_user: &str,
) -> Result<Vec<auth_keys::AuthorizedKey>, ErrType> {
    let auth_user = get_username_from_pam(pamh)?;
    debug!("Run command `{}` as user `{}`", auth_key_cmd, run_as_user);
    let content = auth_keys::run_authorized_keys_cmd(&auth_key_cmd,
        auth_user,
        if run_as_user.is_empty() { auth_user } else { run_as_user })?;
    auth_keys::parse_content_of_authorized_keys(&content)
}

/// What the agent is asked to sign.
enum Challenge {
    /// Random bytes.
    Random,
    /// The authentication request in pam_ssh_agent_auth's format, with its session id.
    PamSshAgentAuth(request::Request, Vec<u8>),
}

fn authenticate_via_agent(
    agent: &mut ssh_agent_auth::AgentClient,
    pubkey: &PublicKey,
    challenge: &Challenge,
    require_user_presence: bool,
) -> Result<(), ErrType> {
    let data = match challenge {
        Challenge::Random => sign_verify::gen_challenge()?,
        Challenge::PamSshAgentAuth(req, session_id) => req.signed_data(session_id, pubkey)?,
    };
    let sig = agent.sign_data(&data, pubkey)?;
    let verified = sign_verify::verify_signature(&data, pubkey, &sig, require_user_presence)?;
    if verified {
        Ok(())
    } else {
        Err(RsshErr::SignVerifyErr.into_ptr())
    }
}

// libsyslog has no LOG_AUTH on macOS.
#[cfg(not(target_os = "macos"))]
const SYSLOG_FACILITY: Facility = Facility::Auth;
#[cfg(target_os = "macos")]
const SYSLOG_FACILITY: Facility = Facility::User;

fn setup_syslog() -> Result<(), ErrType> {
    libsyslog::Syslog::builder()
        .facility(SYSLOG_FACILITY)
        .level(log::LevelFilter::Debug)
        .logopt(Logopt::Pid)
       // .ident("pam_rssh")?
        .build()
        .init()?;

    Ok(())
}

fn setup_logger() {

    if let Err(e) = setup_syslog() {
        // Fall back to logging to stdout when the native syslog is unavailable.
        log::set_boxed_logger(Box::new(ConsoleLogger)).ok();
        error!("Failed to set up syslog: {}", e);
    }
    log::set_max_level(log::LevelFilter::Warn)
}

fn substitute_variables(kv: &Vec<&str>, variables: &pam_items::PamItemsMap) -> Result<String, ErrType> {
    subst::substitute(kv[1], variables)
        .or(Err(RsshErr::OptVarErr(kv[0].to_string()).into_ptr()))
}

fn non_empty_option_check(kv: &Vec<&str>) -> Result<(), ErrType> {
    if kv.len() == 1 || kv[1].is_empty() {
        return Err(RsshErr::OptValEmptyErr(kv[0].to_string()).into_ptr())
    }
    Ok(())
}

impl PamHooks for PamRssh {
    fn sm_authenticate(pamh: &mut PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        /* if (flags & pam::constants::PAM_SILENT) == 0 */
        {
            setup_logger();
        }

        let pam_vars = pam_items::PamItemsMap::new(&pamh);
        let mut ssh_agent_addr = String::new();
        let mut auth_key_file = String::new();
        let mut authorized_keys_command = String::new();
        let mut authorized_keys_command_user = String::new();
        let mut cue = false;
        let mut request_challenge = false;
        // Empty means "do not export the key": the behaviour is opt-in so that
        // existing deployments do not suddenly grow a variable in every session.
        let mut export_key_name = String::new();
        let mut cue_prompt = "Please touch the device.".to_string();
        for carg in args {
            let kv: Vec<&str> = carg.to_str().unwrap_or("").splitn(2, '=').collect();
            if kv.len() == 0 {
                continue;
            }
            trace!("Parsing option {:?}", kv);
            let mut parse_options = || -> Result<(), ErrType> {
                match kv[0] {
                    "loglevel" => {
                        non_empty_option_check(&kv)?;
                        match log::Level::from_str(kv[1]) {
                            Ok(level) => log::set_max_level(level.to_level_filter()),
                            Err(_) => { return Err(RsshErr::InvalidLogLvlErr.into_ptr()) }
                        }
                    }
                    "debug" => log::set_max_level(log::LevelFilter::Debug),
                    "ssh_agent_addr" => {
                        non_empty_option_check(&kv)?;
                        ssh_agent_addr = substitute_variables(&kv, &pam_vars)?;
                    }
                    "auth_key_file" => {
                        non_empty_option_check(&kv)?;
                        auth_key_file = substitute_variables(&kv, &pam_vars)?;
                    }
                    "authorized_keys_command" => {
                        non_empty_option_check(&kv)?;
                        authorized_keys_command = substitute_variables(&kv, &pam_vars)?;
                    }
                    "authorized_keys_command_user" => {
                        non_empty_option_check(&kv)?;
                        authorized_keys_command_user = substitute_variables(&kv, &pam_vars)?;
                    }
                    "cue" => cue = true,
                    "cue_prompt" => {
                        non_empty_option_check(&kv)?;
                        cue_prompt = substitute_variables(&kv, &pam_vars)?;
                    }
                    "challenge" => {
                        non_empty_option_check(&kv)?;
                        request_challenge = match kv[1] {
                            "random" => false,
                            "pam_ssh_agent_auth" => true,
                            _ => return Err(RsshErr::ChallengeErr(kv[1].to_string()).into_ptr()),
                        };
                    }
                    "export_key" => {
                        // `export_key` alone exports under the default name;
                        // `export_key=<name>` lets the PAM stack pick its own.
                        let name = if kv.len() == 1 || kv[1].is_empty() {
                            ENV_AUTH_KEY.to_string()
                        } else {
                            substitute_variables(&kv, &pam_vars)?
                        };
                        if is_valid_env_name(&name) {
                            export_key_name = name;
                        } else {
                            return Err(RsshErr::EnvNameErr(name).into_ptr());
                        }
                    }
                    _ => {
                        return Err(RsshErr::OptNameErr(kv[0].to_string()).into_ptr());
                    }
                }
                Ok(())
            };
            if let Err(opt_err) = parse_options() {
                error!("{}", opt_err);
                return PamResultCode::PAM_SYSTEM_ERR;
            }
        }

        let addr_from_env;
        if ssh_agent_addr.is_empty() {
            let agent_addr_os = std::env::var_os("SSH_AUTH_SOCK");
            if let Some(a) = agent_addr_os {
                addr_from_env = a;
                ssh_agent_addr = addr_from_env.to_str().unwrap_or("").to_string();
            }
            debug!("SSH-Agent address: {}", ssh_agent_addr);
            if ssh_agent_addr.is_empty() {
                error!("SSH agent socket address not configured");
                return PamResultCode::PAM_AUTHINFO_UNAVAIL;
            }
        }

        let authorized_keys_result = if authorized_keys_command.is_empty() {
            read_authorized_keys(pamh, &auth_key_file)
        } else {
            retrieve_authorized_keys_from_cmd(pamh, &authorized_keys_command, &authorized_keys_command_user)
        };
        let authorized_keys = match authorized_keys_result {
            Ok(u) => {
                info!("Got {} entries from authorized_keys", u.len());
                u
            },
            Err(e) => {
                error!("read_authorized_keys: {}", e);
                return PamResultCode::PAM_CRED_INSUFFICIENT;
            }
        };
        
        let challenge = if request_challenge {
            // One request for every key tried, as pam_ssh_agent_auth does.
            let built = || -> Result<Challenge, ErrType> {
                let user = get_username_from_pam(pamh)?;
                let req = request::Request::collect(user, pam_vars.get("ruser"), pam_vars.get("service"))?;
                let session_id = req.session_id(&sign_verify::gen_challenge()?)?;
                Ok(Challenge::PamSshAgentAuth(req, session_id))
            };
            match built() {
                Ok(c) => c,
                Err(e) => {
                    error!("Cannot build the authentication request: {}", e);
                    return PamResultCode::PAM_AUTH_ERR;
                }
            }
        } else {
            Challenge::Random
        };

        // Cue at most once per authentication: the loop below tries every
        // authorized key, and absent-token keys would each prompt otherwise.
        let cue_sent = std::cell::Cell::new(false);
        let send_prompt = || -> PamResult<()> {
            if cue && !cue_sent.get() {
                pamh.get_item::<Conv>()?
                    .ok_or(PamResultCode::PAM_BUF_ERR)?
                    .send(PAM_TEXT_INFO, &cue_prompt)?;
                cue_sent.set(true);
            }
            Ok(())
        };

        let mut agent = ssh_agent_auth::AgentClient::new(ssh_agent_addr.as_str());
        let mut auth_key: Option<PublicKey> = None;
        let result = agent.list_identities().map(|client_keys| {
            debug!("SSH-Agent reports {} keys", client_keys.len());
            for (i, key) in client_keys.iter().enumerate() {
                let authorized = match is_key_authorized(&key, &authorized_keys) {
                    Some(entry) => entry,
                    None => {
                        debug!("Key[{}] {} is not authorized", i, key.key_type());
                        continue;
                    }
                };
                debug!("Key[{}] is authorized", i);
                if authorized.no_touch_required {
                    debug!(
                        "Key[{}] has no-touch-required set: user presence is not enforced",
                        i
                    );
                }
                if let Err(_) = send_prompt() {
                    warn!("{}", RsshErr::SendPromptErr);
                }
                match authenticate_via_agent(&mut agent, &key, &challenge, authorized.requires_user_presence()) {
                    Ok(_) => {
                        info!("Successful authentication");
                        auth_key = Some(key.clone());
                        return true;
                    }
                    Err(e) => {
                        warn!("Failed to authenticate key {}: {}", i, e);
                        continue; // try next key
                    }
                }
            }
            warn!("None of these keys passed authentication");
            false
        });
        match result {
            Ok(true) => {
                // Publish the key that was actually used, so that a PAM client
                // (e.g. a setgid helper editing authorized_keys) can tell which
                // key proved the user's identity instead of guessing.
                if !export_key_name.is_empty() {
                    if let Some(key) = auth_key {
                        match pubkey_to_authorized_keys_line(&key) {
                            Ok(line) => {
                                if let Err(e) = pam_env::putenv(pamh, &export_key_name, &line) {
                                    warn!(
                                        "Cannot export the authenticated key as {}: {:?}",
                                        export_key_name, e
                                    );
                                }
                            }
                            // A failure here must not turn a valid authentication
                            // into a rejection; the key is only extra information.
                            Err(e) => warn!("Cannot serialize the authenticated key: {}", e),
                        }
                    }
                }
                PamResultCode::PAM_SUCCESS
            }
            Ok(false) => PamResultCode::PAM_AUTH_ERR,
            Err(e) => {
                error!("{}", e);
                PamResultCode::PAM_AUTH_ERR
            }
        }
    }

    // Always return PAM_SUCCESS for sm_setcred, just like pam-u2f
    fn sm_setcred(_pamh: &mut PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        info!("set-credentials is not implemented");
        PamResultCode::PAM_SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::ssh_agent_auth::AgentClient;
    use log::debug;

    fn init_log() {
        let _ = log::set_boxed_logger(Box::new(super::logger::ConsoleLogger))
            .map(|()| log::set_max_level(log::LevelFilter::Info));
    }

    fn enable_debug_log() {
        log::set_max_level(log::LevelFilter::Debug)
    }

    #[test]
    fn sshagent_list_identities() {
        init_log();
        enable_debug_log();
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap();
        let mut agent = AgentClient::new(&sock);
        let result = agent.list_identities();
        debug!("result={:?}", result);
        assert!(result.is_ok());
        let keys = result.unwrap();
        assert!(keys.len() > 0);
        for item in keys {
            debug!("key: {:?}", item);
        }
    }

    #[test]
    fn sshagent_auth() {
        init_log();
        enable_debug_log();
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap();
        let mut agent = AgentClient::new(&sock);
        let result = agent.list_identities();
        debug!("result={:?}", result);
        assert!(result.is_ok());
        let keys = result.unwrap();
        assert!(keys.len() > 0);
        for item in keys {
            let data: &[u8] = &[3, 5, 6, 7];
            let sig_ret = agent.sign_data(data, &item);
            debug!("sig_ret={:?}", sig_ret);
            assert!(sig_ret.is_ok());
            let sig = sig_ret.unwrap();
            let verify_ret = super::sign_verify::verify_signature(&data, &item, &sig, true);
            debug!("verify_ret={:?}", verify_ret);
            assert!(verify_ret.is_ok());
            assert!(verify_ret.unwrap());
        }
    }

    #[test]
    fn sshagent_more_auth() {
        init_log();
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap();
        let mut agent = AgentClient::new(&sock);
        let result = agent.list_identities();
        assert!(result.is_ok());
        let keys = result.unwrap();
        assert!(keys.len() > 0);
        for _ in 0..1000 {
            for item in &keys {
                let auth_ret = super::authenticate_via_agent(&mut agent, &item, &super::Challenge::Random, true);
                assert!(auth_ret.is_ok());
            }
        }
    }

    #[test]
    fn authorized_keys_option_matching() {
        let content = concat!(
            "no-touch-required sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBRogHNAvK4P9f8EKulnxrF8SfKIdqNrIleHdj0wvAU5AAAADXNzaDpUb3VjaE9ubHk=\n",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV\n",
        );
        let entries =
            super::auth_keys::parse_content_of_authorized_keys(&content.to_string()).unwrap();
        assert_eq!(entries.len(), 2);

        // The listed key carries the option, so the presence bit is optional.
        let found = super::is_key_authorized(&entries[0].pubkey, &entries).unwrap();
        assert!(found.no_touch_required);
        assert!(!found.requires_user_presence());
        let found = super::is_key_authorized(&entries[1].pubkey, &entries).unwrap();
        assert!(!found.no_touch_required);
        assert!(found.requires_user_presence());

        // A key that is not listed is rejected.
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUX\n";
        let other = super::auth_keys::parse_content_of_authorized_keys(&other.to_string()).unwrap();
        assert!(super::is_key_authorized(&other[0].pubkey, &entries).is_none());
    }

    #[test]
    fn pubkey_serialization_roundtrip() {
        // What ssh-agent hands us must render back to the very same
        // authorized_keys line, otherwise the consumer cannot match it against
        // the file it is about to rewrite.
        for line in [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF897WMio+yRRHduYRUcWiaZ0Qhc7Hi/62N5kEK3Axak",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCWn+0PBUxbUmV3ls5mGPsjgS5cgweMRl1RA146Gh15B+iDvDPn4HBWznzScmmTwKQ2qIjp9XSglbB/zxY1FWjV/CJyo0a/x/lrUE1RDG7D+jONrBUAEq7m9P13J6PPNuuicjOnhMbIu8Hxt4x8Q+hdfPT7xfg7gz+VvcVvo5TpJsWqCouaUJUYWScv/5eZr4uTgj35eZi/uV2HAh1h72dCVeRfEE+51hFh00Y80SZxaWAcOU0L6fjRp4Zd3hV7TdUfEgJdOM6qMWzaasmi0EcTWNMilfXpssoK0GFwZdK+5+Ty8fuh9RQufj7HLBICnbQjhfv0JjTU7T1orS/jEq89",
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBK45X9gGAUN3Qb55B6XOPLV7iRaFsZRiVCbAX19zCE2bPKVdCKDxIhm8b/beL3PPVRWfmmGTYPh7B4eeMq2LqIc=",
        ] {
            let entries =
                super::auth_keys::parse_content_of_authorized_keys(&line.to_string()).unwrap();
            let rendered = super::pubkey_to_authorized_keys_line(&entries[0].pubkey).unwrap();
            assert_eq!(rendered, line);
        }
    }

    #[test]
    fn env_name_validation() {
        for ok in ["PAM_RSSH_AUTH_KEY", "_K", "K1", "a_b_c"] {
            assert!(super::is_valid_env_name(ok), "{} should be accepted", ok);
        }
        for bad in ["", "1K", "K-1", "K.DOT", "K V", "K=V", "K\n", "密钥"] {
            assert!(!super::is_valid_env_name(bad), "{} should be rejected", bad);
        }
    }

    #[test]
    fn sshagent_request_auth() {
        init_log();
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap();
        let mut agent = AgentClient::new(&sock);
        let keys = agent.list_identities().unwrap();
        assert!(keys.len() > 0);
        let req = super::request::Request::collect("root", None, Some("sudo".to_string())).unwrap();
        let session_id = req.session_id(&super::sign_verify::gen_challenge().unwrap()).unwrap();
        let challenge = super::Challenge::PamSshAgentAuth(req, session_id);
        for item in &keys {
            let auth_ret = super::authenticate_via_agent(&mut agent, &item, &challenge, true);
            assert!(auth_ret.is_ok());
        }
    }
}
