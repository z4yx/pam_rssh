#[macro_use]
extern crate pam;

mod auth_keys;
mod error;
mod logger;
mod pam_items;
mod request;
mod sign_verify;
mod ssh_agent_auth;

use libsyslog::{Facility, Logopt};
use log::*;
use pam::constants::{PamFlag, PamMessageStyle, PamResultCode, PAM_ERROR_MSG, PAM_TEXT_INFO};
use pam::items::User;
use pam::module::{PamHandle, PamHooks, PamResult};
use ssh_agent::proto::public_key::PublicKey;
use ssh_agent::proto::KeyTypeEnum;

use self::error::RsshErr;
use self::logger::ConsoleLogger;
use pam::conv::Conv;
use pwd::Passwd;
use std::ffi::CStr;
use std::str::FromStr;
use subst::VariableMap;

type ErrType = Box<dyn std::error::Error>;

/// How the touch cue is sent through the PAM conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CueStyle {
    /// `PAM_TEXT_INFO`: sudo writes this to stdout when there is no terminal,
    /// where it can be buffered and end up in the command's output.
    InfoMsg,
    /// `PAM_ERROR_MSG`: sudo writes this to stderr when there is no terminal,
    /// keeping the command's stdout clean.
    ErrorMsg,
}

impl CueStyle {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "info_msg" => Some(CueStyle::InfoMsg),
            "error_msg" => Some(CueStyle::ErrorMsg),
            _ => None,
        }
    }

    fn message_style(self) -> PamMessageStyle {
        match self {
            CueStyle::InfoMsg => PAM_TEXT_INFO,
            CueStyle::ErrorMsg => PAM_ERROR_MSG,
        }
    }
}

struct PamRssh;
pam_hooks!(PamRssh);

fn is_key_authorized<'a>(
    key: &PublicKey,
    authorized_keys: &'a [auth_keys::AuthorizedKey],
) -> Option<&'a auth_keys::AuthorizedKey> {
    authorized_keys.iter().find(|item| &item.pubkey == key)
}

fn get_username_from_pam(pamh: &PamHandle) -> Result<&str, ErrType> {
    let user_item: User = pamh
        .get_item()
        .map_err(|_| RsshErr::GetUserErr)?
        .ok_or(RsshErr::GetUserErr)?;
    let user = user_item.to_str().map_err(|_| RsshErr::UsernameDecodeErr)?;
    Ok(user)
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
    let run_as = if run_as_user.is_empty() {
        warn!(
            "authorized_keys_command_user is not set; running authorized_keys_command as the authenticated user `{}`",
            auth_user
        );
        auth_user
    } else {
        run_as_user
    };
    debug!("Run command `{}` as user `{}`", auth_key_cmd, run_as);
    let content = auth_keys::run_authorized_keys_cmd(&auth_key_cmd, auth_user, run_as)?;
    auth_keys::parse_content_of_authorized_keys(&content)
}

/// The uid of the user who invoked the application (PAM_RUSER), falling back
/// to the real uid. `SSH_AUTH_SOCK` must be owned by this user.
fn invoking_uid(pam_vars: &pam_items::PamItemsMap) -> Result<u32, ErrType> {
    if let Some(ruser) = pam_vars.get("ruser") {
        if !ruser.is_empty() {
            return match Passwd::from_name(&ruser)? {
                Some(passwd) => Ok(passwd.uid),
                None => Err(RsshErr::GetUidErr.into_ptr()),
            };
        }
    }
    Ok(unsafe { libc::getuid() })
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
    requirements: sign_verify::SignatureRequirements,
) -> Result<(), ErrType> {
    let data = match challenge {
        Challenge::Random => sign_verify::gen_challenge()?,
        Challenge::PamSshAgentAuth(req, session_id) => req.signed_data(session_id, pubkey)?,
    };
    let sig = agent.sign_data(&data, pubkey)?;
    let verified = sign_verify::verify_signature(&data, pubkey, &sig, requirements)?;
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

fn substitute_variables(
    kv: &Vec<&str>,
    variables: &pam_items::PamItemsMap,
) -> Result<String, ErrType> {
    subst::substitute(kv[1], variables).or(Err(RsshErr::OptVarErr(kv[0].to_string()).into_ptr()))
}

fn non_empty_option_check(kv: &Vec<&str>) -> Result<(), ErrType> {
    if kv.len() == 1 || kv[1].is_empty() {
        return Err(RsshErr::OptValEmptyErr(kv[0].to_string()).into_ptr());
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
        let mut cue: Option<CueStyle> = None;
        let mut request_challenge = false;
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
                            Err(_) => return Err(RsshErr::InvalidLogLvlErr.into_ptr()),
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
                    "cue" => {
                        cue = Some(if kv.len() == 1 {
                            CueStyle::ErrorMsg
                        } else {
                            non_empty_option_check(&kv)?;
                            match CueStyle::parse(kv[1]) {
                                Some(style) => style,
                                None => {
                                    return Err(
                                        RsshErr::CueStyleErr(kv[1].to_string()).into_ptr()
                                    )
                                }
                            }
                        });
                    }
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

        let mut agent_addr_from_env = false;
        if ssh_agent_addr.is_empty() {
            let agent_addr_os = std::env::var_os("SSH_AUTH_SOCK");
            if let Some(a) = agent_addr_os {
                agent_addr_from_env = true;
                ssh_agent_addr = a.to_str().unwrap_or("").to_string();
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
            retrieve_authorized_keys_from_cmd(
                pamh,
                &authorized_keys_command,
                &authorized_keys_command_user,
            )
        };
        let authorized_keys = match authorized_keys_result {
            Ok(u) => {
                info!("Got {} entries from authorized_keys", u.len());
                u
            }
            Err(e) => {
                error!("read_authorized_keys: {}", e);
                return PamResultCode::PAM_CRED_INSUFFICIENT;
            }
        };

        let challenge = if request_challenge {
            // One request for every key tried, as pam_ssh_agent_auth does.
            let built = || -> Result<Challenge, ErrType> {
                let user = get_username_from_pam(pamh)?;
                let req = request::Request::collect(
                    user,
                    pam_vars.get("ruser"),
                    pam_vars.get("service"),
                )?;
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
            if let Some(style) = cue {
                if !cue_sent.get() {
                    debug!("Sending touch cue ({:?}): {:?}", style, cue_prompt);
                    pamh.get_item::<Conv>()?
                        .ok_or(PamResultCode::PAM_BUF_ERR)?
                        .send(style.message_style(), &cue_prompt)?;
                    cue_sent.set(true);
                    debug!("Touch cue sent");
                }
            }
            Ok(())
        };

        let mut agent = if agent_addr_from_env {
            let expected_uid = match invoking_uid(&pam_vars) {
                Ok(uid) => uid,
                Err(e) => {
                    error!("Cannot determine the owner of SSH_AUTH_SOCK: {}", e);
                    return PamResultCode::PAM_AUTHINFO_UNAVAIL;
                }
            };
            match ssh_agent_auth::AgentClient::new_env(ssh_agent_addr.as_str(), expected_uid) {
                Ok(agent) => agent,
                Err(e) => {
                    error!("Refusing SSH_AUTH_SOCK: {}", e);
                    return PamResultCode::PAM_AUTHINFO_UNAVAIL;
                }
            }
        } else {
            ssh_agent_auth::AgentClient::new_admin(ssh_agent_addr.as_str())
        };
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
                if authorized.verify_required {
                    debug!(
                        "Key[{}] has verify-required set: user verification is required",
                        i
                    );
                }
                if let Err(e) = send_prompt() {
                    warn!("Key[{}]: {}: {:?}", i, RsshErr::SendPromptErr, e);
                }
                let requirements = sign_verify::SignatureRequirements {
                    user_presence: authorized.requires_user_presence(),
                    user_verification: authorized.requires_user_verification(),
                };
                match authenticate_via_agent(&mut agent, &key, &challenge, requirements) {
                    Ok(_) => {
                        info!("Successful authentication");
                        return true;
                    }
                    Err(e) => {
                        warn!("Failed to authenticate key {}: {}", i, e);
                        continue; // try next key
                    }
                }
            }
            if cue.is_some() && !cue_sent.get() {
                debug!("No authorized key matched; the touch cue was not sent");
            }
            warn!("None of these keys passed authentication");
            false
        });
        match result {
            Ok(true) => PamResultCode::PAM_SUCCESS,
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
        let mut agent = AgentClient::new_env(&sock, unsafe { libc::getuid() }).unwrap();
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
        let mut agent = AgentClient::new_env(&sock, unsafe { libc::getuid() }).unwrap();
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
            let verify_ret = super::sign_verify::verify_signature(
                &data,
                &item,
                &sig,
                super::sign_verify::SignatureRequirements {
                    user_presence: true,
                    user_verification: false,
                },
            );
            debug!("verify_ret={:?}", verify_ret);
            assert!(verify_ret.is_ok());
            assert!(verify_ret.unwrap());
        }
    }

    #[test]
    fn sshagent_more_auth() {
        init_log();
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap();
        let mut agent = AgentClient::new_env(&sock, unsafe { libc::getuid() }).unwrap();
        let result = agent.list_identities();
        assert!(result.is_ok());
        let keys = result.unwrap();
        assert!(keys.len() > 0);
        for _ in 0..1000 {
            for item in &keys {
                let auth_ret = super::authenticate_via_agent(
                    &mut agent,
                    &item,
                    &super::Challenge::Random,
                    super::sign_verify::SignatureRequirements {
                        user_presence: true,
                        user_verification: false,
                    },
                );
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

        let verify_content = "verify-required ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUV\n";
        let verify_entries =
            super::auth_keys::parse_content_of_authorized_keys(&verify_content.to_string())
                .unwrap();
        assert_eq!(verify_entries.len(), 1);
        assert!(verify_entries[0].verify_required);
        assert!(verify_entries[0].requires_user_verification());

        // A key that is not listed is rejected.
        let other =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILNwZPJqdxsO6ahniFpVqNbT9ACXHSDpF5XLkrRU9dUX\n";
        let other = super::auth_keys::parse_content_of_authorized_keys(&other.to_string()).unwrap();
        assert!(super::is_key_authorized(&other[0].pubkey, &entries).is_none());
    }

    #[test]
    fn sshagent_request_auth() {
        init_log();
        let sock = std::env::var("SSH_AUTH_SOCK").unwrap();
        let mut agent = AgentClient::new_env(&sock, unsafe { libc::getuid() }).unwrap();
        let keys = agent.list_identities().unwrap();
        assert!(keys.len() > 0);
        let req = super::request::Request::collect("root", None, Some("sudo".to_string())).unwrap();
        let session_id = req
            .session_id(&super::sign_verify::gen_challenge().unwrap())
            .unwrap();
        let challenge = super::Challenge::PamSshAgentAuth(req, session_id);
        for item in &keys {
            let auth_ret = super::authenticate_via_agent(
                &mut agent,
                &item,
                &challenge,
                super::sign_verify::SignatureRequirements {
                    user_presence: true,
                    user_verification: false,
                },
            );
            assert!(auth_ret.is_ok());
        }
    }

    #[test]
    fn cue_style_parsing() {
        use pam::constants::{PAM_ERROR_MSG, PAM_TEXT_INFO};
        assert_eq!(
            super::CueStyle::parse("error_msg"),
            Some(super::CueStyle::ErrorMsg)
        );
        assert_eq!(
            super::CueStyle::parse("info_msg"),
            Some(super::CueStyle::InfoMsg)
        );
        assert_eq!(super::CueStyle::parse(""), None);
        assert_eq!(super::CueStyle::parse("error"), None);
        assert_eq!(
            super::CueStyle::ErrorMsg.message_style(),
            PAM_ERROR_MSG
        );
        assert_eq!(super::CueStyle::InfoMsg.message_style(), PAM_TEXT_INFO);
    }
}
