use byteorder::{BigEndian, ReadBytesExt};
use log::*;
use multisock::{SocketAddr, Stream};
use ssh_agent::proto;
use ssh_agent::proto::public_key::PublicKey;
use ssh_agent::proto::signature;
use ssh_agent::proto::{from_bytes, to_bytes, Message};

use std::fs;
use std::io::{Read, Write};
// use std::mem::size_of;
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;

use super::error::RsshErr;

type ErrType = Box<dyn std::error::Error>;

#[derive(Debug, Clone, Copy)]
enum AddressSource {
    /// An address set by the administrator in the PAM configuration. It is
    /// trusted and may be either a TCP or a Unix socket address.
    Admin,
    /// `SSH_AUTH_SOCK` from the environment. Only an absolute Unix socket
    /// owned by this uid is accepted.
    Env { expected_uid: u32 },
}

pub struct AgentClient<'a> {
    addr: &'a str,
    source: AddressSource,
    stream: Option<Stream>,
}

static NET_RETRY_CNT: u32 = 3;

/// Validates an agent path that came from `SSH_AUTH_SOCK`. The caller must
/// already have established the expected uid (normally the invoking user).
fn validate_env_agent_socket(addr: &str, expected_uid: u32) -> Result<(), ErrType> {
    if !addr.starts_with('/') {
        return Err(RsshErr::AgentAddrErr(format!(
            "`{}` is not an absolute Unix socket path",
            addr
        ))
        .into_ptr());
    }
    let meta = fs::metadata(addr).map_err(|e| {
        RsshErr::AgentAddrErr(format!("cannot inspect `{}`: {}", addr, e)).into_ptr()
    })?;
    if !meta.file_type().is_socket() {
        return Err(RsshErr::AgentAddrErr(format!("`{}` is not a Unix socket", addr)).into_ptr());
    }
    if meta.uid() != expected_uid {
        return Err(RsshErr::AgentOwnerErr {
            path: addr.to_string(),
            expected_uid,
            actual_uid: meta.uid(),
        }
        .into_ptr());
    }
    Ok(())
}

/// Temporarily changes the credential used for filesystem access checks,
/// restoring it when dropped. On Linux this is the (thread-local) fsuid, so it
/// does not change the effective uid of other threads. Elsewhere it is the
/// effective uid.
struct CredentialGuard {
    original: libc::uid_t,
    changed: bool,
}

#[cfg(target_os = "linux")]
fn current_credential() -> libc::uid_t {
    // setfsuid(-1) returns the current fsuid without changing it.
    (unsafe { libc::setfsuid(u32::MAX) }) as libc::uid_t
}

#[cfg(target_os = "linux")]
fn set_credential(uid: libc::uid_t) -> bool {
    unsafe { libc::setfsuid(uid) };
    current_credential() == uid
}

#[cfg(not(target_os = "linux"))]
fn current_credential() -> libc::uid_t {
    unsafe { libc::geteuid() }
}

#[cfg(not(target_os = "linux"))]
fn set_credential(uid: libc::uid_t) -> bool {
    unsafe { libc::seteuid(uid) == 0 }
}

impl CredentialGuard {
    fn new(target: libc::uid_t) -> Result<Self, ErrType> {
        let original = current_credential();
        if original == target {
            return Ok(Self {
                original,
                changed: false,
            });
        }
        if !set_credential(target) {
            let _ = set_credential(original);
            return Err(RsshErr::AgentCredentialErr(format!(
                "switching filesystem/effective uid to {} failed",
                target
            ))
            .into_ptr());
        }
        Ok(Self {
            original,
            changed: true,
        })
    }

    fn restore(mut self) -> Result<(), ErrType> {
        if self.changed {
            if !set_credential(self.original) {
                return Err(RsshErr::AgentCredentialErr(format!(
                    "restoring filesystem/effective uid {} failed",
                    self.original
                ))
                .into_ptr());
            }
            self.changed = false;
        }
        Ok(())
    }
}

impl Drop for CredentialGuard {
    fn drop(&mut self) {
        if self.changed {
            if !set_credential(self.original) {
                error!(
                    "Failed to restore filesystem/effective uid {}",
                    self.original
                );
            }
        }
    }
}

impl<'a> AgentClient<'a> {
    /// An agent address from the PAM configuration. The administrator is
    /// trusted, so this keeps the historical TCP/Unix behaviour.
    pub fn new_admin(addr: &'a str) -> AgentClient<'a> {
        AgentClient {
            addr,
            source: AddressSource::Admin,
            stream: None,
        }
    }

    /// An agent address from `SSH_AUTH_SOCK`. It must be an absolute Unix
    /// socket owned by `expected_uid`; the connection is made with that credential.
    pub fn new_env(addr: &'a str, expected_uid: u32) -> Result<AgentClient<'a>, ErrType> {
        validate_env_agent_socket(addr, expected_uid)?;
        Ok(AgentClient {
            addr,
            source: AddressSource::Env { expected_uid },
            stream: None,
        })
    }

    fn read_message(stream: &mut Stream) -> Result<Message, ErrType> {
        let length = stream.read_u32::<BigEndian>()? as usize;
        debug!("read_message len={}", length);
        let mut buffer: Vec<u8> = vec![0; length as usize];
        stream.read_exact(buffer.as_mut_slice())?;
        trace!("Read {} bytes: {:02X?}", buffer.len(), buffer);
        let msg: Message = from_bytes(buffer.as_slice())?;
        Ok(msg)
    }

    fn write_message(stream: &mut Stream, msg: &Message) -> Result<(), ErrType> {
        let mut bytes = to_bytes(&to_bytes(msg)?)?;
        stream.write_all(&mut bytes)?;
        trace!("Written {} bytes: {:02X?}", bytes.len(), bytes);
        Ok(())
    }

    fn connect(&mut self) -> Result<(), ErrType> {
        if let Some(ref mut s) = self.stream {
            let _ = s.shutdown(Shutdown::Both);
            self.stream = None;
        }

        let stream = match self.source {
            AddressSource::Env { expected_uid } => {
                validate_env_agent_socket(self.addr, expected_uid)?;
                let sockaddr = SocketAddr::Unix(PathBuf::from(self.addr));
                let guard = CredentialGuard::new(expected_uid as libc::uid_t)?;
                let result = Stream::connect(&sockaddr);
                guard.restore()?;
                result?
            }
            AddressSource::Admin => {
                let addr = if self.addr.starts_with('/') {
                    String::from("unix:") + self.addr
                } else {
                    String::from(self.addr)
                };
                let sockaddr: SocketAddr = addr.parse()?;
                Stream::connect(&sockaddr)?
            }
        };

        self.stream = Some(stream);
        info!("Connected to {:?}", self.addr);
        Ok(())
    }

    fn call_agent_once(&mut self, cmd: &Message) -> Result<Message, ErrType> {
        if self.stream.is_none() {
            self.connect()?;
        }
        let sock = self.stream.as_mut().unwrap();
        Self::write_message(sock, cmd)?;
        Self::read_message(sock)
    }

    fn call_agent(&mut self, cmd: &Message, retry: u32) -> Result<Message, ErrType> {
        let mut ret: Result<Message, ErrType> = Err(RsshErr::RetryLT1Err.into_ptr());
        for _i in 0..retry {
            ret = self.call_agent_once(cmd);
            if let Ok(val) = ret {
                return Ok(val);
            }
        }
        ret
    }

    pub fn list_identities(&mut self) -> Result<Vec<PublicKey>, ErrType> {
        let msg = self.call_agent(&Message::RequestIdentities, NET_RETRY_CNT)?;
        if let Message::IdentitiesAnswer(keys) = msg {
            if keys.len() == 0 {
                info!("Please add keys to ssh-agent")
            }
            let mut result = vec![];
            for item in keys {
                debug!(
                    "list_identities: {:02X?} ({})",
                    item.pubkey_blob, item.comment
                );
                if let Ok(pubkey) = from_bytes(&item.pubkey_blob) {
                    result.push(pubkey);
                }
            }
            Ok(result)
        } else {
            Err(RsshErr::InvalidRspErr.into_ptr())
        }
    }

    pub fn sign_data<'b>(
        &mut self,
        data: &'b [u8],
        pubkey: &'b PublicKey,
    ) -> Result<Vec<u8>, ErrType> {
        let mut flags = 0u32;
        match pubkey {
            PublicKey::Rsa(_) => flags = signature::RSA_SHA2_256,
            _ => {}
        }
        let args = proto::SignRequest {
            pubkey_blob: to_bytes(pubkey)?,
            data: data.to_vec(),
            flags,
        };
        let msg = self.call_agent(&Message::SignRequest(args), NET_RETRY_CNT)?;
        if let Message::Failure = msg {
            return Err(RsshErr::AgentFailureErr.into_ptr());
        }
        if let Message::SignResponse(val) = msg {
            // println!("signature payload: {:?}", val);
            // if let Ok(mut file) = std::fs::File::create("sign.bin") {
            //     file.write_all(&val);
            // }
            Ok(val)
        } else {
            Err(RsshErr::InvalidRspErr.into_ptr())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;

    fn make_socket(name: &str) -> (PathBuf, PathBuf, UnixListener) {
        let dir = std::env::temp_dir().join(format!("pam_rssh_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.sock");
        let listener = UnixListener::bind(&path).unwrap();
        (dir, path, listener)
    }

    #[test]
    fn rejects_non_unix_env_addresses() {
        for addr in [
            "127.0.0.1:1234",
            "unix:/tmp/pam_rssh_agent.sock",
            "agent.sock",
            "/tmp/pam_rssh_no_such_agent.sock",
        ] {
            let result = AgentClient::new_env(addr, 0);
            assert!(result.is_err(), "accepted invalid SSH_AUTH_SOCK `{}`", addr);
        }
    }

    #[test]
    fn rejects_env_socket_with_wrong_owner() {
        let (dir, path, _listener) = make_socket("agent_owner");
        let uid = fs::metadata(&path).unwrap().uid();
        let result = AgentClient::new_env(path.to_str().unwrap(), uid.wrapping_add(1));
        let accepted = result.is_ok();
        drop(result);
        fs::remove_dir_all(dir).ok();
        assert!(!accepted, "accepted a socket owned by another uid");
    }

    #[test]
    fn rejects_non_socket_env_path() {
        let dir = std::env::temp_dir().join(format!("pam_rssh_agent_file_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("not-a-socket");
        fs::write(&file, b"x").unwrap();
        let uid = fs::metadata(&file).unwrap().uid();
        let result = AgentClient::new_env(file.to_str().unwrap(), uid);
        let accepted = result.is_ok();
        drop(result);
        fs::remove_dir_all(dir).ok();
        assert!(!accepted, "accepted a non-socket SSH_AUTH_SOCK");
    }

    #[test]
    fn connects_to_env_socket_and_restores_credential() {
        let (dir, path, _listener) = make_socket("agent_connect");
        let uid = fs::metadata(&path).unwrap().uid();
        let before = current_credential();
        let mut client = AgentClient::new_env(path.to_str().unwrap(), uid).unwrap();
        client.connect().unwrap();
        assert_eq!(current_credential(), before);
        drop(client);
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn admin_address_still_supports_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut client = AgentClient::new_admin(&addr);
        client.connect().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn env_connection_drops_credential_and_restores() {
        use crate::passwd;
        use std::ffi::CString;
        use std::os::unix::fs::PermissionsExt;

        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: not running as root");
            return;
        }
        let nobody = match passwd::from_name("nobody").unwrap() {
            Some(user) => user,
            None => return,
        };

        let (dir, path, _listener) = make_socket("agent_drop");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let cpath = CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(
            unsafe { libc::chown(cpath.as_ptr(), nobody.uid, nobody.gid) },
            0
        );

        let before = current_credential();
        let guard = CredentialGuard::new(nobody.uid).unwrap();
        assert_eq!(current_credential(), nobody.uid);
        guard.restore().unwrap();
        assert_eq!(current_credential(), before);

        let mut client = AgentClient::new_env(path.to_str().unwrap(), nobody.uid).unwrap();
        client.connect().unwrap();
        assert_eq!(current_credential(), before);
        drop(client);
        fs::remove_dir_all(dir).ok();
    }
}
