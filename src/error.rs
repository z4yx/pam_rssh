use std::error::Error;
use std::fmt::Formatter;
use std::fmt::{Display, Result};

#[derive(Debug)]
pub enum RsshErr {
    FileReadErr(String),
    ParsePubkeyErr,
    AgentFailureErr,
    SignVerifyErr,
    InvalidSigErr,
    RetryLT1Err,
    InvalidRspErr,
    GetUserErr,
    UsernameDecodeErr,
    GetHomeErr,
    GetUidErr,
    CmdExitErr(Option<i32>),
    CmdOutputDecodeErr,
    CmdPathErr(String),
    CmdUntrustedErr(String),
    CredentialErr(String),
    AgentAddrErr(String),
    AgentOwnerErr {
        path: String,
        expected_uid: u32,
        actual_uid: u32,
    },
    AgentCredentialErr(String),
    AuthorizedKeyOptionErr(String),
    InvalidLogLvlErr,
    OptNameErr(String),
    OptValEmptyErr(String),
    OptVarErr(String),
    SendPromptErr,
    CmdlineTooLongErr(usize),
    ChallengeErr(String),
    CueStyleErr(String),
}

impl RsshErr {
    pub fn into_ptr(self) -> Box<Self> {
        Box::new(self)
    }
}

macro_rules! S {
    ($s:expr) => {
        String::from($s)
    };
}

impl Display for RsshErr {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let msg = match self {
            RsshErr::FileReadErr(name) => format!("Failed to read `{}`", name),
            RsshErr::ParsePubkeyErr => S!("Failed to parse the public key"),
            RsshErr::AgentFailureErr => S!("SSH-Agent reports failure"),
            RsshErr::SignVerifyErr => S!("Signature verification failed"),
            RsshErr::InvalidSigErr => S!("Invalid signature format"),
            RsshErr::RetryLT1Err => S!("Number of retry is less than one"),
            RsshErr::InvalidRspErr => S!("Invalid type of response"),
            RsshErr::GetUserErr => S!("Failed to get user name"),
            RsshErr::UsernameDecodeErr => S!("Failed to decode the user name"),
            RsshErr::GetHomeErr => S!("Cannot get user's home directory"),
            RsshErr::GetUidErr => S!("Cannot get uid of specified user"),
            RsshErr::CmdExitErr(code) => format!("Command exit code is {}", code.unwrap_or(-1)),
            RsshErr::CmdOutputDecodeErr => S!("Failed to decode the output of command"),
            RsshErr::CmdPathErr(path) => format!("Invalid authorized_keys command path `{}`", path),
            RsshErr::CmdUntrustedErr(reason) => {
                format!("Refusing authorized_keys command: {}", reason)
            }
            RsshErr::CredentialErr(reason) => {
                format!("Failed to set command credentials: {}", reason)
            }
            RsshErr::AgentAddrErr(reason) => format!("Invalid ssh-agent address: {}", reason),
            RsshErr::AgentOwnerErr {
                path,
                expected_uid,
                actual_uid,
            } => format!(
                "ssh-agent socket `{}` is owned by uid {}, expected uid {}",
                path, actual_uid, expected_uid
            ),
            RsshErr::AgentCredentialErr(reason) => {
                format!("Failed to switch user for ssh-agent connection: {}", reason)
            }
            RsshErr::AuthorizedKeyOptionErr(reason) => {
                format!("Unsupported authorized_keys option: {}", reason)
            }
            RsshErr::InvalidLogLvlErr => S!("Invalid log level"),
            RsshErr::OptNameErr(name) => format!("Unknown option name `{}`", name),
            RsshErr::OptValEmptyErr(name) => format!("Value of option `{}` is empty", name),
            RsshErr::OptVarErr(name) => {
                format!("Failed to evaluate variables in option `{}`", name)
            }
            RsshErr::SendPromptErr => S!("Failed to send prompt message"),
            RsshErr::CmdlineTooLongErr(len) => format!(
                "Command line is too long to send to the agent ({} bytes)",
                len
            ),
            RsshErr::ChallengeErr(name) => format!("Unknown challenge `{}`", name),
            RsshErr::CueStyleErr(name) => format!("Unknown cue style `{}`", name),
        };
        f.write_str(&msg)
    }
}

impl Error for RsshErr {}
