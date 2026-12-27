//! Out-of-process PKCS#11 signing sidecar for Selo witness nodes.
//!
//! A vendor PKCS#11 module is a C library that can crash or hang the process that loads it.
//! This sidecar loads it in a process of its own and answers
//! [`KmsWireRequest`](selo_core::KmsWireRequest)s over a Unix domain socket that only the user
//! running both processes can open.

mod key_material;
mod pin;
mod refusal;
mod serve;
mod session;
mod socket;
mod token;

use std::ffi::OsString;
use std::io;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command, value_parser};

pub use crate::key_material::KeyMaterialRefusal;
use crate::pin::read_pin_file;
pub use crate::refusal::{TokenRefusal, with_causes};
use crate::serve::serve_until_stopped;
use crate::session::{ModuleLogin, TokenChoice};
use crate::socket::SocketPlace;
use crate::token::TokenSigner;

/// Socket the sidecar listens on when `--socket` is omitted.
pub const DEFAULT_SOCKET_PATH: &str = "/run/selo/kms.sock";

/// Most clients connected at once when `--max-clients` is omitted.
pub const DEFAULT_MAX_CLIENTS: &str = "32";

/// Everything one run of the sidecar is told on its command line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pkcs11SidecarConfig {
    /// Vendor PKCS#11 module to load.
    pub module_path: PathBuf,
    /// Slot holding the token, when the token is named by its slot.
    pub slot_id: Option<u64>,
    /// Label of the token, when the token is named by its label.
    pub token_label: Option<String>,
    /// File holding the user PIN, readable by its owner only.
    pub pin_file: PathBuf,
    /// Labels of the keys the sidecar signs with. When empty, it signs with any key of the token.
    pub key_labels: Vec<String>,
    /// Unix domain socket to listen on.
    pub socket_path: PathBuf,
    /// Most clients connected at once.
    pub max_clients: NonZeroUsize,
}

/// Why the sidecar did not start, or stopped.
#[derive(Debug, thiserror::Error)]
pub enum Pkcs11SidecarError {
    /// The command line asks for help or the version, or does not parse.
    #[error(transparent)]
    CommandLine(#[from] clap::Error),
    /// The PIN file was not read.
    #[error("the PIN file `{path}` was not read")]
    PinFile {
        /// The PIN file.
        path: PathBuf,
        /// Why it was not read.
        #[source]
        source: io::Error,
    },
    /// The PIN file is another user's.
    #[error("the PIN file `{path}` is owned by user {owner}, not by the sidecar's user")]
    PinFileOwner {
        /// The PIN file.
        path: PathBuf,
        /// The user owning it.
        owner: u32,
    },
    /// Others than its owner may open the PIN file.
    #[error("the PIN file `{path}` has mode {mode:04o}, and must be 0600")]
    PinFilePermissions {
        /// The PIN file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The folder of the socket is another user's.
    #[error("the socket folder `{path}` is owned by user {owner}, not by the sidecar's user")]
    SocketFolderOwner {
        /// The folder holding the socket.
        path: PathBuf,
        /// The user owning it.
        owner: u32,
    },
    /// Others than its owner may enter the folder of the socket.
    #[error("the socket folder `{path}` has mode {mode:04o}, and must be 0700")]
    SocketFolderPermissions {
        /// The folder holding the socket.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The socket was not opened, or failed while it was served.
    #[error("the socket `{path}` failed")]
    Socket {
        /// The socket.
        path: PathBuf,
        /// Why it failed.
        #[source]
        source: io::Error,
    },
    /// The PKCS#11 module refused an operation.
    #[error("the PKCS#11 module failed")]
    Module(#[from] cryptoki::error::Error),
    /// No initialized token is the one the command line names.
    #[error("no initialized token has {token}")]
    TokenNotFound {
        /// The slot or label the command line names.
        token: String,
    },
    /// The token does not sign with a key the command line names.
    #[error("the token does not sign with the configured key `{label}`")]
    KeyLabel {
        /// The label the command line names.
        label: String,
        /// Why it does not.
        #[source]
        source: TokenRefusal,
    },
    /// The command line names the token neither by slot nor by label.
    #[error("the command line names no token")]
    NoToken,
}

/// The sidecar's command line.
#[must_use]
pub fn build_cli_command() -> Command {
    Command::new("selo-kms-pkcs11")
        .version(env!("CARGO_PKG_VERSION"))
        .about("PKCS#11 signing sidecar for Selo witness nodes, served over a Unix domain socket")
        .args(token_args())
        .group(
            ArgGroup::new("token")
                .args(["slot", "token_label"])
                .required(true),
        )
        .args(socket_args())
}

fn token_args() -> [Arg; 5] {
    [
        Arg::new("module")
            .long("module")
            .env("SELO_KMS_PKCS11_MODULE")
            .required(true)
            .value_parser(value_parser!(PathBuf))
            .help("Vendor PKCS#11 module (shared library) to load"),
        Arg::new("slot")
            .long("slot")
            .value_parser(value_parser!(u64))
            .help("Slot holding the token"),
        Arg::new("token_label")
            .long("token-label")
            .help("Label of the token, instead of its slot"),
        Arg::new("pin_file")
            .long("pin-file")
            .env("SELO_KMS_PKCS11_PIN_FILE")
            .required(true)
            .value_parser(value_parser!(PathBuf))
            .help("File holding the user PIN, with mode 0600"),
        Arg::new("key_label")
            .long("key-label")
            .action(ArgAction::Append)
            .help("Repeatable label of a key to sign with, which the token must hold (any key of the token when omitted)"),
    ]
}

fn socket_args() -> [Arg; 2] {
    [
        Arg::new("socket")
            .long("socket")
            .env("SELO_KMS_PKCS11_SOCKET")
            .default_value(DEFAULT_SOCKET_PATH)
            .value_parser(value_parser!(PathBuf))
            .help("Unix domain socket to listen on, in a folder with mode 0700"),
        Arg::new("max_clients")
            .long("max-clients")
            .default_value(DEFAULT_MAX_CLIENTS)
            .value_parser(value_parser!(NonZeroUsize))
            .help("Most clients connected at once"),
    ]
}

/// Read the sidecar's configuration from `args`, whose first item is the program's name.
///
/// # Errors
/// Returns [`Pkcs11SidecarError::CommandLine`] if `args` do not parse, and also if they ask for
/// the help text or the version, which [`clap::Error::exit`] prints as a success.
pub fn parse_cli_args<I, T>(args: I) -> Result<Pkcs11SidecarConfig, Pkcs11SidecarError>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = build_cli_command().try_get_matches_from(args)?;
    Ok(Pkcs11SidecarConfig {
        module_path: required(&matches, "module")?,
        slot_id: matches.get_one("slot").copied(),
        token_label: matches.get_one("token_label").cloned(),
        pin_file: required(&matches, "pin_file")?,
        key_labels: matches
            .get_many("key_label")
            .map(|labels| labels.cloned().collect())
            .unwrap_or_default(),
        socket_path: required(&matches, "socket")?,
        max_clients: required(&matches, "max_clients")?,
    })
}

/// The value of the argument `id`, which the command line requires or gives a default.
fn required<T: Clone + Send + Sync + 'static>(
    matches: &ArgMatches,
    id: &str,
) -> Result<T, clap::Error> {
    matches
        .get_one(id)
        .cloned()
        .ok_or_else(|| clap::Error::new(clap::error::ErrorKind::MissingRequiredArgument))
}

/// Load the PKCS#11 module and answer signing requests on the socket until told to stop by
/// `SIGTERM` or `SIGINT`, then remove the socket.
///
/// The PIN file is read and checked before anything else, and may be removed once the socket is
/// open: the PIN is kept in memory, to log in again when the token loses the session, and
/// zeroed when the sidecar stops. The socket's folder is created `0700` when missing, and
/// refused when it is another user's or others may enter it. The socket is bound only once the
/// token is known to sign with every configured key.
///
/// # Errors
/// Returns [`Pkcs11SidecarError::PinFile`], [`Pkcs11SidecarError::PinFileOwner`] or
/// [`Pkcs11SidecarError::PinFilePermissions`] for a missing, foreign or shared PIN file,
/// [`Pkcs11SidecarError::SocketFolderOwner`] or
/// [`Pkcs11SidecarError::SocketFolderPermissions`] for a folder of another user or one others
/// may enter, [`Pkcs11SidecarError::Socket`] when the socket path holds another file or does
/// not bind, [`Pkcs11SidecarError::TokenNotFound`] or [`Pkcs11SidecarError::Module`] when the
/// token does not open, and [`Pkcs11SidecarError::KeyLabel`] when it does not sign with a
/// configured key.
pub async fn serve_pkcs11_uds(config: Pkcs11SidecarConfig) -> Result<(), Pkcs11SidecarError> {
    let pin = read_pin_file(&config.pin_file)?;
    let place = SocketPlace::prepare(&config.socket_path)?;
    let token = match (config.slot_id, config.token_label.as_deref()) {
        (Some(slot), _) => TokenChoice::Slot(slot),
        (None, Some(label)) => TokenChoice::Label(label),
        (None, None) => return Err(Pkcs11SidecarError::NoToken),
    };
    let login = ModuleLogin::load(&config.module_path, &token, pin)?;
    let signer = TokenSigner::open(login, config.key_labels)?;
    let socket = place.bind().await?;
    let served = serve_until_stopped(&socket, &signer, config.max_clients).await;
    let closed = socket.close();
    served.map_err(|source| Pkcs11SidecarError::Socket {
        path: config.socket_path,
        source,
    })?;
    closed
}
