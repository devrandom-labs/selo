//! The Unix domain socket: a folder only its owner enters, a socket only its owner opens, and
//! peers that run as the sidecar's own user.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};

use rustix::process::geteuid;
use tokio::net::{UnixListener, UnixStream};

use crate::Pkcs11SidecarError;
use crate::pin::{OTHERS_BITS, PERMISSION_BITS};

/// Mode of the folder the sidecar creates for its socket.
const FOLDER_MODE: u32 = 0o700;

/// Mode of the socket once it is bound.
const SOCKET_MODE: u32 = 0o600;

/// A socket path whose folder is this user's and only they may enter, and where no other file stands.
pub(crate) struct SocketPlace {
    path: PathBuf,
}

impl SocketPlace {
    /// Check, creating the folder when it is missing, that `path` may hold the socket.
    ///
    /// A file that is not a socket is never removed: it is reported, and stays as it was.
    pub(crate) fn prepare(path: &Path) -> Result<Self, Pkcs11SidecarError> {
        let failed = |source| socket_fault(path, source);
        let folder = path
            .parent()
            .filter(|folder| !folder.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !folder.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(FOLDER_MODE)
                .create(folder)
                .map_err(failed)?;
        }
        let folder_meta = fs::symlink_metadata(folder).map_err(failed)?;
        if !folder_meta.is_dir() {
            return Err(failed(io::Error::new(
                io::ErrorKind::NotADirectory,
                "the socket folder is not a folder",
            )));
        }
        if folder_meta.uid() != geteuid().as_raw() {
            return Err(Pkcs11SidecarError::SocketFolderOwner {
                path: folder.to_path_buf(),
                owner: folder_meta.uid(),
            });
        }
        let mode = folder_meta.permissions().mode() & PERMISSION_BITS;
        if mode & OTHERS_BITS != 0 {
            return Err(Pkcs11SidecarError::SocketFolderPermissions {
                path: folder.to_path_buf(),
                mode,
            });
        }
        match fs::symlink_metadata(path) {
            Ok(standing) if !standing.file_type().is_socket() => Err(failed(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a file that is not a socket stands at the socket path",
            ))),
            Ok(_) | Err(_) => Ok(Self {
                path: path.to_path_buf(),
            }),
        }
    }

    /// Bind the socket, replacing a socket no sidecar listens on any more, and let only its
    /// owner open it.
    pub(crate) async fn bind(self) -> Result<BoundSocket, Pkcs11SidecarError> {
        let failed = |source| socket_fault(&self.path, source);
        if let Ok(standing) = fs::symlink_metadata(&self.path)
            && standing.file_type().is_socket()
        {
            if UnixStream::connect(&self.path).await.is_ok() {
                return Err(failed(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another process listens on the socket",
                )));
            }
            fs::remove_file(&self.path).map_err(failed)?;
        }
        let listener = UnixListener::bind(&self.path).map_err(failed)?;
        fs::set_permissions(&self.path, Permissions::from_mode(SOCKET_MODE)).map_err(failed)?;
        Ok(BoundSocket {
            listener,
            path: self.path,
        })
    }
}

/// The listening socket. Dropping it does not remove the socket file; [`Self::close`] does.
pub(crate) struct BoundSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl BoundSocket {
    /// The listener peers connect to.
    pub(crate) const fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// Stop listening and remove the socket file.
    pub(crate) fn close(self) -> Result<(), Pkcs11SidecarError> {
        let Self { listener, path } = self;
        drop(listener);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(gone) if gone.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(socket_fault(&path, source)),
        }
    }
}

/// Whether the peer of `stream` runs as the user this process runs as.
pub(crate) fn is_own_user(stream: &UnixStream) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|peer| peer.uid() == geteuid().as_raw())
}

fn socket_fault(path: &Path, source: io::Error) -> Pkcs11SidecarError {
    Pkcs11SidecarError::Socket {
        path: path.to_path_buf(),
        source,
    }
}
