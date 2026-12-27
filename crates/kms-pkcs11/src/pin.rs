//! Reading the user PIN from a file only its owner may open.

use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use cryptoki::types::AuthPin;
use rustix::process::geteuid;
use zeroize::Zeroizing;

use crate::Pkcs11SidecarError;

/// The permission bits that let others than the owner read, write or enter a file.
pub(crate) const OTHERS_BITS: u32 = 0o077;

/// The permission bits of a file mode: the access bits and the set-id and sticky bits.
pub(crate) const PERMISSION_BITS: u32 = 0o7777;

/// Read the PIN `path` holds, refusing a file of another user or one others may open.
///
/// The checks are made on the opened file, so a file put in its place meanwhile is not read.
/// The bytes read are zeroed when this returns: only the [`AuthPin`], which zeroes itself on
/// drop, holds the PIN afterwards.
pub(crate) fn read_pin_file(path: &Path) -> Result<AuthPin, Pkcs11SidecarError> {
    let unread = |source| Pkcs11SidecarError::PinFile {
        path: path.to_path_buf(),
        source,
    };
    let mut file = File::open(path).map_err(unread)?;
    let metadata = file.metadata().map_err(unread)?;
    if metadata.uid() != geteuid().as_raw() {
        return Err(Pkcs11SidecarError::PinFileOwner {
            path: path.to_path_buf(),
            owner: metadata.uid(),
        });
    }
    let mode = metadata.permissions().mode() & PERMISSION_BITS;
    if mode & OTHERS_BITS != 0 {
        return Err(Pkcs11SidecarError::PinFilePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    let mut held = Zeroizing::new(String::new());
    file.read_to_string(&mut held).map_err(unread)?;
    Ok(AuthPin::from(held.trim()))
}
