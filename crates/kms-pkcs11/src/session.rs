//! Logging in to a token, and the few operations of a logged-in session the sidecar uses.

use std::path::Path;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Function, Pkcs11};
use cryptoki::error::{Error as TokenError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;

use crate::Pkcs11SidecarError;

/// Which token to sign with, as the command line names it.
pub(crate) enum TokenChoice<'config> {
    /// The token in this slot.
    Slot(u64),
    /// The token with this label.
    Label(&'config str),
}

/// A session the user is logged in to.
pub(crate) trait TokenSession {
    /// Names one object of the token within the session.
    type Object: Copy;

    /// The first object of `class` held under `label`.
    fn find(&self, class: ObjectClass, label: &str) -> Result<Option<Self::Object>, TokenError>;

    /// The `wanted` attributes of `object`, without those the object does not have.
    fn attributes(
        &self,
        object: Self::Object,
        wanted: &[AttributeType],
    ) -> Result<Vec<Attribute>, TokenError>;

    /// The signature of `message` with the private key `key`.
    fn sign(
        &self,
        mechanism: &Mechanism<'_>,
        key: Self::Object,
        message: &[u8],
    ) -> Result<Vec<u8>, TokenError>;

    /// Check that the user is still logged in.
    ///
    /// # Errors
    /// Fails with [`RvError::UserNotLoggedIn`] when the session answers but the user is not
    /// logged in to it.
    fn check_logged_in(&self) -> Result<(), TokenError>;
}

/// Opens sessions the user is logged in to.
pub(crate) trait TokenLogin {
    /// The session a login opens.
    type Session: TokenSession;

    /// Open a read-only session, and log the user in.
    fn log_in(&self) -> Result<Self::Session, TokenError>;

    /// Where the keys are held, for an operator to read.
    fn slot_description(&self) -> &str;
}

/// The loaded module, the slot of the chosen token, and the PIN its user logs in with.
///
/// The PIN stays in memory while the sidecar runs, so that a lost session can be opened again
/// after the PIN file is gone. [`AuthPin`] zeroes it on drop and never prints it.
pub(crate) struct ModuleLogin {
    pkcs11: Pkcs11,
    slot: Slot,
    slot_description: String,
    pin: AuthPin,
}

impl ModuleLogin {
    /// Load `module`, and find the slot of the chosen token.
    pub(crate) fn load(
        module: &Path,
        token: &TokenChoice<'_>,
        pin: AuthPin,
    ) -> Result<Self, Pkcs11SidecarError> {
        let pkcs11 = Pkcs11::new(module)?;
        pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        let slot = find_slot(&pkcs11, token)?;
        let slot_description = describe_slot(&pkcs11, slot)?;
        Ok(Self {
            pkcs11,
            slot,
            slot_description,
            pin,
        })
    }
}

impl TokenLogin for ModuleLogin {
    type Session = Session;

    fn log_in(&self) -> Result<Session, TokenError> {
        let session = self.pkcs11.open_ro_session(self.slot)?;
        match session.login(UserType::User, Some(&self.pin)) {
            // Every session of a process shares the user's login (PKCS #11 v3.0, section 5.6.8).
            Ok(()) | Err(TokenError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(session),
            Err(refused) => Err(refused),
        }
    }

    fn slot_description(&self) -> &str {
        &self.slot_description
    }
}

impl TokenSession for Session {
    type Object = ObjectHandle;

    fn find(&self, class: ObjectClass, label: &str) -> Result<Option<ObjectHandle>, TokenError> {
        self.find_objects(&[
            Attribute::Class(class),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .map(|found| found.into_iter().next())
    }

    fn attributes(
        &self,
        object: ObjectHandle,
        wanted: &[AttributeType],
    ) -> Result<Vec<Attribute>, TokenError> {
        self.get_attributes(object, wanted)
    }

    fn sign(
        &self,
        mechanism: &Mechanism<'_>,
        key: ObjectHandle,
        message: &[u8],
    ) -> Result<Vec<u8>, TokenError> {
        Self::sign(self, mechanism, key, message)
    }

    fn check_logged_in(&self) -> Result<(), TokenError> {
        match self.get_session_info()?.session_state() {
            SessionState::RoUser | SessionState::RwUser => Ok(()),
            SessionState::RoPublic | SessionState::RwPublic | SessionState::RwSecurityOfficer => {
                Err(TokenError::Pkcs11(
                    RvError::UserNotLoggedIn,
                    Function::GetSessionInfo,
                ))
            }
        }
    }
}

/// The slot holding the chosen token.
fn find_slot(pkcs11: &Pkcs11, token: &TokenChoice<'_>) -> Result<Slot, Pkcs11SidecarError> {
    let slots = pkcs11.get_slots_with_initialized_token()?;
    let found = match token {
        TokenChoice::Slot(id) => slots.into_iter().find(|slot| slot.id() == *id),
        TokenChoice::Label(label) => slots.into_iter().find(|slot| {
            pkcs11
                .get_token_info(*slot)
                .is_ok_and(|info| info.label().trim() == *label)
        }),
    };
    found.ok_or_else(|| Pkcs11SidecarError::TokenNotFound {
        token: match token {
            TokenChoice::Slot(id) => format!("slot {id}"),
            TokenChoice::Label(label) => format!("label `{label}`"),
        },
    })
}

/// Where the key is held, for an operator to read.
fn describe_slot(pkcs11: &Pkcs11, slot: Slot) -> Result<String, Pkcs11SidecarError> {
    let slot_info = pkcs11.get_slot_info(slot)?;
    let token_info = pkcs11.get_token_info(slot)?;
    Ok(format!(
        "slot {} ({}), token `{}`",
        slot.id(),
        slot_info.slot_description().trim(),
        token_info.label().trim()
    ))
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::error::Error;
    use std::fs;
    use std::process::Command;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn module_login_resolves_slot_id_describes_token_and_verifies_login_state()
    -> Result<(), Box<dyn Error>> {
        if env::var_os("SELO_KMS_SESSION_UNIT_ISOLATED").is_none() {
            let temp = TempDir::new()?;
            let tokens = temp.path().join("tokens");
            fs::create_dir_all(&tokens)?;
            let conf = temp.path().join("softhsm2.conf");
            fs::write(
                &conf,
                format!(
                    "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                    tokens.display()
                ),
            )?;
            let init = Command::new("softhsm2-util")
                .env("SOFTHSM2_CONF", &conf)
                .args([
                    "--init-token",
                    "--free",
                    "--label",
                    "unit-slot-token",
                    "--so-pin",
                    "87654321",
                    "--pin",
                    "654321",
                ])
                .status()?;
            assert!(init.success(), "softhsm2-util --init-token must succeed");
            let child = Command::new(env::current_exe()?)
                .env("SELO_KMS_SESSION_UNIT_ISOLATED", "1")
                .env("SOFTHSM2_CONF", &conf)
                .args([
                    "--exact",
                    "session::tests::module_login_resolves_slot_id_describes_token_and_verifies_login_state",
                    "--nocapture",
                ])
                .status()?;
            assert!(child.success(), "isolated SoftHSM session unit test failed");
            return Ok(());
        }
        let module_path = Path::new(
            &env::var("SOFTHSM2_MODULE")
                .map_err(|_missing| "SOFTHSM2_MODULE must be set in nix develop")?,
        )
        .to_path_buf();

        let login = ModuleLogin::load(
            &module_path,
            &TokenChoice::Label("unit-slot-token"),
            AuthPin::new("654321".into()),
        )?;
        let actual_slot_id = login.slot.id();
        let description = login.slot_description().to_owned();
        assert!(
            description.contains(&format!("slot {actual_slot_id}"))
                && description.contains("unit-slot-token"),
            "slot_description must include slot id and token label, got: {description}"
        );

        let found = find_slot(&login.pkcs11, &TokenChoice::Slot(actual_slot_id))?;
        assert_eq!(found, login.slot);
        let missing = find_slot(
            &login.pkcs11,
            &TokenChoice::Slot(actual_slot_id.wrapping_add(999_999)),
        );
        assert!(
            matches!(missing, Err(Pkcs11SidecarError::TokenNotFound { .. })),
            "mismatched slot id must return TokenNotFound, got {missing:?}"
        );

        let public_session = login.pkcs11.open_ro_session(login.slot)?;
        let unlogged = TokenSession::check_logged_in(&public_session);
        assert!(
            matches!(
                unlogged,
                Err(TokenError::Pkcs11(RvError::UserNotLoggedIn, _))
            ),
            "RoPublic session must fail check_logged_in, got {unlogged:?}"
        );
        drop(public_session);

        let logged_in = login.log_in()?;
        TokenSession::check_logged_in(&logged_in)?;
        let _ = logged_in.logout();
        Ok(())
    }
}
