//! The fixed rules section (`r`) of the two designated aliases schemas.

use keri_codec::JsonObjectView;

/// One clause of a designated aliases rules section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesignatedAliasesClause {
    /// Member of the rules section that holds the clause.
    pub name: &'static str,
    /// Text its schema fixes for the clause (`l`).
    pub text: &'static str,
}

const ALIAS_DESIGNATION: DesignatedAliasesClause = DesignatedAliasesClause {
    name: "aliasDesignation",
    text: "The issuer of this ACDC designates the identifiers in the ids field as the only allowed namespaced aliases of the issuer's AID.",
};
const USAGE_DISCLAIMER: DesignatedAliasesClause = DesignatedAliasesClause {
    name: "usageDisclaimer",
    text: "This attestation only asserts designated aliases of the controller of the AID, that the AID controlled namespaced alias has been designated by the controller. It does not assert that the controller of this AID has control over the infrastructure or anything else related to the namespace other than the included AID.",
};
const ISSUANCE_DISCLAIMER: DesignatedAliasesClause = DesignatedAliasesClause {
    name: "issuanceDisclaimer",
    text: "All information in a valid and non-revoked alias designation assertion is accurate as of the date specified.",
};
/// "assertioin" is spelled as in the official schema, which fixes this text with `const`.
const PRIVACY_DISCLAIMER: DesignatedAliasesClause = DesignatedAliasesClause {
    name: "privacyDisclaimer",
    text: "This assertioin has been blinded with the UUID field, making this exchange of designated aliases private. Therefore, the assertion should be used in a privacy-preserving manner and the information should not be shared with any other party.",
};
const TERMS_OF_USE: DesignatedAliasesClause = DesignatedAliasesClause {
    name: "termsOfUse",
    text: "Designated aliases of the AID must only be used in a manner consistent with the expressed intent of the AID controller.",
};

/// A disclosed rules section is not the one its schema fixes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("designated aliases rules differ from the clauses the schema fixes")]
pub struct AlteredDesignatedAliasesRules;

/// The clauses one of the designated aliases schemas fixes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DesignatedAliasesRules {
    clauses: &'static [DesignatedAliasesClause],
}

impl DesignatedAliasesRules {
    /// Rules of the public attestation.
    pub const PUBLIC: Self = Self {
        clauses: &[
            ALIAS_DESIGNATION,
            USAGE_DISCLAIMER,
            ISSUANCE_DISCLAIMER,
            TERMS_OF_USE,
        ],
    };

    /// Rules of the private attestation.
    pub const PRIVATE: Self = Self {
        clauses: &[
            ALIAS_DESIGNATION,
            USAGE_DISCLAIMER,
            ISSUANCE_DISCLAIMER,
            PRIVACY_DISCLAIMER,
            TERMS_OF_USE,
        ],
    };

    /// The clauses in schema order.
    #[must_use]
    pub const fn clauses(self) -> &'static [DesignatedAliasesClause] {
        self.clauses
    }

    /// Require `section`, a disclosed rules section, to hold its SAID (`d`), exactly these
    /// clauses and nothing else.
    ///
    /// # Errors
    /// Returns [`AlteredDesignatedAliasesRules`] if a member is missing, added or altered.
    pub fn check(self, section: &JsonObjectView) -> Result<(), AlteredDesignatedAliasesRules> {
        let intact = self.clauses.iter().all(|clause| {
            section
                .get_object(clause.name)
                .is_some_and(|stated| stated.len() == 1 && stated.get_str("l") == Some(clause.text))
        });
        let extra = section
            .iter()
            .any(|(name, _)| name != "d" && !self.clauses.iter().any(|clause| clause.name == name));
        if intact && !extra && section.get_str("d").is_some() {
            Ok(())
        } else {
            Err(AlteredDesignatedAliasesRules)
        }
    }
}
