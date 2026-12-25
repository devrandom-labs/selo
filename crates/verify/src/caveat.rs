//! Capability caveats as a bounded meet semilattice: what a grant allows, how two grants
//! combine, and whether a child grant stays within its parent.
//!
//! Every collection is held in one canonical normal form, so `==` is semantic equality and
//! [`CaveatSet::meet`] is idempotent, commutative and associative under it.

use alloc::string::{String, ToString};
use core::cmp::Ordering;

use keri_codec::{JsonObjectView, JsonValueView};
use keri_events::Identifier;
use smallvec::SmallVec;

use crate::qualified_text::{identifier_text, parse_identifier};

/// Maximum audiences one minted caveat may name.
pub const MAX_CAVEAT_AUDIENCES: usize = 16;

/// Maximum resource prefixes one minted caveat may name.
pub const MAX_CAVEAT_PREFIXES: usize = 16;

/// Maximum numeric ceilings one minted caveat may name.
pub const MAX_CAVEAT_CEILINGS: usize = 16;

/// Set of operations, one bit each.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct OpBitmask {
    /// Raw operation bits.
    pub bits: u64,
}

impl OpBitmask {
    /// Name the operations set in `bits`.
    #[must_use]
    pub const fn new(bits: u64) -> Self {
        Self { bits }
    }
}

/// Whether a [`ResourcePrefix`] covers a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixRelation {
    /// The prefix covers the path.
    Dominates,
    /// The prefix does not cover the path.
    Disjoint,
}

/// Outcome of screening a resource path for traversal tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PathScreening {
    Clean,
    Forbidden,
}

/// Percent-encoded `.`, `/`, `\` and NUL, matched without regard to case.
const FORBIDDEN_ESCAPES: [&[u8]; 4] = [b"%2e", b"%2f", b"%5c", b"%00"];

/// Refuse a path that is empty or that a downstream resolver could read as another path.
fn screen_resource_path(path: &str) -> PathScreening {
    let escaped = path.as_bytes().windows(3).any(|window| {
        FORBIDDEN_ESCAPES
            .iter()
            .any(|escape| window.eq_ignore_ascii_case(escape))
    });
    let raw = path.chars().any(|c| c == '\\' || c.is_control());
    let dotted = path.split('/').any(|segment| matches!(segment, "." | ".."));
    if path.is_empty() || path.contains("//") || escaped || raw || dotted {
        PathScreening::Forbidden
    } else {
        PathScreening::Clean
    }
}

/// Resource path prefix free of traversal tokens.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ResourcePrefix {
    prefix: String,
}

impl ResourcePrefix {
    /// Admit `raw` as a resource prefix.
    ///
    /// # Errors
    /// Returns [`CaveatDecodeError::InvalidResourcePrefix`] if `raw` is empty, has a `.` or
    /// `..` segment, or holds `//`, a backslash, a control character, or a percent-encoded
    /// `.`, `/`, `\` or NUL.
    pub fn parse(raw: &str) -> Result<Self, CaveatDecodeError> {
        match screen_resource_path(raw) {
            PathScreening::Clean => Ok(Self {
                prefix: String::from(raw),
            }),
            PathScreening::Forbidden => Err(CaveatDecodeError::InvalidResourcePrefix),
        }
    }

    /// The prefix text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.prefix
    }

    /// Relate `child` to this prefix at a path-segment edge: `child` is covered if it equals
    /// this prefix, or extends it past a `/` that ends the prefix or follows it.
    #[must_use]
    pub fn compare_prefix(&self, child: &str) -> PrefixRelation {
        match child.strip_prefix(self.as_str()) {
            Some(rest)
                if rest.is_empty() || rest.starts_with('/') || self.prefix.ends_with('/') =>
            {
                PrefixRelation::Dominates
            }
            _ => PrefixRelation::Disjoint,
        }
    }
}

/// Audiences in canonical order without duplicates. The empty set admits no audience.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudienceSet {
    members: SmallVec<[Identifier<'static>; 4]>,
}

impl AudienceSet {
    /// Sort `items` by their qualified Base64 text and drop duplicates.
    #[must_use]
    pub fn from_identifiers(items: impl IntoIterator<Item = Identifier<'static>>) -> Self {
        let mut members: SmallVec<[Identifier<'static>; 4]> = items.into_iter().collect();
        members.sort_by_cached_key(identifier_text);
        members.dedup();
        Self { members }
    }

    /// The audiences in canonical order.
    #[must_use]
    pub fn as_slice(&self) -> &[Identifier<'static>] {
        &self.members
    }

    /// Whether no audience is admitted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Filtering keeps the canonical order, so the result needs no renormalization.
    fn intersect(&self, other: &Self) -> Self {
        Self {
            members: self
                .members
                .iter()
                .filter(|member| other.members.contains(member))
                .cloned()
                .collect(),
        }
    }
}

/// Audiences a grant may be exercised toward.
#[derive(Clone, Debug, Eq, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "a caveat set holds one scope by value, and boxing the audiences would allocate for every restricted grant"
)]
pub enum AudienceScope {
    /// Every audience.
    Any,
    /// Only the listed audiences.
    Restricted {
        /// Admitted audiences.
        allowed: AudienceSet,
    },
}

impl AudienceScope {
    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Any, scope) | (scope, Self::Any) => scope.clone(),
            (Self::Restricted { allowed: left }, Self::Restricted { allowed: right }) => {
                Self::Restricted {
                    allowed: left.intersect(right),
                }
            }
        }
    }

    fn admit(&self, audience: &Identifier<'static>) -> Result<(), CaveatDenial> {
        match self {
            Self::Restricted { allowed } if !allowed.members.contains(audience) => {
                Err(CaveatDenial::AudienceDenied)
            }
            Self::Any | Self::Restricted { .. } => Ok(()),
        }
    }
}

/// Resource prefixes in canonical order, none covered by another. The empty set admits no
/// resource.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrefixSet {
    prefixes: SmallVec<[ResourcePrefix; 4]>,
}

impl PrefixSet {
    /// Sort `items` and drop every prefix another one covers.
    #[must_use]
    pub fn from_prefixes(items: impl IntoIterator<Item = ResourcePrefix>) -> Self {
        let mut candidates: SmallVec<[ResourcePrefix; 4]> = items.into_iter().collect();
        candidates.sort_unstable();
        let mut prefixes: SmallVec<[ResourcePrefix; 4]> = SmallVec::new();
        // A covering prefix is a string prefix of what it covers, so it sorts first.
        for candidate in candidates {
            if covering(&prefixes, candidate.as_str()).is_none() {
                prefixes.push(candidate);
            }
        }
        Self { prefixes }
    }

    /// The prefixes in canonical order.
    #[must_use]
    pub fn as_slice(&self) -> &[ResourcePrefix] {
        &self.prefixes
    }

    /// Whether no resource is admitted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// Two prefixes share a path only if one covers the other, so the intersection is the
    /// covered prefix of every comparable pair.
    fn intersect(&self, other: &Self) -> Self {
        let narrowed_by = |outer: &Self, inner: &Self| -> SmallVec<[ResourcePrefix; 4]> {
            inner
                .prefixes
                .iter()
                .filter(|prefix| covering(&outer.prefixes, prefix.as_str()).is_some())
                .cloned()
                .collect()
        };
        Self::from_prefixes(
            narrowed_by(self, other)
                .into_iter()
                .chain(narrowed_by(other, self)),
        )
    }
}

fn covering<'p>(prefixes: &'p [ResourcePrefix], path: &str) -> Option<&'p ResourcePrefix> {
    prefixes
        .iter()
        .find(|prefix| prefix.compare_prefix(path) == PrefixRelation::Dominates)
}

/// Resources a grant may be exercised on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResourceScope {
    /// Every resource.
    Unrestricted,
    /// Only resources one of the prefixes covers.
    Prefixes {
        /// Admitted prefixes.
        allowed: PrefixSet,
    },
}

impl ResourceScope {
    fn meet(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Unrestricted, scope) | (scope, Self::Unrestricted) => scope.clone(),
            (Self::Prefixes { allowed: left }, Self::Prefixes { allowed: right }) => {
                Self::Prefixes {
                    allowed: left.intersect(right),
                }
            }
        }
    }

    fn admit(&self, path: &str) -> Result<(), CaveatDenial> {
        match self {
            Self::Prefixes { allowed } if covering(&allowed.prefixes, path).is_none() => {
                Err(CaveatDenial::ResourceDenied)
            }
            Self::Unrestricted | Self::Prefixes { .. } => Ok(()),
        }
    }
}

/// Upper bound on spending in one dimension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NumericCeiling {
    /// Dimension name in ASCII, padded with trailing NULs.
    pub dimension_key: [u8; 16],
    /// Largest amount allowed.
    pub max_value: u64,
}

impl NumericCeiling {
    /// Bound `dimension` by `max_value`.
    ///
    /// # Errors
    /// Returns [`CaveatDecodeError::InvalidDimensionKey`] if `dimension` is empty, longer
    /// than 16 bytes, or holds anything but visible ASCII.
    pub fn from_name(dimension: &str, max_value: u64) -> Result<Self, CaveatDecodeError> {
        if dimension.is_empty() || !dimension.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(CaveatDecodeError::InvalidDimensionKey);
        }
        let mut dimension_key = [0_u8; 16];
        dimension_key
            .get_mut(..dimension.len())
            .ok_or(CaveatDecodeError::InvalidDimensionKey)?
            .copy_from_slice(dimension.as_bytes());
        Ok(Self {
            dimension_key,
            max_value,
        })
    }

    /// The dimension name without its padding, or `None` if the key does not hold one.
    #[must_use]
    pub fn dimension_name(&self) -> Option<&str> {
        let end = self
            .dimension_key
            .iter()
            .rposition(|byte| *byte != 0)
            .and_then(|last| last.checked_add(1))?;
        let name = self.dimension_key.get(..end)?;
        name.iter()
            .all(u8::is_ascii_graphic)
            .then(|| core::str::from_utf8(name).ok())
            .flatten()
    }
}

/// Ceilings in ascending dimension order, one per dimension. A dimension without a ceiling
/// is unbounded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CeilingSet {
    entries: SmallVec<[NumericCeiling; 4]>,
}

impl CeilingSet {
    /// Sort `items` by dimension key.
    ///
    /// # Errors
    /// Returns [`CaveatDecodeError::DuplicateCeilingDimension`] if two ceilings share a
    /// dimension.
    pub fn try_from_ceilings(
        items: impl IntoIterator<Item = NumericCeiling>,
    ) -> Result<Self, CaveatDecodeError> {
        let mut entries: SmallVec<[NumericCeiling; 4]> = items.into_iter().collect();
        entries.sort_unstable_by_key(|entry| entry.dimension_key);
        let repeated = entries
            .iter()
            .zip(entries.iter().skip(1))
            .any(|(left, right)| left.dimension_key == right.dimension_key);
        if repeated {
            return Err(CaveatDecodeError::DuplicateCeilingDimension);
        }
        Ok(Self { entries })
    }

    /// The ceilings in ascending dimension order.
    #[must_use]
    pub fn as_slice(&self) -> &[NumericCeiling] {
        &self.entries
    }

    /// Whether every dimension is unbounded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Merge the two sorted sets by dimension, keeping the lower bound of a shared one.
    fn meet(&self, other: &Self) -> Self {
        let mut left = self.entries.iter().copied().peekable();
        let mut right = other.entries.iter().copied().peekable();
        let merged = core::iter::from_fn(|| {
            let order = match (left.peek(), right.peek()) {
                (Some(l), Some(r)) => l.dimension_key.cmp(&r.dimension_key),
                (Some(_), None) => Ordering::Less,
                (None, _) => Ordering::Greater,
            };
            match order {
                Ordering::Less => left.next(),
                Ordering::Greater => right.next(),
                Ordering::Equal => left.next().zip(right.next()).map(|(l, r)| NumericCeiling {
                    dimension_key: l.dimension_key,
                    max_value: l.max_value.min(r.max_value),
                }),
            }
        });
        Self {
            entries: merged.collect(),
        }
    }

    /// Spends in one dimension count together, so splitting an amount cannot pass a ceiling
    /// the whole amount would exceed.
    fn admit(&self, spends: &[CeilingSpend]) -> Result<(), CaveatDenial> {
        self.entries.iter().try_for_each(|entry| {
            spends
                .iter()
                .filter(|spend| spend.dimension_key == entry.dimension_key)
                .try_fold(0_u64, |total, spend| {
                    total.checked_add(spend.requested_amount)
                })
                .filter(|total| *total <= entry.max_value)
                .map(|_total| ())
                .ok_or(CaveatDenial::CeilingExceeded)
        })
    }
}

/// Operations, time window and delegation depth of a [`CaveatSet`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CaveatCore {
    /// Operations the grant allows.
    pub allowed_ops: OpBitmask,
    /// First second, in Unix time, at which the grant holds.
    pub not_before_unix_s: u64,
    /// First second, in Unix time, at which the grant no longer holds.
    pub expires_at_unix_s: u64,
    /// Number of times the grant may still be passed on.
    pub remaining_delegation_depth: u8,
}

impl CaveatCore {
    /// The widest core both `self` and `other` allow.
    #[must_use]
    pub const fn meet(self, other: Self) -> Self {
        Self {
            allowed_ops: OpBitmask::new(self.allowed_ops.bits & other.allowed_ops.bits),
            not_before_unix_s: self.not_before_unix_s.saturating_add(
                other
                    .not_before_unix_s
                    .saturating_sub(self.not_before_unix_s),
            ),
            expires_at_unix_s: self.expires_at_unix_s.wrapping_sub(
                self.expires_at_unix_s
                    .saturating_sub(other.expires_at_unix_s),
            ),
            remaining_delegation_depth: self.remaining_delegation_depth.wrapping_sub(
                self.remaining_delegation_depth
                    .saturating_sub(other.remaining_delegation_depth),
            ),
        }
    }

    /// Return `child` if it is passed on from `self` within its depth, operations and window.
    ///
    /// # Errors
    /// - [`AttenuationViolation::DepthExhausted`] if `self` may not be passed on.
    /// - [`AttenuationViolation::DepthNotDecreased`] if `child` keeps or raises the depth.
    /// - [`AttenuationViolation::AuthorityWidened`] if `child` adds an operation or extends
    ///   the window.
    pub const fn verify_attenuation(self, child: Self) -> Result<Self, AttenuationViolation> {
        if self.remaining_delegation_depth == 0 {
            return Err(AttenuationViolation::DepthExhausted);
        }
        if child.remaining_delegation_depth >= self.remaining_delegation_depth {
            return Err(AttenuationViolation::DepthNotDecreased);
        }
        if child.allowed_ops.bits & !self.allowed_ops.bits != 0
            || child.not_before_unix_s < self.not_before_unix_s
            || child.expires_at_unix_s > self.expires_at_unix_s
        {
            return Err(AttenuationViolation::AuthorityWidened);
        }
        Ok(child)
    }

    /// Judge `eval_unix_s` against the half-open window `[not_before, expires_at)`.
    pub(crate) const fn admit_time(self, eval_unix_s: u64) -> Result<(), CaveatDenial> {
        if eval_unix_s < self.not_before_unix_s {
            return Err(CaveatDenial::NotYetValid);
        }
        if eval_unix_s >= self.expires_at_unix_s {
            return Err(CaveatDenial::Expired);
        }
        Ok(())
    }

    const fn admit_ops(self, required: OpBitmask) -> Result<(), CaveatDenial> {
        if required.bits == 0 || self.allowed_ops.bits & required.bits != required.bits {
            Err(CaveatDenial::OperationDenied)
        } else {
            Ok(())
        }
    }
}

/// Everything a capability grant restricts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaveatSet {
    audiences: AudienceScope,
    resources: ResourceScope,
    ceilings: CeilingSet,
    core: CaveatCore,
}

/// Amount a request would spend in one dimension.
pub struct CeilingSpend {
    /// Dimension name in ASCII, padded with trailing NULs.
    pub dimension_key: [u8; 16],
    /// Amount requested.
    pub requested_amount: u64,
}

/// One request judged by [`CaveatSet::evaluate`].
pub struct AuthorizationQuery<'a> {
    /// Audience the grant is exercised toward.
    pub target_audience: &'a Identifier<'static>,
    /// Resource path acted on.
    pub target_resource_path: &'a str,
    /// Operations performed; at least one is required.
    pub required_ops: OpBitmask,
    /// Amounts spent. Amounts in one dimension are added up.
    pub requested_spends: &'a [CeilingSpend],
    /// Evaluation time in Unix seconds.
    pub eval_unix_s: u64,
}

impl CaveatSet {
    /// Combine scopes, ceilings and core.
    #[must_use]
    pub fn new(
        audiences: AudienceScope,
        resources: ResourceScope,
        ceilings: CeilingSet,
        core: CaveatCore,
    ) -> Self {
        Self {
            audiences,
            resources,
            ceilings,
            core,
        }
    }

    /// Refuse a caveat no request could ever satisfy, or one larger than the wire bound.
    ///
    /// [`Self::meet`] may still produce such a caveat: it is the grant that denies everything.
    ///
    /// # Errors
    /// Returns [`CaveatDecodeError::EmptyOrInvertedOnMint`] for no operations, a window that
    /// does not open, or an empty scope, and [`CaveatDecodeError::BudgetExceeded`] for a
    /// collection of more than 16 entries.
    pub fn validate_for_mint(&self) -> Result<(), CaveatDecodeError> {
        let audiences = match &self.audiences {
            AudienceScope::Any => None,
            AudienceScope::Restricted { allowed } => Some(allowed.members.len()),
        };
        let resources = match &self.resources {
            ResourceScope::Unrestricted => None,
            ResourceScope::Prefixes { allowed } => Some(allowed.prefixes.len()),
        };
        if self.core.allowed_ops.bits == 0
            || self.core.not_before_unix_s >= self.core.expires_at_unix_s
            || audiences == Some(0)
            || resources == Some(0)
        {
            return Err(CaveatDecodeError::EmptyOrInvertedOnMint);
        }
        if audiences > Some(MAX_CAVEAT_AUDIENCES)
            || resources > Some(MAX_CAVEAT_PREFIXES)
            || self.ceilings.entries.len() > MAX_CAVEAT_CEILINGS
        {
            return Err(CaveatDecodeError::BudgetExceeded);
        }
        Ok(())
    }

    /// Audiences the grant admits.
    #[must_use]
    pub fn audiences(&self) -> &AudienceScope {
        &self.audiences
    }

    /// Resources the grant admits.
    #[must_use]
    pub fn resources(&self) -> &ResourceScope {
        &self.resources
    }

    /// Spending ceilings.
    #[must_use]
    pub fn ceilings(&self) -> &CeilingSet {
        &self.ceilings
    }

    /// Operations, window and depth.
    #[must_use]
    pub const fn core(&self) -> CaveatCore {
        self.core
    }

    /// Operations the grant allows.
    #[must_use]
    pub const fn allowed_ops(&self) -> OpBitmask {
        self.core.allowed_ops
    }

    /// First second at which the grant holds.
    #[must_use]
    pub const fn not_before_unix_s(&self) -> u64 {
        self.core.not_before_unix_s
    }

    /// First second at which the grant no longer holds.
    #[must_use]
    pub const fn expires_at_unix_s(&self) -> u64 {
        self.core.expires_at_unix_s
    }

    /// Number of times the grant may still be passed on.
    #[must_use]
    pub const fn remaining_delegation_depth(&self) -> u8 {
        self.core.remaining_delegation_depth
    }

    /// The widest caveat both `self` and `other` allow.
    ///
    /// Total: disjoint scopes or windows give a caveat that denies every request.
    #[must_use]
    pub fn meet(&self, other: &Self) -> Self {
        Self {
            audiences: self.audiences.meet(&other.audiences),
            resources: self.resources.meet(&other.resources),
            ceilings: self.ceilings.meet(&other.ceilings),
            core: self.core.meet(other.core),
        }
    }

    /// Read the `"caveats"` member of an ACDC attribute block. `Ok(None)` means the member
    /// is absent.
    ///
    /// An omitted `audiences` or `resources` leaves that scope open, and an omitted
    /// `ceilings` bounds no dimension. The other members are required.
    ///
    /// # Errors
    /// Returns the [`CaveatDecodeError`] naming the first malformed, unknown, oversized or
    /// unsatisfiable part.
    pub fn from_attributes_view(
        attributes: &JsonObjectView,
    ) -> Result<Option<Self>, CaveatDecodeError> {
        attributes
            .get(member::CAVEATS)
            .map(|value| {
                value
                    .as_object()
                    .ok_or(CaveatDecodeError::MalformedField)
                    .and_then(Self::from_view)
            })
            .transpose()
    }

    fn from_view(view: &JsonObjectView) -> Result<Self, CaveatDecodeError> {
        refuse_unknown_members(view, &member::CAVEAT_MEMBERS)?;
        let audiences = decode_entries(view, member::AUDIENCES, MAX_CAVEAT_AUDIENCES, |entry| {
            entry
                .as_str()
                .and_then(parse_identifier)
                .ok_or(CaveatDecodeError::MalformedField)
        })?
        .map_or(AudienceScope::Any, |items| AudienceScope::Restricted {
            allowed: AudienceSet::from_identifiers(items),
        });
        let resources = decode_entries(view, member::RESOURCES, MAX_CAVEAT_PREFIXES, |entry| {
            entry
                .as_str()
                .ok_or(CaveatDecodeError::MalformedField)
                .and_then(ResourcePrefix::parse)
        })?
        .map_or(ResourceScope::Unrestricted, |items| {
            ResourceScope::Prefixes {
                allowed: PrefixSet::from_prefixes(items),
            }
        });
        let ceilings = decode_entries(view, member::CEILINGS, MAX_CAVEAT_CEILINGS, decode_ceiling)?
            .unwrap_or_default();
        let caveats = Self::new(
            audiences,
            resources,
            CeilingSet::try_from_ceilings(ceilings)?,
            CaveatCore {
                allowed_ops: OpBitmask::new(required_u64(view, member::ALLOWED_OPS)?),
                not_before_unix_s: required_u64(view, member::NOT_BEFORE)?,
                expires_at_unix_s: required_u64(view, member::EXPIRES_AT)?,
                remaining_delegation_depth: u8::try_from(required_u64(view, member::DEPTH)?)
                    .ok()
                    .ok_or(CaveatDecodeError::MalformedField)?,
            },
        );
        caveats.validate_for_mint()?;
        Ok(caveats)
    }

    /// Render the canonical JSON object that is the value of the `"caveats"` member.
    ///
    /// # Errors
    /// Returns the errors of [`Self::validate_for_mint`], and
    /// [`CaveatDecodeError::InvalidDimensionKey`] if a ceiling's key names no dimension.
    pub fn encode_json_value(&self) -> Result<String, CaveatDecodeError> {
        self.validate_for_mint()?;
        let mut json = String::from("{");
        if let AudienceScope::Restricted { allowed } = &self.audiences {
            let texts = allowed.members.iter().map(identifier_text);
            push_array(&mut json, member::AUDIENCES, texts, |out, text| {
                push_string(out, &text);
            });
        }
        if let ResourceScope::Prefixes { allowed } = &self.resources {
            push_array(
                &mut json,
                member::RESOURCES,
                allowed.prefixes.iter(),
                |out, prefix| push_string(out, prefix.as_str()),
            );
        }
        if !self.ceilings.is_empty() {
            let named = self
                .ceilings
                .entries
                .iter()
                .map(|entry| {
                    entry
                        .dimension_name()
                        .map(|name| NamedCeiling {
                            name,
                            max_value: entry.max_value,
                        })
                        .ok_or(CaveatDecodeError::InvalidDimensionKey)
                })
                .collect::<Result<SmallVec<[NamedCeiling<'_>; 4]>, CaveatDecodeError>>()?;
            push_array(&mut json, member::CEILINGS, named, |out, ceiling| {
                ceiling.push_json(out);
            });
        }
        push_core(&mut json, self.core);
        json.push('}');
        Ok(json)
    }

    /// Judge one request against every restriction.
    ///
    /// # Errors
    /// Returns the first [`CaveatDenial`] in the order path form, time, audience, resource,
    /// operations, ceilings.
    pub fn evaluate(&self, query: &AuthorizationQuery<'_>) -> Result<(), CaveatDenial> {
        if screen_resource_path(query.target_resource_path) == PathScreening::Forbidden {
            return Err(CaveatDenial::MalformedTargetResource);
        }
        self.core.admit_time(query.eval_unix_s)?;
        self.audiences.admit(query.target_audience)?;
        self.resources.admit(query.target_resource_path)?;
        self.core.admit_ops(query.required_ops)?;
        self.ceilings.admit(query.requested_spends)
    }
}

/// Return `child` if it is passed on from `parent` without widening any dimension.
///
/// # Errors
/// Returns the errors of [`CaveatCore::verify_attenuation`], and
/// [`AttenuationViolation::AuthorityWidened`] if `child` widens the audiences, resources or
/// ceilings.
pub fn verify_edge_attenuation(
    parent: &CaveatSet,
    child: &CaveatSet,
) -> Result<CaveatSet, AttenuationViolation> {
    parent.core.verify_attenuation(child.core)?;
    if parent.meet(child) == *child {
        Ok(child.clone())
    } else {
        Err(AttenuationViolation::AuthorityWidened)
    }
}

/// Why caveats could not be read or minted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CaveatDecodeError {
    /// A member is missing or has the wrong type.
    #[error("malformed caveat field or type")]
    MalformedField,
    /// A member is not part of the caveat vocabulary.
    #[error("unknown caveat field")]
    UnknownField,
    /// Two ceilings bound one dimension.
    #[error("duplicate ceiling dimension key")]
    DuplicateCeilingDimension,
    /// A resource prefix could be read as another path.
    #[error("resource prefix is empty or contains forbidden traversal characters")]
    InvalidResourcePrefix,
    /// A dimension name does not fit the key.
    #[error("dimension key must be non-empty ASCII up to 16 bytes")]
    InvalidDimensionKey,
    /// A collection is larger than the wire bound.
    #[error("caveat collection exceeds 16-entry bound")]
    BudgetExceeded,
    /// No request could satisfy the caveat.
    #[error("minted caveat has empty scope, zero operations, or inverted time window")]
    EmptyOrInvertedOnMint,
}

/// Why a request is outside a caveat.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CaveatDenial {
    /// The target path could be read as another path.
    #[error("target resource path is malformed or contains traversal tokens")]
    MalformedTargetResource,
    /// The window has not opened.
    #[error("credential caveat window is not yet active")]
    NotYetValid,
    /// The window has closed.
    #[error("credential caveat window has expired")]
    Expired,
    /// The audience is not admitted.
    #[error("target audience is outside allowed audience scope")]
    AudienceDenied,
    /// No admitted prefix covers the target path.
    #[error("target resource path is outside allowed prefix scope")]
    ResourceDenied,
    /// An operation is not allowed, or none was requested.
    #[error("requested operation bitmask is empty or outside allowed operations")]
    OperationDenied,
    /// The amount requested in a dimension is above its ceiling.
    #[error("requested numeric spend exceeds ceiling")]
    CeilingExceeded,
}

/// How a child caveat escapes its parent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum AttenuationViolation {
    /// The parent may not be passed on.
    #[error("parent delegation depth is exhausted (0)")]
    DepthExhausted,
    /// The child may be passed on as often as its parent.
    #[error("child delegation depth did not strictly decrease below parent")]
    DepthNotDecreased,
    /// The child allows something its parent does not.
    #[error("child caveat widens parent authority along one or more dimensions")]
    AuthorityWidened,
}

/// Wire spellings of the caveat members.
mod member {
    pub(super) const CAVEATS: &str = "caveats";
    pub(super) const AUDIENCES: &str = "audiences";
    pub(super) const RESOURCES: &str = "resources";
    pub(super) const CEILINGS: &str = "ceilings";
    pub(super) const ALLOWED_OPS: &str = "allowed_ops";
    pub(super) const NOT_BEFORE: &str = "not_before_unix_s";
    pub(super) const EXPIRES_AT: &str = "expires_at_unix_s";
    pub(super) const DEPTH: &str = "remaining_delegation_depth";
    pub(super) const DIMENSION: &str = "dimension";
    pub(super) const MAX_VALUE: &str = "max_value";
    pub(super) const CAVEAT_MEMBERS: [&str; 7] = [
        AUDIENCES,
        RESOURCES,
        CEILINGS,
        ALLOWED_OPS,
        NOT_BEFORE,
        EXPIRES_AT,
        DEPTH,
    ];
}

fn refuse_unknown_members(view: &JsonObjectView, known: &[&str]) -> Result<(), CaveatDecodeError> {
    if view.iter().all(|(key, _)| known.contains(&key)) {
        Ok(())
    } else {
        Err(CaveatDecodeError::UnknownField)
    }
}

fn required_u64(view: &JsonObjectView, key: &str) -> Result<u64, CaveatDecodeError> {
    view.get_u64(key).ok_or(CaveatDecodeError::MalformedField)
}

/// Decode the array under `key`, refusing one longer than `limit` before reading any entry.
fn decode_entries<T>(
    view: &JsonObjectView,
    key: &str,
    limit: usize,
    decode: impl Fn(&JsonValueView) -> Result<T, CaveatDecodeError>,
) -> Result<Option<SmallVec<[T; 4]>>, CaveatDecodeError> {
    let Some(value) = view.get(key) else {
        return Ok(None);
    };
    let entries = value.as_array().ok_or(CaveatDecodeError::MalformedField)?;
    if entries.len() > limit {
        return Err(CaveatDecodeError::BudgetExceeded);
    }
    entries
        .iter()
        .map(decode)
        .collect::<Result<_, _>>()
        .map(Some)
}

fn decode_ceiling(value: &JsonValueView) -> Result<NumericCeiling, CaveatDecodeError> {
    let view = value.as_object().ok_or(CaveatDecodeError::MalformedField)?;
    refuse_unknown_members(view, &[member::DIMENSION, member::MAX_VALUE])?;
    let dimension = view
        .get_str(member::DIMENSION)
        .ok_or(CaveatDecodeError::MalformedField)?;
    NumericCeiling::from_name(dimension, required_u64(view, member::MAX_VALUE)?)
}

struct NamedCeiling<'a> {
    name: &'a str,
    max_value: u64,
}

impl NamedCeiling<'_> {
    fn push_json(&self, out: &mut String) {
        out.push('{');
        push_key(out, member::DIMENSION);
        push_string(out, self.name);
        out.push(',');
        push_key(out, member::MAX_VALUE);
        push_number(out, self.max_value);
        out.push('}');
    }
}

fn push_core(out: &mut String, core: CaveatCore) {
    push_key(out, member::ALLOWED_OPS);
    push_number(out, core.allowed_ops.bits);
    out.push(',');
    push_key(out, member::NOT_BEFORE);
    push_number(out, core.not_before_unix_s);
    out.push(',');
    push_key(out, member::EXPIRES_AT);
    push_number(out, core.expires_at_unix_s);
    out.push(',');
    push_key(out, member::DEPTH);
    push_number(out, u64::from(core.remaining_delegation_depth));
}

/// Append `"key":[…],`; the caller always writes another member after it.
fn push_array<T>(
    out: &mut String,
    key: &str,
    items: impl IntoIterator<Item = T>,
    push_item: impl Fn(&mut String, T),
) {
    push_key(out, key);
    out.push('[');
    for (position, item) in items.into_iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        push_item(out, item);
    }
    out.push_str("],");
}

fn push_key(out: &mut String, key: &str) {
    push_string(out, key);
    out.push(':');
}

/// Caveat text holds no control character, so only `"` and `\` need escaping.
fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

fn push_number(out: &mut String, value: u64) {
    out.push_str(&value.to_string());
}
