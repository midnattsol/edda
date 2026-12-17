//! Centralized Protected Mode state model, zero-downgrade transition helpers,
//! target digest binding (`ProtectionTargetDigest` & `ScopeTargetDigest`),
//! SHA-256 helpers, and stable cross-window entity IDs.

use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::scopes::ScopeRef;

/// Per-tab protection override relative to its parent group (if any).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOverride {
    #[default]
    Inherit,
    Protected,
    Unprotected,
}

/// Source of effective protection for UI tooltips, audit logs, and policy inspection.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionOrigin {
    #[default]
    None,
    TabOverride,
    GroupDefault,
    WorkspaceRule,
    MigratedProfile,
}

/// Resolved effective protection state of a tab, pane, or generic host scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EffectiveProtection {
    pub protected: bool,
    pub origin: ProtectionOrigin,
    pub override_mode: ProtectionOverride,
}

impl Default for EffectiveProtection {
    fn default() -> Self {
        Self {
            protected: false,
            origin: ProtectionOrigin::None,
            override_mode: ProtectionOverride::Inherit,
        }
    }
}

/// Aggregate protection state of a tab group (used for collapsed group indicators).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GroupProtectionSummary {
    None,
    Partial {
        protected_tabs: usize,
        total_tabs: usize,
    },
    Full {
        total_tabs: usize,
    },
}

/// Motion preference for discrete Protected Mode UI transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MotionPreference {
    #[default]
    Auto,
    Reduced,
    Full,
}

impl MotionPreference {
    /// Resolves whether reduced motion should be used without blocking.
    /// In `Auto` mode, reads the startup-cached `EDDA_REDUCED_MOTION` environment variable.
    pub fn is_reduced(self) -> bool {
        match self {
            Self::Auto => cached_reduced_motion_env(),
            Self::Reduced => true,
            Self::Full => false,
        }
    }
}

fn parse_reduced_motion_str(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn cached_reduced_motion_env() -> bool {
    static REDUCED: OnceLock<bool> = OnceLock::new();
    *REDUCED.get_or_init(|| {
        let val = std::env::var("EDDA_REDUCED_MOTION").ok();
        parse_reduced_motion_str(val.as_deref())
    })
}

/// Single-source-of-truth resolver for effective protection.
pub fn resolve_protection(
    override_mode: ProtectionOverride,
    origin_hint: ProtectionOrigin,
    group_default_protected: bool,
) -> EffectiveProtection {
    match override_mode {
        ProtectionOverride::Protected => {
            let origin = match origin_hint {
                ProtectionOrigin::WorkspaceRule | ProtectionOrigin::MigratedProfile => origin_hint,
                ProtectionOrigin::None
                | ProtectionOrigin::TabOverride
                | ProtectionOrigin::GroupDefault => ProtectionOrigin::TabOverride,
            };
            EffectiveProtection {
                protected: true,
                origin,
                override_mode,
            }
        }
        ProtectionOverride::Unprotected => EffectiveProtection {
            protected: false,
            origin: ProtectionOrigin::None,
            override_mode,
        },
        ProtectionOverride::Inherit => {
            if group_default_protected {
                EffectiveProtection {
                    protected: true,
                    origin: ProtectionOrigin::GroupDefault,
                    override_mode,
                }
            } else {
                EffectiveProtection {
                    protected: false,
                    origin: ProtectionOrigin::None,
                    override_mode,
                }
            }
        }
    }
}

/// Summarizes protection across all member tabs of a group.
pub fn summarize_group_protection(
    tabs: impl IntoIterator<Item = EffectiveProtection>,
) -> GroupProtectionSummary {
    let mut total_tabs = 0usize;
    let mut protected_tabs = 0usize;
    for tab in tabs {
        total_tabs += 1;
        if tab.protected {
            protected_tabs += 1;
        }
    }
    if total_tabs == 0 || protected_tabs == 0 {
        GroupProtectionSummary::None
    } else if protected_tabs == total_tabs {
        GroupProtectionSummary::Full { total_tabs }
    } else {
        GroupProtectionSummary::Partial {
            protected_tabs,
            total_tabs,
        }
    }
}

fn preserved_explicit_origin(origin_hint: ProtectionOrigin) -> ProtectionOrigin {
    match origin_hint {
        ProtectionOrigin::WorkspaceRule | ProtectionOrigin::MigratedProfile => origin_hint,
        ProtectionOrigin::None | ProtectionOrigin::TabOverride | ProtectionOrigin::GroupDefault => {
            ProtectionOrigin::TabOverride
        }
    }
}

/// Explicit user toggle ON for a tab's Protected Mode.
pub fn toggle_tab_protection_on(
    group_default_protected: bool,
    origin_hint: ProtectionOrigin,
) -> (ProtectionOverride, ProtectionOrigin) {
    if group_default_protected {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    } else {
        (
            ProtectionOverride::Protected,
            preserved_explicit_origin(origin_hint),
        )
    }
}

/// Explicit user toggle OFF for a tab's Protected Mode.
pub fn toggle_tab_protection_off(
    group_default_protected: bool,
) -> (ProtectionOverride, ProtectionOrigin) {
    if group_default_protected {
        (ProtectionOverride::Unprotected, ProtectionOrigin::None)
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    }
}

/// Materializes effective protection before a tab leaves a group (ungroup, drag out, move out)
/// so protection is never silently downgraded.
pub fn materialize_protection_before_group_leave(
    override_mode: ProtectionOverride,
    origin_hint: ProtectionOrigin,
    source_group_default_protected: bool,
) -> (ProtectionOverride, ProtectionOrigin) {
    let eff = resolve_protection(override_mode, origin_hint, source_group_default_protected);
    if eff.protected {
        (
            ProtectionOverride::Protected,
            preserved_explicit_origin(eff.origin),
        )
    } else if override_mode == ProtectionOverride::Unprotected {
        (ProtectionOverride::Unprotected, ProtectionOrigin::None)
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    }
}

/// Normalizes a tab's protection override when entering a destination group or ungrouped state.
pub fn normalize_protection_on_group_enter(
    override_mode: ProtectionOverride,
    origin_hint: ProtectionOrigin,
    dest_group_default_protected: bool,
) -> (ProtectionOverride, ProtectionOrigin) {
    if dest_group_default_protected {
        match override_mode {
            ProtectionOverride::Inherit => (ProtectionOverride::Inherit, ProtectionOrigin::None),
            ProtectionOverride::Protected => match origin_hint {
                ProtectionOrigin::WorkspaceRule | ProtectionOrigin::MigratedProfile => {
                    (ProtectionOverride::Protected, origin_hint)
                }
                ProtectionOrigin::None
                | ProtectionOrigin::TabOverride
                | ProtectionOrigin::GroupDefault => {
                    (ProtectionOverride::Inherit, ProtectionOrigin::None)
                }
            },
            ProtectionOverride::Unprotected => {
                (ProtectionOverride::Unprotected, ProtectionOrigin::None)
            }
        }
    } else {
        match override_mode {
            ProtectionOverride::Protected => (
                ProtectionOverride::Protected,
                preserved_explicit_origin(origin_hint),
            ),
            ProtectionOverride::Inherit | ProtectionOverride::Unprotected => {
                (ProtectionOverride::Inherit, ProtectionOrigin::None)
            }
        }
    }
}

/// Preserves protection when a group's `default_protected` flag is disabled (`true -> false`).
pub fn materialize_protection_on_group_disable(
    override_mode: ProtectionOverride,
    origin_hint: ProtectionOrigin,
    was_group_default_protected: bool,
) -> (ProtectionOverride, ProtectionOrigin) {
    let eff = resolve_protection(override_mode, origin_hint, was_group_default_protected);
    if eff.protected {
        (
            ProtectionOverride::Protected,
            preserved_explicit_origin(eff.origin),
        )
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    }
}

/// Restores protection when reopening a closed tab or restoring a saved session tab
/// without silent downgrades.
pub fn reopen_protection_for_destination(
    saved_override: ProtectionOverride,
    saved_origin_hint: ProtectionOrigin,
    was_effectively_protected: bool,
    dest_group_default_protected: bool,
) -> (ProtectionOverride, ProtectionOrigin) {
    if was_effectively_protected {
        if dest_group_default_protected {
            match saved_origin_hint {
                ProtectionOrigin::WorkspaceRule | ProtectionOrigin::MigratedProfile => {
                    (ProtectionOverride::Protected, saved_origin_hint)
                }
                ProtectionOrigin::None
                | ProtectionOrigin::TabOverride
                | ProtectionOrigin::GroupDefault => {
                    (ProtectionOverride::Inherit, ProtectionOrigin::None)
                }
            }
        } else {
            (
                ProtectionOverride::Protected,
                preserved_explicit_origin(saved_origin_hint),
            )
        }
    } else if saved_override == ProtectionOverride::Unprotected && dest_group_default_protected {
        (ProtectionOverride::Unprotected, ProtectionOrigin::None)
    } else {
        (ProtectionOverride::Inherit, ProtectionOrigin::None)
    }
}

/// Determines protection for a pane/tab detached into a new tab/window or transferred
/// across windows without silent downgrade.
pub fn detach_protection_for_destination(
    source_effective: EffectiveProtection,
    dest_group_default_protected: bool,
) -> (ProtectionOverride, ProtectionOrigin) {
    if !source_effective.protected {
        return (ProtectionOverride::Inherit, ProtectionOrigin::None);
    }
    if dest_group_default_protected {
        match source_effective.origin {
            ProtectionOrigin::WorkspaceRule | ProtectionOrigin::MigratedProfile => {
                (ProtectionOverride::Protected, source_effective.origin)
            }
            ProtectionOrigin::None
            | ProtectionOrigin::TabOverride
            | ProtectionOrigin::GroupDefault => {
                (ProtectionOverride::Inherit, ProtectionOrigin::None)
            }
        }
    } else {
        (
            ProtectionOverride::Protected,
            preserved_explicit_origin(source_effective.origin),
        )
    }
}

fn encode_protection_fields(buf: &mut Vec<u8>, prot: EffectiveProtection) {
    buf.push(u8::from(prot.protected));
    buf.push(match prot.origin {
        ProtectionOrigin::None => 0,
        ProtectionOrigin::TabOverride => 1,
        ProtectionOrigin::GroupDefault => 2,
        ProtectionOrigin::WorkspaceRule => 3,
        ProtectionOrigin::MigratedProfile => 4,
    });
    buf.push(match prot.override_mode {
        ProtectionOverride::Inherit => 0,
        ProtectionOverride::Protected => 1,
        ProtectionOverride::Unprotected => 2,
    });
}

/// A single target terminal entry included in a canonical `ProtectionTargetDigest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtectionTarget {
    pub window_id: u64,
    pub tab_id: u64,
    pub pane_id: u64,
    pub protection: EffectiveProtection,
}

impl ProtectionTarget {
    /// Projects this Edda window/tab/pane target into a host-agnostic `ScopeRef`.
    pub fn to_scope_ref(&self) -> ScopeRef {
        ScopeRef::terminal(ExternalEntityId::pane(self.window_id, self.pane_id).to_string())
    }
}

/// Canonical SHA-256 digest over sorted targets and monotonic `protection_epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtectionTargetDigest {
    pub epoch: u64,
    pub target_count: usize,
    pub sha256_hex: String,
}

impl ProtectionTargetDigest {
    pub fn compute(epoch: u64, targets: &[ProtectionTarget]) -> Self {
        let mut sorted = targets.to_vec();
        sorted.sort();
        sorted.dedup();

        let mut buf = Vec::with_capacity(16 + sorted.len() * 32);
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        for t in &sorted {
            buf.extend_from_slice(&t.window_id.to_le_bytes());
            buf.extend_from_slice(&t.tab_id.to_le_bytes());
            buf.extend_from_slice(&t.pane_id.to_le_bytes());
            encode_protection_fields(&mut buf, t.protection);
        }

        Self {
            epoch,
            target_count: sorted.len(),
            sha256_hex: sha256_hex(&buf),
        }
    }

    /// Projects Edda `ProtectionTarget`s into a host-agnostic `ScopeTargetDigest`.
    pub fn to_scope_digest(&self, targets: &[ProtectionTarget]) -> ScopeTargetDigest {
        ScopeTargetDigest::from_protection_targets(self.epoch, targets)
    }
}

/// Host-agnostic canonical SHA-256 digest over `(policy_epoch, sorted Vec<(ScopeRef, EffectiveProtection)>)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopeTargetDigest {
    pub epoch: u64,
    pub scope_count: usize,
    pub sha256_hex: String,
}

impl ScopeTargetDigest {
    pub fn compute(epoch: u64, scopes: &[(ScopeRef, EffectiveProtection)]) -> Self {
        let mut sorted = scopes.to_vec();
        sorted.sort();
        sorted.dedup();

        let mut buf = Vec::with_capacity(16 + sorted.len() * 40);
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        for (scope_ref, prot) in &sorted {
            let kind_bytes = scope_ref.kind.as_str().as_bytes();
            buf.extend_from_slice(&(kind_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(kind_bytes);
            let id_bytes = scope_ref.id.as_bytes();
            buf.extend_from_slice(&(id_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(id_bytes);
            encode_protection_fields(&mut buf, *prot);
        }

        Self {
            epoch,
            scope_count: sorted.len(),
            sha256_hex: sha256_hex(&buf),
        }
    }

    /// Projects Edda `ProtectionTarget` items into a host-agnostic `ScopeTargetDigest`.
    pub fn from_protection_targets(epoch: u64, targets: &[ProtectionTarget]) -> Self {
        let mapped: Vec<(ScopeRef, EffectiveProtection)> = targets
            .iter()
            .map(|t| (t.to_scope_ref(), t.protection))
            .collect();
        Self::compute(epoch, &mapped)
    }
}

/// Generates a process-wide globally unique window ID (`>= 1`).
pub fn next_global_window_id() -> u64 {
    static NEXT_WINDOW_ID: AtomicU64 = AtomicU64::new(1);
    NEXT_WINDOW_ID.fetch_add(1, Ordering::Relaxed)
}

/// Kind of entity addressed by a composite external identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalEntityKind {
    Window,
    Tab,
    Pane,
    Group,
}

/// Globally unique composite identifier for Context API, EventBus, and external RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExternalEntityId {
    pub window_id: u64,
    pub kind: ExternalEntityKind,
    pub local_id: u64,
}

impl ExternalEntityId {
    pub const fn window(window_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Window,
            local_id: window_id,
        }
    }

    pub const fn tab(window_id: u64, tab_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Tab,
            local_id: tab_id,
        }
    }

    pub const fn pane(window_id: u64, pane_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Pane,
            local_id: pane_id,
        }
    }

    pub const fn group(window_id: u64, group_id: u64) -> Self {
        Self {
            window_id,
            kind: ExternalEntityKind::Group,
            local_id: group_id,
        }
    }
}

impl fmt::Display for ExternalEntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            ExternalEntityKind::Window => write!(f, "win:{}", self.window_id),
            ExternalEntityKind::Tab => write!(f, "win:{}:tab:{}", self.window_id, self.local_id),
            ExternalEntityKind::Pane => write!(f, "win:{}:pane:{}", self.window_id, self.local_id),
            ExternalEntityKind::Group => write!(f, "win:{}:grp:{}", self.window_id, self.local_id),
        }
    }
}

/// Formats an `ExternalEntityId` into its canonical composite string representation.
pub fn format_external_id(id: ExternalEntityId) -> String {
    id.to_string()
}

/// Parses a canonical composite external ID (`win:<w>`, `win:<w>:tab:<t>`, `win:<w>:pane:<p>`,
/// or `win:<w>:grp:<g>`).
pub fn parse_external_id(raw: &str) -> Option<ExternalEntityId> {
    let mut parts = raw.split(':');
    if parts.next()? != "win" {
        return None;
    }
    let window_id: u64 = parts.next()?.parse().ok()?;
    let Some(kind_str) = parts.next() else {
        return Some(ExternalEntityId::window(window_id));
    };
    let local_id: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let kind = match kind_str {
        "tab" => ExternalEntityKind::Tab,
        "pane" => ExternalEntityKind::Pane,
        "grp" => ExternalEntityKind::Group,
        _ => return None,
    };
    Some(ExternalEntityId {
        window_id,
        kind,
        local_id,
    })
}

/// Computes the standard SHA-256 digest of `data` as 32 raw bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress_block = |block: &[u8; 64], s: &mut [u32; 8]| {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *s;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(b);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
        s[4] = s[4].wrapping_add(e);
        s[5] = s[5].wrapping_add(f);
        s[6] = s[6].wrapping_add(g);
        s[7] = s[7].wrapping_add(h);
    };

    let full_blocks = data.len() / 64;
    for i in 0..full_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[i * 64..(i + 1) * 64]);
        compress_block(&block, &mut state);
    }

    let rem = &data[full_blocks * 64..];
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_len_bits = (data.len() as u64).wrapping_mul(8);
    let pad_blocks = if rem.len() < 56 { 1 } else { 2 };
    let len_offset = pad_blocks * 64 - 8;
    pad[len_offset..len_offset + 8].copy_from_slice(&total_len_bits.to_be_bytes());

    for b_idx in 0..pad_blocks {
        let mut block = [0u8; 64];
        block.copy_from_slice(&pad[b_idx * 64..(b_idx + 1) * 64]);
        compress_block(&block, &mut state);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_protection_combinations() {
        assert_eq!(
            resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false),
            EffectiveProtection {
                protected: false,
                origin: ProtectionOrigin::None,
                override_mode: ProtectionOverride::Inherit,
            }
        );
        assert_eq!(
            resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, true),
            EffectiveProtection {
                protected: true,
                origin: ProtectionOrigin::GroupDefault,
                override_mode: ProtectionOverride::Inherit,
            }
        );
        assert_eq!(
            resolve_protection(
                ProtectionOverride::Unprotected,
                ProtectionOrigin::WorkspaceRule,
                true
            ),
            EffectiveProtection {
                protected: false,
                origin: ProtectionOrigin::None,
                override_mode: ProtectionOverride::Unprotected,
            }
        );
        assert_eq!(
            resolve_protection(
                ProtectionOverride::Protected,
                ProtectionOrigin::WorkspaceRule,
                false
            ),
            EffectiveProtection {
                protected: true,
                origin: ProtectionOrigin::WorkspaceRule,
                override_mode: ProtectionOverride::Protected,
            }
        );
        assert_eq!(
            resolve_protection(
                ProtectionOverride::Protected,
                ProtectionOrigin::MigratedProfile,
                true
            ),
            EffectiveProtection {
                protected: true,
                origin: ProtectionOrigin::MigratedProfile,
                override_mode: ProtectionOverride::Protected,
            }
        );
        assert_eq!(
            resolve_protection(ProtectionOverride::Protected, ProtectionOrigin::None, false),
            EffectiveProtection {
                protected: true,
                origin: ProtectionOrigin::TabOverride,
                override_mode: ProtectionOverride::Protected,
            }
        );
    }

    #[test]
    fn zero_downgrade_transitions_preserve_protection() {
        let (ov, orig) = materialize_protection_before_group_leave(
            ProtectionOverride::Inherit,
            ProtectionOrigin::None,
            true,
        );
        assert_eq!(ov, ProtectionOverride::Protected);
        assert_eq!(orig, ProtectionOrigin::TabOverride);
        assert!(resolve_protection(ov, orig, false).protected);

        assert_eq!(
            normalize_protection_on_group_enter(
                ProtectionOverride::Protected,
                ProtectionOrigin::TabOverride,
                true
            ),
            (ProtectionOverride::Inherit, ProtectionOrigin::None)
        );
        assert_eq!(
            normalize_protection_on_group_enter(
                ProtectionOverride::Protected,
                ProtectionOrigin::WorkspaceRule,
                true
            ),
            (
                ProtectionOverride::Protected,
                ProtectionOrigin::WorkspaceRule
            )
        );

        let (ov_dis, orig_dis) = materialize_protection_on_group_disable(
            ProtectionOverride::Inherit,
            ProtectionOrigin::None,
            true,
        );
        assert_eq!(ov_dis, ProtectionOverride::Protected);
        assert!(resolve_protection(ov_dis, orig_dis, false).protected);

        let (ov_exc, orig_exc) = materialize_protection_on_group_disable(
            ProtectionOverride::Unprotected,
            ProtectionOrigin::None,
            true,
        );
        assert_eq!(
            (ov_exc, orig_exc),
            (ProtectionOverride::Inherit, ProtectionOrigin::None)
        );
        assert!(!resolve_protection(ov_exc, orig_exc, false).protected);

        let (reopen_ov, reopen_orig) = reopen_protection_for_destination(
            ProtectionOverride::Inherit,
            ProtectionOrigin::GroupDefault,
            true,
            false,
        );
        assert_eq!(reopen_ov, ProtectionOverride::Protected);
        assert!(resolve_protection(reopen_ov, reopen_orig, false).protected);

        let eff = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, true);
        let (det_ov, det_orig) = detach_protection_for_destination(eff, false);
        assert_eq!(det_ov, ProtectionOverride::Protected);
        assert!(resolve_protection(det_ov, det_orig, false).protected);

        assert_eq!(
            toggle_tab_protection_off(true),
            (ProtectionOverride::Unprotected, ProtectionOrigin::None)
        );
        assert_eq!(
            toggle_tab_protection_on(true, ProtectionOrigin::None),
            (ProtectionOverride::Inherit, ProtectionOrigin::None)
        );
        assert_eq!(
            toggle_tab_protection_off(false),
            (ProtectionOverride::Inherit, ProtectionOrigin::None)
        );
    }

    #[test]
    fn summarizes_group_protection_none_partial_full() {
        let prot = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        );
        let unprot = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);

        assert_eq!(summarize_group_protection([]), GroupProtectionSummary::None);
        assert_eq!(
            summarize_group_protection([unprot, unprot]),
            GroupProtectionSummary::None
        );
        assert_eq!(
            summarize_group_protection([prot, unprot, prot]),
            GroupProtectionSummary::Partial {
                protected_tabs: 2,
                total_tabs: 3
            }
        );
        assert_eq!(
            summarize_group_protection([prot, prot]),
            GroupProtectionSummary::Full { total_tabs: 2 }
        );
    }

    #[test]
    fn target_digest_and_scope_digest_are_order_independent_and_epoch_sensitive() {
        let p_true = resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::TabOverride,
            false,
        );
        let p_false =
            resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
        let t1 = ProtectionTarget {
            window_id: 1,
            tab_id: 10,
            pane_id: 100,
            protection: p_true,
        };
        let t2 = ProtectionTarget {
            window_id: 1,
            tab_id: 11,
            pane_id: 101,
            protection: p_false,
        };

        let d_a = ProtectionTargetDigest::compute(5, &[t1, t2]);
        let d_b = ProtectionTargetDigest::compute(5, &[t2, t1]);
        assert_eq!(d_a, d_b);
        assert_eq!(d_a.target_count, 2);

        let d_epoch = ProtectionTargetDigest::compute(6, &[t1, t2]);
        assert_ne!(d_a.sha256_hex, d_epoch.sha256_hex);

        let s_a = d_a.to_scope_digest(&[t1, t2]);
        let s_b = d_b.to_scope_digest(&[t2, t1]);
        assert_eq!(s_a, s_b);
        assert_eq!(s_a.scope_count, 2);
        assert_ne!(
            s_a.sha256_hex,
            ScopeTargetDigest::from_protection_targets(6, &[t1, t2]).sha256_hex
        );
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn global_window_ids_and_external_ids_are_unique_and_roundtrip() {
        let w1 = next_global_window_id();
        let w2 = next_global_window_id();
        assert!(w2 > w1);

        for entity in [
            ExternalEntityId::window(w1),
            ExternalEntityId::tab(w1, 42),
            ExternalEntityId::pane(w1, 99),
            ExternalEntityId::group(w1, 7),
        ] {
            let formatted = format_external_id(entity);
            assert_eq!(parse_external_id(&formatted), Some(entity));
        }
        assert_eq!(parse_external_id("bad"), None);
        assert_eq!(parse_external_id("win:1:tab:2:extra"), None);
    }

    #[test]
    fn motion_preference_parses_env_values() {
        assert!(!MotionPreference::Full.is_reduced());
        assert!(MotionPreference::Reduced.is_reduced());
        assert!(parse_reduced_motion_str(Some("1")));
        assert!(parse_reduced_motion_str(Some("TRUE")));
        assert!(parse_reduced_motion_str(Some("yes")));
        assert!(!parse_reduced_motion_str(Some("0")));
        assert!(!parse_reduced_motion_str(None));
    }
}
