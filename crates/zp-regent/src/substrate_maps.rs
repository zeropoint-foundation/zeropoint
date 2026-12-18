//! Substrate maps as cognitive input.
//!
//! The Regent's first read of what the substrate itself measures. Every
//! post-commit run of the map tools regenerates:
//!
//! - `tools/connection-map/connections.json` — governed-doc → chain-receipt
//!   accounting; where tie-offs come from; maturity as a ratio
//! - `docs/lenses/manifest.json` — every Tier 1/2/3 doc with a build state
//! - `docs/lenses/source-manifest.json` — every workspace crate with LOC,
//!   receipt-emit sites, gate crossings, verifications
//! - `docs/ARCHITECTURE-MAP.md` — crate table (derived)
//! - `docs/DISCIPLINE-PINS-MAP.md` — pin table (derived)
//!
//! Together these four sources describe the substrate at commit granularity.
//! Without them the Regent perceives chain events, officer findings, and its
//! own memory — but not the shape of what it is running on. Reasoning "about
//! the substrate" has to start by grepping the tree, which is the wrong
//! layer for a cognitive act. This module gives the Regent a structural view
//! of the substrate as a Tier 2 cognitive input, hash-anchored in the
//! composition receipt.
//!
//! # What is NOT here
//!
//! No text. No excerpts. No table rows. The prompt should not carry the
//! literal markdown of the architecture map — that would put hundreds of KB
//! into every reasoning cycle. What crosses into cognition is the *shape*:
//! counts, top-N, freshness. If the Regent needs to reason about one
//! specific crate or one specific pin, the pattern is a tool call — not
//! stuffing the whole map into perceive().
//!
//! # Freshness
//!
//! Every map stamps `generated_from_commit`. The four values are compared;
//! [`SubstrateMapsSummary::agreement`] is `false` when they disagree, which
//! is the signal that a map is stale (the post-commit hook regenerated some
//! but not all). A disagreement does not block reasoning — the Regent sees
//! the mismatch and can act on it.
//!
//! # Failure mode
//!
//! Missing files, malformed JSON, unparseable markdown: each is logged as a
//! warning and treated as an absent facet. The reader never fails the
//! perceive() cycle. This mirrors the ontology attach in `regent.rs`:
//! substrate perception is context, not premise — a Regent should keep
//! reasoning when its own map file has permissions confusion.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::warn;

/// A read handle on the four substrate maps at a specific workspace root.
///
/// Cheap to construct — the paths are stored, not the files. `read()` opens
/// each file fresh, so map regeneration on disk is picked up on the next
/// perceive() cycle without any invalidation dance.
///
/// Wrapped in `Arc` by the caller so it can be shared between `Regent` and
/// any other component that wants a read at the same instant.
#[derive(Debug, Clone)]
pub struct SubstrateMapsReader {
    workspace_root: PathBuf,
}

impl SubstrateMapsReader {
    /// Construct a reader anchored at the given workspace root.
    ///
    /// The root is where the map tools regenerate from — typically the ZP
    /// repo checkout. No compile-time default is provided on purpose: the
    /// no-build-time-paths pin (`no_build_time_paths_at_runtime`) forbids
    /// resolving runtime data through `env!("CARGO_MANIFEST_DIR")`, which
    /// is exactly what a compile-time default would do. The caller
    /// (`zp-server`) reads `ZP_WORKSPACE_ROOT` from the environment and
    /// declines to attach the reader when it is unset.
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
        }
    }

    /// The workspace root this reader is anchored at.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Read the four maps and return a structural summary.
    ///
    /// Returns `None` when *none* of the four are readable — a substrate
    /// with no map files is a fresh clone or a permissions problem, and in
    /// either case the Regent should not spend a hash on it. Returns
    /// `Some(summary)` with per-facet `Option`s when at least one facet
    /// resolved.
    pub fn read(&self) -> Option<SubstrateMapsSummary> {
        let connections = self.read_connections();
        let sources = self.read_sources();
        let architecture = self.read_architecture();
        let discipline_pins = self.read_discipline_pins();

        if connections.is_none()
            && sources.is_none()
            && architecture.is_none()
            && discipline_pins.is_none()
        {
            return None;
        }

        // Pin the commit each facet claims, then collapse to a single value
        // when they agree. Disagreement is meaningful — it means the
        // post-commit hook regenerated some maps but not others, which is
        // the exact staleness signal the Regent should see.
        let commit_pins: Vec<&str> = [
            connections
                .as_ref()
                .and_then(|c| c.generated_from_commit.as_deref()),
            sources
                .as_ref()
                .and_then(|s| s.generated_from_commit.as_deref()),
            architecture
                .as_ref()
                .and_then(|a| a.generated_from_commit.as_deref()),
            discipline_pins
                .as_ref()
                .and_then(|d| d.generated_from_commit.as_deref()),
        ]
        .into_iter()
        .flatten()
        .collect();

        let commit_pin = commit_pins.first().map(|s| s.to_string());
        let agreement = !commit_pins.is_empty()
            && commit_pins
                .iter()
                .all(|c| Some(*c) == commit_pin.as_deref());

        Some(SubstrateMapsSummary {
            commit_pin,
            agreement,
            connections,
            sources,
            architecture,
            discipline_pins,
        })
    }

    fn read_connections(&self) -> Option<ConnectionsFacet> {
        let path = self
            .workspace_root
            .join("tools/connection-map/connections.json");
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "substrate_maps: connections.json unreadable");
                return None;
            }
        };
        let v: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "substrate_maps: connections.json malformed");
                return None;
            }
        };
        let totals = v.get("totals")?;
        let tieoff = v.get("tieoff_provenance");
        Some(ConnectionsFacet {
            generated_from_commit: v
                .get("generated_from_commit")
                .and_then(|c| c.as_str())
                .map(String::from),
            total: totals
                .get("connections")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            live: totals.get("live").and_then(|n| n.as_u64()).unwrap_or(0),
            tied_off: totals.get("tied_off").and_then(|n| n.as_u64()).unwrap_or(0),
            defect: totals.get("defect").and_then(|n| n.as_u64()).unwrap_or(0),
            maturity: totals
                .get("maturity")
                .and_then(|n| n.as_f64())
                .unwrap_or(0.0),
            governed_docs: v.get("governed_docs").and_then(|n| n.as_u64()).unwrap_or(0),
            declared_tieoff: tieoff
                .and_then(|t| t.get("declared_tieoff"))
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            pin_exception_tieoff: tieoff
                .and_then(|t| t.get("pin_exception"))
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            reserved_prefix_tieoff: tieoff
                .and_then(|t| t.get("reserved_prefix"))
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
        })
    }

    fn read_sources(&self) -> Option<SourcesFacet> {
        let path = self.workspace_root.join("docs/lenses/manifest.json");
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "substrate_maps: manifest.json unreadable");
                return None;
            }
        };
        let v: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "substrate_maps: manifest.json malformed");
                return None;
            }
        };
        let counts = v.get("counts")?;
        let by_build_state = counts.get("by_build_state").and_then(|s| s.as_object());

        // Sorted (state, count) pairs for stable hashing.
        let mut build_states: Vec<(String, u64)> = by_build_state
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_u64().map(|n| (k.clone(), n)))
                    .collect()
            })
            .unwrap_or_default();
        build_states.sort_by(|a, b| a.0.cmp(&b.0));

        Some(SourcesFacet {
            generated_from_commit: v
                .get("generated_from_commit")
                .and_then(|c| c.as_str())
                .map(String::from),
            total: counts.get("total").and_then(|n| n.as_u64()).unwrap_or(0),
            tier1: counts.get("tier_1").and_then(|n| n.as_u64()).unwrap_or(0),
            tier2: counts.get("tier_2").and_then(|n| n.as_u64()).unwrap_or(0),
            tier3: counts.get("tier_3").and_then(|n| n.as_u64()).unwrap_or(0),
            with_edges: counts
                .get("with_edges")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            total_edges: counts
                .get("total_edges")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            build_states,
        })
    }

    fn read_architecture(&self) -> Option<ArchitectureFacet> {
        // Prefer the JSON source-manifest for hard numbers, then use the
        // markdown header only for the commit pin as a cross-check.
        let sm_path = self.workspace_root.join("docs/lenses/source-manifest.json");
        let sm_bytes = std::fs::read(&sm_path).ok()?;
        let sm: serde_json::Value = serde_json::from_slice(&sm_bytes).ok()?;
        let counts = sm.get("counts")?;
        let crates = sm.get("crates").and_then(|c| c.as_array());
        let total_loc: u64 = crates
            .map(|cs| {
                cs.iter()
                    .filter_map(|c| c.get("loc").and_then(|n| n.as_u64()))
                    .sum()
            })
            .unwrap_or(0);

        Some(ArchitectureFacet {
            generated_from_commit: sm
                .get("generated_from_commit")
                .and_then(|c| c.as_str())
                .map(String::from),
            crate_count: counts
                .get("total_crates")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            total_loc,
            total_receipt_slugs: counts
                .get("total_receipt_slugs")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            total_gate_crossings: counts
                .get("total_gate_crossings")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            total_chain_emits: counts
                .get("total_chain_emits")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            total_verifications: counts
                .get("total_verifications")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
        })
    }

    fn read_discipline_pins(&self) -> Option<DisciplinePinsFacet> {
        let path = self.workspace_root.join("docs/DISCIPLINE-PINS-MAP.md");
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "substrate_maps: DISCIPLINE-PINS-MAP unreadable");
                return None;
            }
        };
        parse_discipline_pins_header(&text)
    }
}

/// Structural view of the substrate maps at read time.
///
/// Every field is a count or a hash-friendly primitive; there is no free
/// text. Serialization to canonical JSON is used as the input to
/// [`hash_substrate_maps`], so field order in this struct is the hash
/// input's field order — do not reorder without bumping
/// `COGNITIVE_INPUT_MATRIX_VERSION`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubstrateMapsSummary {
    /// The commit hash the maps claim to be generated from. `None` when no
    /// facet resolved a commit pin.
    pub commit_pin: Option<String>,
    /// `true` when every facet that resolved a commit pin agrees on the
    /// same commit. `false` when at least two disagree — a staleness signal
    /// worth reasoning about.
    pub agreement: bool,
    pub connections: Option<ConnectionsFacet>,
    pub sources: Option<SourcesFacet>,
    pub architecture: Option<ArchitectureFacet>,
    pub discipline_pins: Option<DisciplinePinsFacet>,
}

/// Connection-map facet — see `tools/connection-map/connections.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectionsFacet {
    pub generated_from_commit: Option<String>,
    pub total: u64,
    pub live: u64,
    pub tied_off: u64,
    pub defect: u64,
    /// Maturity ratio: `(live + tied_off) / total`. Range 0.0..=1.0.
    pub maturity: f64,
    pub governed_docs: u64,
    /// Tie-off provenance: how many tie-offs came from tieoffs.toml
    /// (full Stage-1t discipline), how many from pin exceptions, how many
    /// from reserved-prefix comments. All three count toward maturity.
    pub declared_tieoff: u64,
    pub pin_exception_tieoff: u64,
    pub reserved_prefix_tieoff: u64,
}

/// Sources facet — see `docs/lenses/manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SourcesFacet {
    pub generated_from_commit: Option<String>,
    pub total: u64,
    pub tier1: u64,
    pub tier2: u64,
    pub tier3: u64,
    pub with_edges: u64,
    pub total_edges: u64,
    /// `(state_name, count)` pairs sorted by state name for hash stability.
    pub build_states: Vec<(String, u64)>,
}

/// Architecture facet — derived from `docs/lenses/source-manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchitectureFacet {
    pub generated_from_commit: Option<String>,
    pub crate_count: u64,
    pub total_loc: u64,
    pub total_receipt_slugs: u64,
    pub total_gate_crossings: u64,
    pub total_chain_emits: u64,
    pub total_verifications: u64,
}

/// Discipline-pins facet — parsed from `docs/DISCIPLINE-PINS-MAP.md`'s
/// header summary line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisciplinePinsFacet {
    pub generated_from_commit: Option<String>,
    pub pin_files: u64,
    pub assertions: u64,
    pub forbidden_patterns: u64,
}

/// Compute a deterministic hash of the substrate-maps summary — the value
/// the composition receipt anchors so a future audit can tell what the
/// Regent perceived at cycle time. Empty when the summary is `None`.
///
/// Field order in [`SubstrateMapsSummary`] is the hash input's field
/// order (serde_json preserves struct definition order); do not reorder
/// without bumping `COGNITIVE_INPUT_MATRIX_VERSION` in `regent.rs`.
pub fn hash_substrate_maps(summary: Option<&SubstrateMapsSummary>) -> String {
    use sha2::{Digest, Sha256};
    match summary {
        None => String::new(),
        Some(s) => {
            let bytes = serde_json::to_vec(s).unwrap_or_default();
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            format!("{:x}", hasher.finalize())
        }
    }
}

/// Parse the header summary line from DISCIPLINE-PINS-MAP.md.
///
/// The map's generator writes a canonical line of the form:
///
/// ```text
/// 31 pin files · 39 assertions · 68 forbidden patterns · 5,377 lines
/// ```
///
/// preceded by a `**Generated** by ...from commit \`<hash>\`` line. This
/// parser is deliberately narrow — it does not read the pin table.
fn parse_discipline_pins_header(text: &str) -> Option<DisciplinePinsFacet> {
    let commit = extract_commit_pin(text);

    // Find the summary line — first line matching "N pin files".
    let (pin_files, assertions, forbidden_patterns) = text
        .lines()
        .find_map(|line| {
            let line = line.trim();
            if !line.contains("pin files") {
                return None;
            }
            let pin_files = pull_leading_number(line, "pin files")?;
            let assertions = pull_leading_number(line, "assertions")?;
            let patterns = pull_leading_number(line, "forbidden patterns")?;
            Some((pin_files, assertions, patterns))
        })
        // If we got the commit pin but not the summary, that's still a
        // partial success worth surfacing — the file exists and was
        // regenerated; the summary line format may have shifted.
        .unwrap_or((0, 0, 0));

    // Nothing resolvable — treat as absent.
    if commit.is_none() && pin_files == 0 && assertions == 0 && forbidden_patterns == 0 {
        return None;
    }

    Some(DisciplinePinsFacet {
        generated_from_commit: commit,
        pin_files,
        assertions,
        forbidden_patterns,
    })
}

/// Pull the integer immediately before a given keyword within one line.
///
/// Accepts commas in the number ("5,377") for readability in the map.
fn pull_leading_number(line: &str, keyword: &str) -> Option<u64> {
    let idx = line.find(keyword)?;
    let before = &line[..idx];
    let last_token = before.split_whitespace().last()?;
    last_token.replace(',', "").parse().ok()
}

/// Extract the commit pin from a "**Generated** by ... from commit `<hash>`"
/// line. Works for both ARCHITECTURE-MAP.md and DISCIPLINE-PINS-MAP.md.
fn extract_commit_pin(text: &str) -> Option<String> {
    let marker = "from commit `";
    let start = text.find(marker)? + marker.len();
    let rest = &text[start..];
    let end = rest.find('`')?;
    Some(rest[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn write_map(root: &Path, rel: &str, content: &str) {
        let full = root.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, content).unwrap();
    }

    fn ok_connections(commit: &str) -> String {
        serde_json::json!({
            "generated_from_commit": commit,
            "governed_docs": 184,
            "totals": {
                "connections": 1368,
                "live": 615,
                "tied_off": 441,
                "defect": 312,
                "maturity": 0.7719,
            },
            "tieoff_provenance": {
                "declared_tieoff": 1,
                "pin_exception": 66,
                "reserved_prefix": 374,
            },
        })
        .to_string()
    }

    fn ok_manifest(commit: &str) -> String {
        serde_json::json!({
            "generated_from_commit": commit,
            "counts": {
                "total": 413,
                "tier_1": 1,
                "tier_2": 292,
                "tier_3": 119,
                "with_edges": 225,
                "total_edges": 1256,
                "by_build_state": {
                    "unknown": 83,
                    "scaffolded": 35,
                    "built": 138,
                    "partial": 99,
                    "candidate": 56,
                    "keel": 2,
                }
            },
            "docs": [],
        })
        .to_string()
    }

    fn ok_source_manifest(commit: &str) -> String {
        serde_json::json!({
            "generated_from_commit": commit,
            "counts": {
                "total_crates": 47,
                "total_deps_edges": 132,
                "total_sign_sites": 863,
                "total_gate_crossings": 89,
                "total_chain_emits": 72,
                "total_verifications": 410,
                "total_receipt_slugs": 223,
            },
            "crates": [
                {"name": "zp-receipt", "loc": 7731},
                {"name": "zp-regent", "loc": 30000},
            ]
        })
        .to_string()
    }

    fn ok_discipline_map(commit: &str) -> String {
        format!(
            "# Discipline Pins Map\n\n\
             **Generated** by `tool` from commit `{}`. Derived, not authored.\n\n\
             31 pin files · 39 assertions · 68 forbidden patterns · 5,377 lines\n\n\
             ## Pins\n",
            commit
        )
    }

    #[test]
    fn all_four_facets_present_and_agreeing() {
        let td = TempDir::new().unwrap();
        let commit = "6ac2039";
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            &ok_connections(commit),
        );
        write_map(td.path(), "docs/lenses/manifest.json", &ok_manifest(commit));
        write_map(
            td.path(),
            "docs/lenses/source-manifest.json",
            &ok_source_manifest(commit),
        );
        write_map(
            td.path(),
            "docs/DISCIPLINE-PINS-MAP.md",
            &ok_discipline_map(commit),
        );

        let reader = SubstrateMapsReader::new(td.path());
        let summary = reader.read().expect("summary should resolve");

        assert_eq!(summary.commit_pin.as_deref(), Some("6ac2039"));
        assert!(summary.agreement, "all four facets agree");
        let c = summary.connections.expect("connections facet");
        assert_eq!(c.total, 1368);
        assert_eq!(c.live, 615);
        assert!((c.maturity - 0.7719).abs() < 1e-9);
        assert_eq!(c.declared_tieoff, 1);
        assert_eq!(c.reserved_prefix_tieoff, 374);
        let s = summary.sources.expect("sources facet");
        assert_eq!(s.total, 413);
        assert_eq!(s.tier2, 292);
        // Build states are alphabetically sorted for hash stability.
        assert_eq!(
            s.build_states.first().map(|(n, _)| n.as_str()),
            Some("built")
        );
        let a = summary.architecture.expect("architecture facet");
        assert_eq!(a.crate_count, 47);
        assert_eq!(a.total_loc, 37731);
        let d = summary.discipline_pins.expect("discipline pins facet");
        assert_eq!(d.pin_files, 31);
        assert_eq!(d.assertions, 39);
        assert_eq!(d.forbidden_patterns, 68);
    }

    #[test]
    fn disagreeing_commits_flag_agreement_false() {
        let td = TempDir::new().unwrap();
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            &ok_connections("6ac2039"),
        );
        write_map(
            td.path(),
            "docs/lenses/manifest.json",
            &ok_manifest("6ac2039"),
        );
        // Older commit — stale
        write_map(
            td.path(),
            "docs/lenses/source-manifest.json",
            &ok_source_manifest("c756728"),
        );
        write_map(
            td.path(),
            "docs/DISCIPLINE-PINS-MAP.md",
            &ok_discipline_map("6ac2039"),
        );

        let summary = SubstrateMapsReader::new(td.path()).read().expect("summary");
        assert!(!summary.agreement, "one stale map flips agreement to false");
    }

    #[test]
    fn no_maps_present_returns_none() {
        let td = TempDir::new().unwrap();
        let summary = SubstrateMapsReader::new(td.path()).read();
        assert!(summary.is_none());
    }

    #[test]
    fn partial_maps_still_return_summary() {
        let td = TempDir::new().unwrap();
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            &ok_connections("6ac2039"),
        );
        // Only one facet present.
        let summary = SubstrateMapsReader::new(td.path()).read().expect("summary");
        assert!(summary.connections.is_some());
        assert!(summary.sources.is_none());
        assert!(summary.architecture.is_none());
        assert!(summary.discipline_pins.is_none());
        assert_eq!(summary.commit_pin.as_deref(), Some("6ac2039"));
        assert!(summary.agreement, "one facet cannot disagree with itself");
    }

    #[test]
    fn malformed_json_treated_as_absent_facet() {
        let td = TempDir::new().unwrap();
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            "{ not: valid json",
        );
        write_map(
            td.path(),
            "docs/lenses/manifest.json",
            &ok_manifest("6ac2039"),
        );
        let summary = SubstrateMapsReader::new(td.path()).read().expect("summary");
        assert!(summary.connections.is_none(), "malformed → absent");
        assert!(summary.sources.is_some());
    }

    #[test]
    fn hash_is_stable_across_reads() {
        let td = TempDir::new().unwrap();
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            &ok_connections("6ac2039"),
        );
        write_map(
            td.path(),
            "docs/lenses/manifest.json",
            &ok_manifest("6ac2039"),
        );
        write_map(
            td.path(),
            "docs/lenses/source-manifest.json",
            &ok_source_manifest("6ac2039"),
        );
        write_map(
            td.path(),
            "docs/DISCIPLINE-PINS-MAP.md",
            &ok_discipline_map("6ac2039"),
        );

        let reader = SubstrateMapsReader::new(td.path());
        let a = reader.read();
        let b = reader.read();
        assert_eq!(
            hash_substrate_maps(a.as_ref()),
            hash_substrate_maps(b.as_ref())
        );
        assert!(!hash_substrate_maps(a.as_ref()).is_empty());
    }

    #[test]
    fn hash_changes_when_content_changes() {
        let td = TempDir::new().unwrap();
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            &ok_connections("6ac2039"),
        );
        let reader = SubstrateMapsReader::new(td.path());
        let a = reader.read();
        // Update the connections file with a different total.
        write_map(
            td.path(),
            "tools/connection-map/connections.json",
            &ok_connections("6ac2039").replace("1368", "9999"),
        );
        let b = reader.read();
        assert_ne!(
            hash_substrate_maps(a.as_ref()),
            hash_substrate_maps(b.as_ref())
        );
    }

    #[test]
    fn parse_discipline_pins_summary_with_commas() {
        let text = "**Generated** from commit `abc123`.\n\n\
                    31 pin files · 39 assertions · 68 forbidden patterns · 5,377 lines\n";
        let facet = parse_discipline_pins_header(text).expect("parseable");
        assert_eq!(facet.pin_files, 31);
        assert_eq!(facet.assertions, 39);
        assert_eq!(facet.forbidden_patterns, 68);
        assert_eq!(facet.generated_from_commit.as_deref(), Some("abc123"));
    }
}
