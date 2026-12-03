//! Consistency checks between an advisory and its `[versions]` / `[affected]`
//! version ranges.
//!
//! The advisory database is hand-edited, so the declared version ranges can
//! drift from what they are supposed to describe. These checks validate the
//! ranges according to [Semantic Versioning](https://semver.org/) precedence
//! rules and report every inconsistency explicitly, instead of relying on a
//! hard parse error that aborts processing of the whole advisory.

use semver::VersionReq;
use serde::Deserialize;

use crate::advisory::affected::FunctionPath;
use crate::advisory::versions::RawVersions;
use crate::{Map, osv};

/// Kind of inconsistency detected between an advisory and its version ranges.
///
/// Every variant corresponds to a concrete way in which the data in an
/// advisory can contradict itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum InconsistencyKind {
    /// A version range is written backwards, e.g. an upper bound that is lower
    /// than its lower bound (`>= 2.0.0, < 1.0.0`), or two ranges overlap.
    ReversedRange,

    /// No patched version is declared, so the advisory marks every version as
    /// vulnerable forever.
    MissingPatchedVersion,

    /// Version data refers to a package other than the one the advisory is
    /// about, e.g. an affected function path that names another crate.
    PackageMismatch,
}

impl InconsistencyKind {
    /// Short, human-readable description of the inconsistency.
    pub fn description(self) -> &'static str {
        match self {
            Self::ReversedRange => "version range is reversed or overlaps another range",
            Self::MissingPatchedVersion => {
                "no patched version specified, so all versions are considered vulnerable"
            }
            Self::PackageMismatch => {
                "version data refers to a package other than the advisory package"
            }
        }
    }
}

/// A single inconsistency detected while checking an advisory's version data.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inconsistency {
    /// What kind of inconsistency was detected.
    pub kind: InconsistencyKind,

    /// Section of the advisory in which the inconsistency was found,
    /// e.g. `versions` or `affected`.
    pub section: &'static str,

    /// Human-readable explanation, including the offending version data.
    pub message: String,
}

impl Inconsistency {
    fn new(kind: InconsistencyKind, section: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            section,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
struct RawAffected {
    #[serde(default)]
    functions: Map<FunctionPath, Vec<VersionReq>>,
}

/// Check the version data of an advisory for internal consistency, using
/// Semantic Versioning precedence to interpret the ranges.
///
/// `package` is the name of the crate the advisory is declared against
/// (the `package` field of its `[advisory]` section). `front_matter` is the
/// TOML front matter of the advisory, exactly as parsed by
/// [`crate::advisory::Parts`].
///
/// Returns one [`Inconsistency`] per detected problem; an empty slice means
/// the advisory is consistent.
pub fn check_advisory_versions(package: &str, front_matter: &str) -> Vec<Inconsistency> {
    let table: toml::Table = match toml::from_str(front_matter) {
        Ok(data) => data,
        // Structural TOML / type errors are already reported elsewhere by the
        // regular deserializer, so the consistency check stays silent here.
        Err(_) => return Vec::new(),
    };

    let mut inconsistencies = Vec::new();

    if let Some(value) = table.get("versions")
        && let Ok(versions) = RawVersions::deserialize(value.clone())
    {
        check_versions(&versions, &mut inconsistencies);
        // Malformed version requirements are reported by the regular
        // deserializer as a parse error.
    }

    if let Some(value) = table.get("affected")
        && let Ok(affected) = RawAffected::deserialize(value.clone())
    {
        check_affected(package, &affected, &mut inconsistencies);
    }

    inconsistencies
}

/// Check the `[versions]` section for reversed/overlapping ranges and for a
/// missing patched version.
fn check_versions(versions: &RawVersions, inconsistencies: &mut Vec<Inconsistency>) {
    match osv::ranges_for_unvalidated_advisory(versions) {
        Ok(_) => {}
        Err(error) => {
            let mut reqs = Vec::new();
            for req in &versions.patched {
                reqs.push(format!("patched `{req}`"));
            }
            for req in &versions.unaffected {
                reqs.push(format!("unaffected `{req}`"));
            }
            inconsistencies.push(Inconsistency::new(
                InconsistencyKind::ReversedRange,
                "versions",
                format!(
                    "{}: {} ({})",
                    InconsistencyKind::ReversedRange.description(),
                    reqs.join(", "),
                    error
                ),
            ));
        }
    }

    if versions.patched.is_empty() {
        inconsistencies.push(Inconsistency::new(
            InconsistencyKind::MissingPatchedVersion,
            "versions",
            format!(
                "{}: add a `patched` entry or mark the advisory as informational",
                InconsistencyKind::MissingPatchedVersion.description()
            ),
        ));
    }
}

/// Check the `[affected]` section for version data that refers to a package
/// other than the one the advisory is about.
fn check_affected(package: &str, affected: &RawAffected, inconsistencies: &mut Vec<Inconsistency>) {
    // Rust identifiers do not allow '-' but crate names do, thus "crate-name"
    // is addressed as "crate_name" in a function path.
    let expected_crate = package.replace('-', "_");

    for function in affected.functions.keys() {
        if function.crate_name() != expected_crate {
            inconsistencies.push(Inconsistency::new(
                InconsistencyKind::PackageMismatch,
                "affected",
                format!(
                    "{}: function path `{}` starts with crate `{}`, but the advisory is about package `{}`",
                    InconsistencyKind::PackageMismatch.description(),
                    function,
                    function.crate_name(),
                    package
                ),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{InconsistencyKind, check_advisory_versions};

    /// Wrap a `[versions]`/`[affected]` snippet into a minimal advisory front
    /// matter declared against the `base` package.
    fn front_matter(body: &str) -> String {
        let mut table = String::from("[advisory]\n");
        table.push_str("id = \"RUSTSEC-2001-2101\"\n");
        table.push_str("package = \"base\"\n");
        table.push_str("date = \"2001-02-03\"\n");
        table.push_str(body);
        table
    }

    #[test]
    fn consistent_advisory_has_no_inconsistencies() {
        let input = front_matter(
            "[versions]\n\
             patched = [\">= 1.2.3\"]\n\
             unaffected = [\"0.1.2\"]\n\
             [affected]\n\
             functions = { \"base::belongs::All\" = [\"< 1.2.3\"] }\n",
        );
        assert_eq!(check_advisory_versions("base", &input), &[]);
    }

    #[test]
    fn hyphenated_package_matches_underscored_function_path() {
        let input = front_matter(
            "[versions]\n\
             patched = [\">= 1.0.0\"]\n\
             [affected]\n\
             functions = { \"my_crate::f\" = [\"< 1.0.0\"] }\n",
        );
        assert_eq!(check_advisory_versions("my-crate", &input), &[]);
    }

    /// Every well-formed range shape used by real advisories must pass without
    /// raising any inconsistency (zero false positives).
    #[test]
    fn well_formed_ranges_have_no_false_positives() {
        let well_formed: [(&str, bool); 9] = [
            // single lower bound, the common "patched starting here" form
            ("patched = [\">= 1.2.3\"]\n", true),
            // caret requirement
            ("patched = [\"^1.0.0\"]\n", true),
            // tilde requirement
            ("patched = [\"~1.2.0\"]\n", true),
            // exact patched version
            ("patched = [\"= 1.0.0\"]\n", true),
            // patched plus a fully-unaffected older line
            (
                "patched = [\">= 1.0.0\"]\nunaffected = [\"< 0.5.0\"]\n",
                true,
            ),
            // multiple non-overlapping patched lines
            ("patched = [\"= 0.9.0\", \">= 1.0.0\"]\n", true),
            // unaffected and patched ranges touching at a boundary
            (
                "patched = [\"> 0.22.0\"]\nunaffected = [\"= 0.22.0\"]\n",
                true,
            ),
            // prerelease bounds
            ("patched = [\">= 2.0.0-beta.2\"]\n", true),
            // an advisory with no version ranges at all (informational)
            ("", false),
        ];

        for (body, has_versions_section) in well_formed {
            let section = if has_versions_section {
                format!("[versions]\n{body}")
            } else {
                String::new()
            };
            let input = front_matter(&section);
            let issues = check_advisory_versions("base", &input);
            assert!(
                issues.is_empty(),
                "unexpected issues for {body:?}: {issues:?}"
            );
        }
    }

    /// A `[versions]` table that only contains unknown keys still parses and
    /// reports the missing patched version rather than crashing.
    #[test]
    fn versions_without_any_entries_is_reported() {
        let input = front_matter("[versions]\n");
        let issues = check_advisory_versions("base", &input);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, InconsistencyKind::MissingPatchedVersion);
    }

    #[test]
    fn reversed_range_is_detected() {
        let input = front_matter(
            "[versions]\n\
             patched = [\">= 2.0.0, < 1.0.0\"]\n",
        );
        let issues = check_advisory_versions("base", &input);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, InconsistencyKind::ReversedRange);
        assert_eq!(issues[0].section, "versions");
        assert!(issues[0].message.contains(">=2.0.0, <1.0.0"));
    }

    #[test]
    fn overlapping_ranges_are_detected() {
        let input = front_matter(
            "[versions]\n\
             patched = [\"^1.0.0\", \">= 1.5.0\"]\n",
        );
        let issues = check_advisory_versions("base", &input);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, InconsistencyKind::ReversedRange);
    }

    #[test]
    fn missing_patched_version_is_detected() {
        let input = front_matter(
            "[versions]\n\
             unaffected = [\"< 0.2.0\"]\n",
        );
        let issues = check_advisory_versions("base", &input);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, InconsistencyKind::MissingPatchedVersion);
        assert_eq!(issues[0].section, "versions");
    }

    #[test]
    fn empty_patched_list_is_detected() {
        let input = front_matter("[versions]\npatched = []\n");
        let issues = check_advisory_versions("base", &input);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, InconsistencyKind::MissingPatchedVersion);
    }

    #[test]
    fn package_mismatch_is_detected() {
        let input = front_matter(
            "[versions]\n\
             patched = [\">= 1.0.0\"]\n\
             [affected]\n\
             functions = { \"other::f\" = [\"< 1.0.0\"] }\n",
        );
        let issues = check_advisory_versions("base", &input);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, InconsistencyKind::PackageMismatch);
        assert_eq!(issues[0].section, "affected");
        assert!(issues[0].message.contains("other"));
        assert!(issues[0].message.contains("base"));
    }

    #[test]
    fn multiple_inconsistencies_are_all_reported() {
        let input = front_matter(
            "[versions]\n\
             unaffected = [\">= 2.0.0, < 1.0.0\"]\n\
             [affected]\n\
             functions = { \"other::f\" = [\"< 1.0.0\"] }\n",
        );
        let issues = check_advisory_versions("base", &input);
        let kinds: Vec<_> = issues.iter().map(|issue| issue.kind).collect();
        assert!(kinds.contains(&InconsistencyKind::ReversedRange));
        assert!(kinds.contains(&InconsistencyKind::MissingPatchedVersion));
        assert!(kinds.contains(&InconsistencyKind::PackageMismatch));
    }
}
