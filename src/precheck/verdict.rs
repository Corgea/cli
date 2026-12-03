//! Verdict pass: bounded vuln-api worker pool, result matching, and the
//! single block predicate (`block_reason`).

use std::time::Duration;

use super::{
    tree, InstallTarget, PackageManager, PrecheckOptions, PrecheckReport, TargetKind,
    TargetOutcome, TreeOrigin, TreeOutcome, TreeReport, VerdictConfig, VerdictStatus,
};

/// Max parallel vuln-api / registry requests.
const VERDICT_CONCURRENCY: usize = 8;

/// Bounded worker pool over the verdict jobs. On client/request failure every
/// job comes back `Unverifiable`; `block_reason` decides whether that
/// fails closed for the selected mode. A job with a `source` never reaches the
/// vuln-api: its name@version would score the npm package, not what installs.
/// Order is preserved: result `i` belongs to job `i`.
pub(super) fn verdict_pool(
    jobs: Vec<tree::TreePackage>,
    cfg: &VerdictConfig,
    manager: PackageManager,
) -> Vec<(tree::TreePackage, VerdictStatus)> {
    let off_registry = |job: &tree::TreePackage| {
        job.source.as_ref().map(|source| {
            VerdictStatus::Unverifiable(format!("resolved from {source}, not the npm registry"))
        })
    };
    let client = match crate::vuln_api::http_client() {
        Ok(c) => c,
        Err(e) => {
            return jobs
                .into_iter()
                .map(|j| {
                    let verdict =
                        off_registry(&j).unwrap_or_else(|| VerdictStatus::Unverifiable(e.clone()));
                    (j, verdict)
                })
                .collect();
        }
    };

    let n = jobs.iter().filter(|j| j.source.is_none()).count();
    if n > 0 {
        let noun = if n == 1 { "package" } else { "packages" };
        eprintln!("checking {n} {noun} against Corgea vuln-api…");
    }

    let ecosystem = manager.ecosystem();
    let verdicts = pooled_map(&jobs, VERDICT_CONCURRENCY, |job| {
        if let Some(verdict) = off_registry(job) {
            return verdict;
        }
        match crate::vuln_api::check_package_version(
            &client,
            &cfg.base_url,
            cfg.mode.auth_token(),
            ecosystem,
            &job.name,
            &job.version,
        ) {
            Ok(resp) if resp.is_vulnerable => {
                // Any malicious match makes the whole verdict Malicious:
                // the stronger claim wins for mixed advisory sets, and
                // the payload keeps ALL matches so nothing is dropped.
                if resp.matches.iter().any(|m| m.is_malicious()) {
                    VerdictStatus::Malicious(resp.matches)
                } else {
                    VerdictStatus::Vulnerable(resp.matches)
                }
            }
            Ok(_) => VerdictStatus::Clean,
            Err(e) => VerdictStatus::Unverifiable(e.to_string()),
        }
    });
    jobs.into_iter().zip(verdicts).collect()
}

/// Whether the gate fails closed: lookup errors, resolution errors, skipped
/// targets and a degraded tree block instead of warning. True in
/// authenticated mode or with the `install_gate_fail_closed` setting. The
/// one definition of fail-closed; it never decides whether a token is sent.
pub(super) fn fail_closed(opts: &PrecheckOptions) -> bool {
    opts.verdict
        .as_ref()
        .is_some_and(|cfg| cfg.mode.auth_token().is_some() || cfg.fail_closed_without_token)
}

/// The verdict config when running in public mode (no token sent); `None`
/// when verdicts are off or authenticated. The one definition of "public
/// mode". Whether it fails open is `fail_closed`'s call.
pub(super) fn public_verdict(opts: &PrecheckOptions) -> Option<&VerdictConfig> {
    opts.verdict
        .as_ref()
        .filter(|cfg| matches!(cfg.mode, super::VerdictMode::Public))
}

/// Order-preserving bounded worker pool: `results[i]` is `f(&items[i])`.
/// Each call is an independent blocking HTTP request on the gate's critical
/// path, so they must not run serially. Plain work-stealing over an index,
/// no new crates; single-item lists skip the thread machinery.
fn pooled_map<T: Sync, R: Send>(
    items: &[T],
    concurrency: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    if items.len() <= 1 {
        return items.iter().map(&f).collect();
    }
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<R>>> = Mutex::new(items.iter().map(|_| None).collect());
    let workers = concurrency.clamp(1, items.len());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(i) else { break };
                let result = f(item);
                results.lock().unwrap()[i] = Some(result);
            });
        }
    });
    results
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|r| r.expect("pooled_map worker filled every slot"))
        .collect()
}

/// Assign pooled verdicts onto matching named outcomes (by normalized
/// name + version) and return the unmatched leftovers — the tree findings.
/// Each leftover carries its provenance: pip's `requested` flag, membership
/// in the project manifest's direct deps (`direct_deps`), or transitive.
///
/// pip backtracking reconciliation: pip's resolver may install a named
/// target at a different version than the CLI's independent `pypi_resolve`
/// picked (e.g. `pip install flask werkzeug` where werkzeug constrains flask
/// below latest). The named outcome then holds the CLI version while the
/// dry-run carries pip's `requested:true` entry at the installed version, so
/// the exact `(name, version)` match misses. Such a leftover is the SAME
/// package the user named, not a transitive finding — collapse it onto the
/// named outcome, verdicted at the installed version (which is what actually
/// installs), instead of emitting a duplicate `(from requirements)` finding.
/// This can never mis-collapse an npm multi-version package: npm's lockfile
/// never sets `requested` (`TreePackage::requested` is always false for npm),
/// so the requested branch below is unreachable for npm and its same-name /
/// different-version copies stay distinct findings.
pub(super) fn apply_verdicts(
    manager: PackageManager,
    results: Vec<(tree::TreePackage, VerdictStatus)>,
    outcomes: &mut [TargetOutcome],
    direct_deps: &std::collections::HashSet<String>,
) -> Vec<TreeOutcome> {
    let norm = |n: &str| manager.normalize_name(n);
    // Index named outcomes by (normalized name, version) for exact matches,
    // and by name alone for the pip-backtracking reconciliation below. Both
    // keep result matching linear on big trees.
    let mut named: std::collections::HashMap<(String, String), Vec<usize>> =
        std::collections::HashMap::new();
    let mut named_by_name: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (i, o) in outcomes.iter().enumerate() {
        if let TargetOutcome::Resolved { resolved, .. } = o {
            named
                .entry((norm(&resolved.name), resolved.version.clone()))
                .or_default()
                .push(i);
            named_by_name
                .entry(norm(&resolved.name))
                .or_default()
                .push(i);
        }
    }

    let mut transitive = Vec::new();
    for (pkg, verdict) in results {
        // Named targets resolve against the npm registry, so a row from
        // another source is a different artifact even at the same version.
        let exact = match pkg.source {
            None => named.get(&(norm(&pkg.name), pkg.version.clone())),
            Some(_) => None,
        };
        if let Some(indices) = exact {
            for &i in indices {
                if let TargetOutcome::Resolved { verdict: v, .. } = &mut outcomes[i] {
                    *v = verdict.clone();
                }
            }
        } else if let Some(indices) = pkg
            .requested
            .then(|| named_by_name.get(&norm(&pkg.name)))
            .flatten()
        {
            // pip backtracked this named target to a different version. Adopt
            // the installed version on the named row (honesty: the named row
            // must show what installs) and verdict it there. `age` /
            // `resolved.published_at` belonged to the CLI-resolved version, so
            // they no longer describe what installs — drop the provenance
            // (`age = None`) rather than re-fetch on the gate's critical path
            // or print a publish date for the wrong version. Render omits the
            // publish line for these rows.
            for &i in indices {
                if let TargetOutcome::Resolved {
                    resolved,
                    age,
                    verdict: v,
                    ..
                } = &mut outcomes[i]
                {
                    resolved.version = pkg.version.clone();
                    *age = None;
                    *v = verdict.clone();
                }
            }
        } else {
            let origin = if pkg.requested {
                TreeOrigin::Requested
            } else if direct_deps.contains(&pkg.name) {
                TreeOrigin::PreExisting
            } else {
                TreeOrigin::Transitive
            };
            transitive.push(TreeOutcome {
                name: pkg.name,
                version: pkg.version,
                source: pkg.source,
                origin,
                verdict,
            });
        }
    }
    transitive
}

/// Why the gate refuses to run the install. The single owner of both the
/// block decision and the escape hatch the refusal advertises —
/// `render::print_refusal` only maps variants to text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BlockReason {
    /// A known-malicious package (server `malware` flag) is in the
    /// would-install set. Top precedence: an already-installed malicious
    /// package is MORE urgent, so the softer existing-tree framing must not
    /// win. `--force` is the escape.
    Malware,
    /// Every blocking finding predates this command (existing tree only).
    /// `--force` is the escape.
    ExistingTree,
    /// Vulnerable findings. `--force` is the escape.
    Findings,
    /// A named target was published within the configured recency window.
    /// Carries the window so the refusal can name it. Escapes: disable the
    /// gate in config, or `--force` for this install.
    Recency { threshold_days: u32 },
}

pub(super) fn block_reason(report: &PrecheckReport, opts: &PrecheckOptions) -> Option<BlockReason> {
    if opts.force {
        return None;
    }
    // A resolution error means no verdict was obtained for that target, so
    // a fail-closed gate blocks it like `Unverifiable` — otherwise a
    // registry outage silently bypasses the gate. A `Skipped` outcome is a
    // git/URL/path direct reference with no registry `name@version` to check
    // at all; a fail-closed gate blocks that unverifiable target too, so the
    // org guarantee can't be sidestepped with `pip install git+https://…`.
    // `--force` is the escape for all of these.
    let fail_closed = fail_closed(opts);
    if report.verdicts().any(|v| v.blocks(fail_closed)) || (fail_closed && unverified(report)) {
        // Malware outranks the existing-tree/Findings split below.
        if report.malicious_count() > 0 {
            return Some(BlockReason::Malware);
        }
        return Some(if blames_existing_tree(report, opts) {
            BlockReason::ExistingTree
        } else {
            BlockReason::Findings
        });
    }
    // Recency is the softer, second gate: a clean-but-fresh named target
    // blocks only when no vulnerable/unverifiable finding already did.
    if let Some(recency) = &opts.recency {
        if !fresh_named_targets(report, recency.threshold_days).is_empty() {
            return Some(BlockReason::Recency {
                threshold_days: recency.threshold_days,
            });
        }
    }
    None
}

/// Whether any part of the would-install set went unverified — what a
/// fail-closed gate blocks beyond known-bad verdicts: an unverifiable
/// verdict, a resolution error, a skipped git/URL/path target, or a manager
/// that HAS a tree resolver (pip/npm/uv) degraded to `NamedOnly`, leaving the
/// transitive set unchecked. (yarn/pnpm have no resolver, so their NamedOnly
/// is inherent and not a failure — left to the named-only warning.)
pub(super) fn unverified(report: &PrecheckReport) -> bool {
    let tree_degraded_unchecked = report.manager.has_tree_resolver()
        && matches!(report.tree, Some(TreeReport::NamedOnly { .. }));
    report.unverifiable_count() > 0
        || report.error_count() > 0
        || report.skipped_count() > 0
        || tree_degraded_unchecked
}

/// Named install targets whose resolved version was published within
/// `threshold_days`. Unknown age (`None`, pip backtracking to a version we
/// never resolved) never qualifies — recency is best-effort and must not
/// reintroduce stale-provenance blocks. Shared by `block_reason` (the
/// decision) and `render::print_refusal` (which names the offenders).
pub(super) fn fresh_named_targets(
    report: &PrecheckReport,
    threshold_days: u32,
) -> Vec<&TargetOutcome> {
    let window = Duration::from_secs(u64::from(threshold_days) * 86_400);
    report
        .outcomes
        .iter()
        .filter(|o| matches!(o, TargetOutcome::Resolved { age: Some(age), .. } if *age < window))
        .collect()
}

/// True when the block is entirely the existing tree's doing: vulnerable
/// findings exist, no named target blocks, and every *blocking* tree
/// finding (`VerdictStatus::blocks`, same predicate `block_reason` refuses
/// on) genuinely predates this command. A `Requested` finding (pip `-r`)
/// is added by this command and renders as `(from requirements)`; a
/// `Transitive` finding on any install that names targets or requirements
/// files is being pulled in by them right now. Only a truly bare install
/// (`report.bare_install`) or manifest-declared `PreExisting` findings may
/// blame the existing tree.
fn blames_existing_tree(report: &PrecheckReport, opts: &PrecheckOptions) -> bool {
    let fail_closed = fail_closed(opts);
    let named_blocks = report.named_verdicts().any(|v| v.blocks(fail_closed));
    if report.vulnerable_count() == 0 || named_blocks {
        return false;
    }
    let Some(TreeReport::Full { transitive, .. }) = &report.tree else {
        return false;
    };
    transitive
        .iter()
        .filter(|t| t.verdict.blocks(fail_closed))
        .all(|t| match t.origin {
            // A locked pin predates the `npm ci` / `uv sync` that installs it.
            TreeOrigin::PreExisting | TreeOrigin::Locked => true,
            TreeOrigin::Requested => false,
            TreeOrigin::Transitive => report.bare_install,
        })
}

/// Resolve every named target against its registry through the bounded
/// worker pool. Order is preserved: outcome `i` belongs to `targets[i]`.
pub(super) fn verify_all(
    targets: &[InstallTarget],
    opts: &PrecheckOptions,
    now: &chrono::DateTime<chrono::Utc>,
    allow_prerelease: bool,
) -> Vec<TargetOutcome> {
    pooled_map(targets, VERDICT_CONCURRENCY, |t| {
        verify_one(t, opts, now, allow_prerelease)
    })
}

fn verify_one(
    target: &InstallTarget,
    opts: &PrecheckOptions,
    now: &chrono::DateTime<chrono::Utc>,
    allow_prerelease: bool,
) -> TargetOutcome {
    use crate::verify_deps::registry;

    let resolved = match &target.kind {
        TargetKind::Unverifiable { reason } => {
            return TargetOutcome::Skipped {
                target: target.clone(),
                reason: reason.clone(),
            };
        }
        TargetKind::Npm(spec) => {
            registry::npm_resolve(&target.name, spec, opts.npm_registry.as_deref())
        }
        TargetKind::Pypi(spec) => registry::pypi_resolve(
            &target.name,
            spec,
            opts.pypi_registry.as_deref(),
            allow_prerelease,
        ),
    };

    match resolved {
        Ok(resolved) => {
            // Future publish dates clamp to zero.
            let age = now
                .signed_duration_since(resolved.published_at)
                .to_std()
                .unwrap_or_else(|_| Duration::from_secs(0));
            TargetOutcome::Resolved {
                target: target.clone(),
                resolved,
                age: Some(age),
                verdict: VerdictStatus::NotChecked,
            }
        }
        Err(e) => TargetOutcome::Error {
            target: target.clone(),
            error: e,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::super::{
        run_verdict_pass, InstallTarget, PackageManager, TargetKind, TargetOutcome, TreeOrigin,
        TreeOutcome, TreeReport, VerdictStatus,
    };
    use super::*;

    fn should_block_install(report: &PrecheckReport, opts: &PrecheckOptions) -> bool {
        block_reason(report, opts).is_some()
    }

    /// Predicate matrix: force ⇒ never block; vulnerable blocks in every
    /// verdict mode; unverifiable/error/skipped findings block only when the
    /// gate fails closed (authenticated mode or the setting).
    #[test]
    fn block_predicate_matrix() {
        let clean = {
            let mut o = resolved_outcome("pkg", "1.0.0");
            set_verdict(&mut o, VerdictStatus::Clean);
            report_with(vec![o])
        };
        let vulnerable = {
            let mut o = resolved_outcome("pkg", "1.0.0");
            set_verdict(&mut o, VerdictStatus::Vulnerable(vec![]));
            report_with(vec![o])
        };
        let malicious = {
            let mut o = resolved_outcome("pkg", "1.0.0");
            set_verdict(&mut o, VerdictStatus::Malicious(vec![]));
            report_with(vec![o])
        };
        let unverifiable = {
            let mut o = resolved_outcome("pkg", "1.0.0");
            set_verdict(&mut o, VerdictStatus::Unverifiable("503".to_string()));
            report_with(vec![o])
        };
        let resolution_error = report_with(vec![TargetOutcome::Error {
            target: InstallTarget {
                name: "pkg".to_string(),
                display: "pkg==1.0.0".to_string(),
                kind: TargetKind::Unverifiable {
                    reason: "test".to_string(),
                },
            },
            error: "registry unavailable".to_string(),
        }]);
        // A git/URL/path direct reference: verified to `Skipped`, no registry
        // `name@version` to look up. Public mode notes it; authenticated mode
        // blocks it.
        let skipped = report_with(vec![TargetOutcome::Skipped {
            target: InstallTarget {
                name: "pkg".to_string(),
                display: "git+https://example.test/pkg.git".to_string(),
                kind: TargetKind::Unverifiable {
                    reason: "git/URL/path reference".to_string(),
                },
            },
            reason: "git/URL/path reference".to_string(),
        }]);

        assert!(!should_block_install(&clean, &public_opts(false)));
        assert!(should_block_install(&vulnerable, &public_opts(false)));
        assert!(
            should_block_install(&malicious, &public_opts(false)),
            "malicious blocks in public mode"
        );
        assert!(
            should_block_install(&malicious, &authenticated_opts(false)),
            "malicious blocks in authenticated mode"
        );
        assert!(
            !should_block_install(&unverifiable, &public_opts(false)),
            "public mode must fail open on lookup errors"
        );
        assert!(
            should_block_install(&unverifiable, &authenticated_opts(false)),
            "authenticated mode must fail closed on lookup errors"
        );
        assert!(
            !should_block_install(&resolution_error, &public_opts(false)),
            "public mode must fail open when no verdict can be obtained"
        );
        assert!(
            should_block_install(&resolution_error, &authenticated_opts(false)),
            "authenticated mode must fail closed when no verdict can be obtained"
        );
        assert!(
            !should_block_install(&skipped, &public_opts(false)),
            "public mode must let a skipped direct reference through"
        );
        assert!(
            should_block_install(&skipped, &authenticated_opts(false)),
            "authenticated mode must fail closed on an unverifiable direct reference"
        );
        for report in [
            &clean,
            &vulnerable,
            &malicious,
            &unverifiable,
            &resolution_error,
            &skipped,
        ] {
            assert!(
                !should_block_install(report, &public_opts(true)),
                "--force must never block"
            );
            assert!(!should_block_install(report, &authenticated_opts(true)));
        }

        // The install_gate_fail_closed setting: public mode (no token) blocks
        // exactly what authenticated mode blocks, and --force still escapes.
        let mut degraded_tree = {
            let mut o = resolved_outcome("pkg", "1.0.0");
            set_verdict(&mut o, VerdictStatus::Clean);
            report_with(vec![o])
        };
        degraded_tree.tree = Some(TreeReport::NamedOnly {
            reason: "pip dry-run failed".to_string(),
        });
        let fail_closed_public = |force| {
            let mut opts = public_opts(force);
            opts.verdict.as_mut().unwrap().fail_closed_without_token = true;
            opts
        };
        for report in [
            &clean,
            &vulnerable,
            &malicious,
            &unverifiable,
            &resolution_error,
            &skipped,
            &degraded_tree,
        ] {
            assert_eq!(
                should_block_install(report, &fail_closed_public(false)),
                should_block_install(report, &authenticated_opts(false)),
                "the setting must block exactly what authenticated mode blocks"
            );
            assert!(!should_block_install(report, &fail_closed_public(true)));
        }
        assert!(should_block_install(
            &degraded_tree,
            &fail_closed_public(false)
        ));
        assert!(!should_block_install(&degraded_tree, &public_opts(false)));
    }

    /// A clean named outcome plus a vulnerable transitive tree finding must
    /// roll into the block counts: `vulnerable_count() == 1`,
    /// `should_block_install` true without `--force`, false with it.
    #[test]
    fn tree_findings_extend_block_counts() {
        let mut named = resolved_outcome("pkg", "1.0.0");
        set_verdict(&mut named, VerdictStatus::Clean);
        let mut report = report_with(vec![named]);
        report.tree = Some(TreeReport::Full {
            resolved_count: 2,
            transitive: vec![TreeOutcome {
                name: "evildep".to_string(),
                version: "0.4.2".to_string(),
                source: None,
                origin: TreeOrigin::Transitive,
                verdict: VerdictStatus::Vulnerable(vec![]),
            }],
        });

        assert_eq!(report.vulnerable_count(), 1);
        let opts = |force: bool| PrecheckOptions {
            force,
            ..stub_opts()
        };
        assert!(should_block_install(&report, &opts(false)));
        assert!(!should_block_install(&report, &opts(true)));
    }

    /// The existing-tree refusal fires only when every vulnerable finding
    /// predates the command: a `Requested` finding (pip `-r`) is added by
    /// this command, and a `Transitive` finding is being pulled in right
    /// now unless the install is truly bare. `bare_install` is the explicit
    /// discriminator — a requirements-only install also has no named
    /// outcomes, but its resolved set is the command's doing.
    #[test]
    fn refusal_blame_respects_finding_origin() {
        let tree_vulnerable = |origin| TreeOutcome {
            name: "dep".to_string(),
            version: "1.0.0".to_string(),
            source: None,
            verdict: VerdictStatus::Vulnerable(vec![vm("A-1", None)]),
            origin,
        };
        // (origin, named outcomes present, bare_install, expected).
        // (origin, named=false, bare=false) is the requirements-only shape.
        let cases = [
            (TreeOrigin::PreExisting, false, true, true),
            (TreeOrigin::PreExisting, false, false, true),
            (TreeOrigin::PreExisting, true, false, true),
            (TreeOrigin::Locked, false, true, true),
            (TreeOrigin::Transitive, false, true, true),
            (TreeOrigin::Transitive, false, false, false),
            (TreeOrigin::Transitive, true, false, false),
            (TreeOrigin::Requested, false, true, false),
            (TreeOrigin::Requested, false, false, false),
            (TreeOrigin::Requested, true, false, false),
        ];
        for (origin, with_named, bare_install, blames_tree) in cases {
            let outcomes = if with_named {
                vec![resolved_outcome("cleanpkg", "1.0.0")]
            } else {
                vec![]
            };
            let mut report = report_with(outcomes);
            report.bare_install = bare_install;
            report.tree = Some(TreeReport::Full {
                resolved_count: 1,
                transitive: vec![tree_vulnerable(origin)],
            });
            assert_eq!(
                blames_existing_tree(&report, &authenticated_opts(false)),
                blames_tree,
                "origin {origin:?}, with_named {with_named}, bare {bare_install}"
            );
        }
    }

    /// Malware wins the refusal even when every blocking finding predates
    /// the command (bare install, pre-existing tree): the softer
    /// existing-tree framing must not bury a malicious package. The same
    /// shape with a merely-vulnerable verdict keeps the existing-tree blame.
    #[test]
    fn malware_refusal_beats_existing_tree_blame() {
        let tree_finding = |verdict: VerdictStatus| {
            let mut report = report_with(vec![]);
            report.bare_install = true;
            report.tree = Some(TreeReport::Full {
                resolved_count: 1,
                transitive: vec![TreeOutcome {
                    name: "evildep".to_string(),
                    version: "0.4.2".to_string(),
                    source: None,
                    origin: TreeOrigin::PreExisting,
                    verdict,
                }],
            });
            report
        };
        let malicious = tree_finding(VerdictStatus::Malicious(vec![vm("MAL-2024-0002", None)]));
        assert_eq!(
            block_reason(&malicious, &public_opts(false)),
            Some(BlockReason::Malware),
            "pre-existing malicious must refuse as Malware, not ExistingTree"
        );
        let vulnerable = tree_finding(VerdictStatus::Vulnerable(vec![vm("CVE-2024-0002", None)]));
        assert_eq!(
            block_reason(&vulnerable, &public_opts(false)),
            Some(BlockReason::ExistingTree),
            "the merely-vulnerable twin keeps the existing-tree refusal"
        );
    }

    /// A vulnerable NAMED target must never blame the existing tree, even
    /// when a pre-existing tree finding is also vulnerable.
    #[test]
    fn refusal_blame_requires_clean_named_targets() {
        let mut named = resolved_outcome("badpkg", "1.0.0");
        set_verdict(&mut named, VerdictStatus::Vulnerable(vec![vm("A-1", None)]));
        let mut report = report_with(vec![named]);
        report.tree = Some(TreeReport::Full {
            resolved_count: 2,
            transitive: vec![TreeOutcome {
                name: "stickydep".to_string(),
                version: "1.0.0".to_string(),
                source: None,
                verdict: VerdictStatus::Vulnerable(vec![vm("A-2", None)]),
                origin: TreeOrigin::PreExisting,
            }],
        });
        assert!(!blames_existing_tree(&report, &public_opts(false)));
    }

    /// Verdict pass against an in-process stub: a malware-flagged body →
    /// Malicious with matches; 503 override → Unverifiable; no
    /// VerdictConfig → outcomes keep NotChecked.
    #[test]
    fn verdict_pass_maps_stub_responses() {
        use std::collections::HashMap;

        let key = |name: &str| crate::vuln_api_stub::key("pypi", name, "1.0.0");
        let mut checks = HashMap::new();
        checks.insert(
            key("evil"),
            crate::vuln_api_stub::malicious_body(
                "pypi",
                "evil",
                "1.0.0",
                "GHSA-58j3-rgh4-9rjc",
                None,
            ),
        );
        checks.insert(key("flaky"), "{}".to_string());
        let mut statuses = HashMap::new();
        statuses.insert(key("flaky"), 503u16);
        let stub = crate::vuln_api_stub::spawn_with_statuses(checks, statuses);

        let opts = verdict_opts(&stub.base_url);

        let mut outcomes = vec![
            resolved_outcome("evil", "1.0.0"),
            resolved_outcome("flaky", "1.0.0"),
            resolved_outcome("goodpkg", "1.0.0"), // unknown → stub default clean
        ];
        run_verdict_pass(PackageManager::Pip, &mut outcomes, &opts);

        let verdicts: Vec<_> = outcomes
            .iter()
            .map(|o| match o {
                TargetOutcome::Resolved { verdict, .. } => verdict.clone(),
                _ => unreachable!(),
            })
            .collect();
        assert!(
            matches!(&verdicts[0], VerdictStatus::Malicious(m) if m[0].advisory_id == "GHSA-58j3-rgh4-9rjc" && m[0].malware),
            "the wire malware flag classifies malicious (the /check id is the GHSA alias, not a MAL- id)"
        );
        assert!(matches!(&verdicts[1], VerdictStatus::Unverifiable(_)));
        assert!(matches!(&verdicts[2], VerdictStatus::Clean));

        // Without a VerdictConfig the pass is a no-op.
        let mut untouched = vec![resolved_outcome("evil", "1.0.0")];
        let no_verdict = stub_opts();
        run_verdict_pass(PackageManager::Pip, &mut untouched, &no_verdict);
        assert!(matches!(
            &untouched[0],
            TargetOutcome::Resolved {
                verdict: VerdictStatus::NotChecked,
                ..
            }
        ));
    }

    /// The wire malware flag classifies Malicious (here on a GHSA-aliased
    /// id, as real `/check` reports it); a plain CVE with malware:false
    /// stays Vulnerable (the never-mislabel guard, from the safe direction);
    /// a mixed set with one flagged match is Malicious carrying ALL matches.
    #[test]
    fn verdict_pass_classifies_malicious_by_flag_and_mixed_sets() {
        use std::collections::HashMap;

        let key = |name: &str| crate::vuln_api_stub::key("pypi", name, "1.0.0");
        let mut checks = HashMap::new();
        // Flag alone, CVE-style id (non-MAL malicious origin).
        checks.insert(
            key("flagged"),
            crate::vuln_api_stub::malicious_body(
                "pypi",
                "flagged",
                "1.0.0",
                "GHSA-aaaa-bbbb-cccc",
                None,
            ),
        );
        // No malware flag: must stay Vulnerable.
        checks.insert(
            key("plaincve"),
            crate::vuln_api_stub::vulnerable_body(
                "pypi",
                "plaincve",
                "1.0.0",
                "CVE-2024-1111",
                Some("2.0.0"),
            ),
        );
        // Mixed set: one ordinary CVE + one malware-flagged advisory.
        checks.insert(
            key("mixed"),
            r#"{"ecosystem":"pypi","package_name":"mixed","version":"1.0.0","is_vulnerable":true,
            "matches":[{"advisory_id":"CVE-2024-2222","severity_level":"high","tier":1,
                        "vulnerable_version_range":null,"fixed_version":"2.0.0","malware":false},
                       {"advisory_id":"MAL-2024-0009","severity_level":"critical","tier":1,
                        "vulnerable_version_range":null,"fixed_version":null,"malware":true}]}"#
                .to_string(),
        );
        let stub = crate::vuln_api_stub::spawn_with_statuses(checks, HashMap::new());
        let opts = verdict_opts(&stub.base_url);

        let mut outcomes = vec![
            resolved_outcome("flagged", "1.0.0"),
            resolved_outcome("plaincve", "1.0.0"),
            resolved_outcome("mixed", "1.0.0"),
        ];
        run_verdict_pass(PackageManager::Pip, &mut outcomes, &opts);

        let verdicts: Vec<_> = outcomes
            .iter()
            .map(|o| match o {
                TargetOutcome::Resolved { verdict, .. } => verdict.clone(),
                _ => unreachable!(),
            })
            .collect();
        assert!(
            matches!(&verdicts[0], VerdictStatus::Malicious(m) if m[0].malware),
            "wire flag alone must classify Malicious"
        );
        assert!(
            matches!(&verdicts[1], VerdictStatus::Vulnerable(_)),
            "no malware flag must stay Vulnerable (never mislabel)"
        );
        assert!(
            matches!(&verdicts[2], VerdictStatus::Malicious(m) if m.len() == 2),
            "mixed sets classify Malicious and carry ALL matches"
        );
    }

    /// The pool must verdict every job exactly once and return the flagged
    /// job `Malicious` (its `malware` wire flag classifies malicious) with
    /// the rest `Clean`.
    #[test]
    fn verdict_pool_returns_all_results() {
        use std::collections::HashMap;

        let mut checks = HashMap::new();
        checks.insert(
            crate::vuln_api_stub::key("pypi", "evil", "1.0.0"),
            crate::vuln_api_stub::malicious_body(
                "pypi",
                "evil",
                "1.0.0",
                "GHSA-58j3-rgh4-9rjc",
                None,
            ),
        );
        let stub = crate::vuln_api_stub::spawn_with_statuses(checks, HashMap::new());

        let cfg = VerdictConfig {
            base_url: stub.base_url.clone(),
            mode: super::super::VerdictMode::Authenticated {
                token: "test-token".to_string(),
            },
            public_hint: None,
            fail_closed_without_token: false,
        };

        let jobs: Vec<tree::TreePackage> = ["a", "b", "evil", "c", "d", "e"]
            .iter()
            .map(|n| tree::TreePackage {
                name: n.to_string(),
                version: "1.0.0".to_string(),
                source: None,
                requested: false,
            })
            .collect();

        let results = verdict_pool(jobs, &cfg, PackageManager::Pip);
        assert_eq!(results.len(), 6, "all jobs verdicted");
        let flagged = results
            .iter()
            .filter(|(_, v)| matches!(v, VerdictStatus::Malicious(_)))
            .count();
        let clean = results
            .iter()
            .filter(|(_, v)| matches!(v, VerdictStatus::Clean))
            .count();
        assert_eq!(flagged, 1, "only evil flagged");
        assert_eq!(clean, 5, "rest clean");
        let evil = results
            .iter()
            .find(|(p, _)| p.name == "evil")
            .expect("evil present");
        assert!(
            matches!(&evil.1, VerdictStatus::Malicious(m) if m[0].advisory_id == "GHSA-58j3-rgh4-9rjc" && m[0].malware)
        );
    }

    #[test]
    fn verdict_pool_never_scores_an_off_registry_row_from_its_npm_twin() {
        let stub = crate::vuln_api_stub::spawn_with_statuses(
            std::collections::HashMap::new(),
            std::collections::HashMap::new(),
        );
        let cfg = VerdictConfig {
            base_url: stub.base_url.clone(),
            mode: super::super::VerdictMode::Authenticated {
                token: "test-token".to_string(),
            },
            public_hint: None,
            fail_closed_without_token: false,
        };
        let pkg = |source: Option<&str>| tree::TreePackage {
            name: "safe".to_string(),
            version: "1.2.3".to_string(),
            source: source.map(str::to_string),
            requested: false,
        };
        let results = verdict_pool(
            vec![pkg(Some("https://evil.example/")), pkg(None)],
            &cfg,
            PackageManager::Bun,
        );
        let verdicts: Vec<_> = results.iter().map(|(_, v)| v).collect();
        assert!(
            matches!(
                verdicts[..],
                [VerdictStatus::Unverifiable(reason), VerdictStatus::Clean]
                    if reason == "resolved from https://evil.example/, not the npm registry"
            ),
            "{verdicts:?}"
        );
    }

    /// `pooled_map` maps every item and preserves order at any concurrency
    /// (1 = serial, 8 > item count = all workers spawn but some drain empty).
    #[test]
    fn pooled_map_preserves_order_at_any_concurrency() {
        let items: Vec<usize> = (0..6).collect();
        for concurrency in [1usize, 8] {
            assert_eq!(
                pooled_map(&items, concurrency, |i| i * 2),
                vec![0, 2, 4, 6, 8, 10],
                "concurrency {concurrency}"
            );
        }
    }

    /// Leftover origin assignment: pip `requested` ⇒ Requested; manifest
    /// direct dep ⇒ PreExisting; otherwise Transitive. Requested wins over
    /// a direct-dep hit.
    #[test]
    fn apply_verdicts_assigns_origins() {
        let pkg = |name: &str, requested: bool| tree::TreePackage {
            name: name.to_string(),
            version: "1.0.0".to_string(),
            source: None,
            requested,
        };
        let results = vec![
            (pkg("reqdep", true), VerdictStatus::Clean),
            (pkg("predep", false), VerdictStatus::Clean),
            (pkg("deepdep", false), VerdictStatus::Clean),
        ];
        let direct_deps = std::collections::HashSet::from(["predep".to_string()]);
        let mut outcomes = [];
        let mut tree = apply_verdicts(PackageManager::Npm, results, &mut outcomes, &direct_deps);
        tree.sort_by(|a, b| a.name.cmp(&b.name));
        let origins: Vec<(&str, TreeOrigin)> =
            tree.iter().map(|t| (t.name.as_str(), t.origin)).collect();
        assert_eq!(
            origins,
            vec![
                ("deepdep", TreeOrigin::Transitive),
                ("predep", TreeOrigin::PreExisting),
                ("reqdep", TreeOrigin::Requested),
            ]
        );
    }

    fn pkg(name: &str, version: &str, requested: bool) -> tree::TreePackage {
        tree::TreePackage {
            name: name.to_string(),
            version: version.to_string(),
            source: None,
            requested,
        }
    }

    fn named_version(outcome: &TargetOutcome) -> &str {
        match outcome {
            TargetOutcome::Resolved { resolved, .. } => resolved.version.as_str(),
            _ => unreachable!("expected a resolved outcome"),
        }
    }

    fn named_verdict(outcome: &TargetOutcome) -> &VerdictStatus {
        match outcome {
            TargetOutcome::Resolved { verdict, .. } => verdict,
            _ => unreachable!("expected a resolved outcome"),
        }
    }

    fn named_age(outcome: &TargetOutcome) -> Option<Duration> {
        match outcome {
            TargetOutcome::Resolved { age, .. } => *age,
            _ => unreachable!("expected a resolved outcome"),
        }
    }

    /// pip backtracking: the CLI's `pypi_resolve` picked flask 3.0.3 but
    /// werkzeug constrains it, so pip's dry-run installs flask 3.0.2 with
    /// `requested:true`. The exact `(name, version)` match misses, but the
    /// leftover is the SAME named package — it must collapse onto the named
    /// outcome (verdicted at the installed 3.0.2, the named row showing what
    /// installs), with NO duplicate `(from requirements)` finding. The
    /// provenance (`age` / publish date) belonged to 3.0.3, so it must be
    /// dropped rather than reported against the installed 3.0.2.
    #[test]
    fn apply_verdicts_collapses_pip_backtracked_named_target() {
        let mut outcomes = vec![resolved_outcome("flask", "3.0.3")];
        // The CLI-resolved 3.0.3 carried a publish date; the installed 3.0.2
        // has a different one we never fetched.
        assert!(
            named_age(&outcomes[0]).is_some(),
            "CLI-resolved row starts with provenance"
        );
        let results = vec![(
            pkg("flask", "3.0.2", true),
            VerdictStatus::Vulnerable(vec![vm("CVE-1", None)]),
        )];
        let direct_deps = std::collections::HashSet::new();

        let transitive = apply_verdicts(PackageManager::Pip, results, &mut outcomes, &direct_deps);

        assert!(
            transitive.is_empty(),
            "no transitive (from requirements) duplicate for a named package"
        );
        assert_eq!(
            named_version(&outcomes[0]),
            "3.0.2",
            "named row shows the version pip installs, not the CLI-resolved one"
        );
        assert!(
            matches!(named_verdict(&outcomes[0]), VerdictStatus::Vulnerable(_)),
            "named outcome verdicted at the installed version"
        );
        assert_eq!(
            named_age(&outcomes[0]),
            None,
            "the 3.0.3 publish date must not be reported against the installed 3.0.2"
        );

        // The package appears exactly once: one named outcome, zero tree
        // findings — counts reflect a single package.
        let report = report_with(outcomes);
        let report = PrecheckReport {
            tree: Some(TreeReport::Full {
                resolved_count: 1,
                transitive,
            }),
            ..report
        };
        assert_eq!(report.vulnerable_count(), 1, "flask counted once");
    }

    /// An exact `(name, version)` match still collapses onto the named
    /// outcome unchanged — the version is untouched and the verdict lands.
    #[test]
    fn apply_verdicts_exact_named_match_unchanged() {
        let mut outcomes = vec![resolved_outcome("flask", "3.0.3")];
        let results = vec![(
            pkg("flask", "3.0.3", true),
            VerdictStatus::Vulnerable(vec![vm("CVE-1", None)]),
        )];
        let direct_deps = std::collections::HashSet::new();

        let transitive = apply_verdicts(PackageManager::Pip, results, &mut outcomes, &direct_deps);

        assert!(transitive.is_empty());
        assert_eq!(named_version(&outcomes[0]), "3.0.3");
        assert!(matches!(
            named_verdict(&outcomes[0]),
            VerdictStatus::Vulnerable(_)
        ));
        assert!(
            named_age(&outcomes[0]).is_some(),
            "an exact match keeps the resolved version's provenance"
        );
    }

    /// npm multi-version must NOT collapse: the same name legitimately
    /// appears at two versions in one tree (nested node_modules). Neither is
    /// a named-and-requested pip target (npm never sets `requested`), so both
    /// stay distinct tree findings rather than folding into one.
    #[test]
    fn apply_verdicts_keeps_npm_multi_version_distinct() {
        // A named outcome shares the name to prove name-only matching is NOT
        // used for npm: the by-name index exists, but the requested guard
        // keeps both copies out of it.
        let mut outcomes = vec![resolved_outcome("lodash", "4.17.21")];
        let results = vec![
            (pkg("lodash", "4.17.20", false), VerdictStatus::Clean),
            (pkg("lodash", "3.10.1", false), VerdictStatus::Clean),
        ];
        let direct_deps = std::collections::HashSet::new();

        let mut transitive =
            apply_verdicts(PackageManager::Npm, results, &mut outcomes, &direct_deps);
        transitive.sort_by(|a, b| a.version.cmp(&b.version));

        let versions: Vec<&str> = transitive.iter().map(|t| t.version.as_str()).collect();
        assert_eq!(
            versions,
            vec!["3.10.1", "4.17.20"],
            "both npm copies stay distinct findings"
        );
        // The named lodash@4.17.21 keeps its own version untouched.
        assert_eq!(named_version(&outcomes[0]), "4.17.21");
    }
}
