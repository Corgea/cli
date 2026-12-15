use crate::config::Config;
use crate::log::debug;
use crate::utils;
use crate::utils::api::ProjectSelector;
use serde_json::json;
use std::path::Path;

#[derive(Default)]
pub struct ListArgs {
    /// List the company's projects instead of one project's scans.
    pub projects: bool,
    pub issues: bool,
    pub sca_issues: bool,
    pub code_quality: bool,
    pub json: bool,
    pub page: Option<u16>,
    pub page_size: Option<u16>,
    pub scan_id: Option<String>,
    /// Ask the server for reachability and show it. Security and SCA issue
    /// listings only.
    pub include_reachability: bool,
    /// Only scans of this branch. Applies to the scan listing alone.
    pub branch: Option<String>,
    /// Only full or only partial scans. Applies to the scan listing alone.
    pub scan_type: Option<utils::api::ScanTypeFilter>,
    pub selector: ProjectSelector,
}

pub fn run(config: &Config, args: ListArgs) {
    let ListArgs {
        projects,
        issues,
        sca_issues,
        code_quality,
        json,
        page,
        page_size,
        scan_id,
        include_reachability,
        branch,
        scan_type,
        selector,
    } = args;
    println!();
    if projects {
        list_projects(config, selector.repo.as_deref(), page, page_size, json);
    } else if sca_issues {
        // Only an explicit --project-name/--repo scopes the SCA listing: the
        // endpoint takes `project`, but unflagged `--sca-issues` has always
        // returned the company-wide latest scan and narrowing that silently is
        // not this change's to make. Without a selector the name below stays
        // what it was — error copy only.
        let resolved = (scan_id.is_none() && selector.is_set())
            .then(|| utils::api::resolve_project_or_exit(&config.get_url(), &selector));
        let project_name = resolved
            .as_ref()
            .map(|r| r.query_name.clone())
            .unwrap_or_else(|| utils::generic::determine_project_name(None));
        let sca_issues_response = match utils::api::get_sca_issues(
            &config.get_url(),
            Some(page.unwrap_or(1)),
            page_size,
            scan_id.clone(),
            resolved.as_ref().map(|r| r.query_name.as_str()),
            include_reachability,
        ) {
            Ok(response) => response,
            Err(e) => {
                debug(&format!("Error Sending Request: {}", e));
                if e.to_string().contains("404") {
                    if let Some(id) = &scan_id {
                        log::error!("Scan with ID '{}' doesn't exist or has no SCA issues. Please run 'corgea scan' to create a new scan for this project.", id);
                    } else {
                        log::error!("No SCA issues found for project '{}'. Please run 'corgea scan' to create a new scan for this project.", project_name);
                    }
                } else {
                    log::error!(
                        "Unable to fetch SCA issues. Please check your connection and ensure that:\n\
                        - The server URL is reachable.\n\
                        - Your authentication token is valid.\n\n\
                        Check out our docs at https://docs.corgea.app/install_cli#login-with-the-cli {}",
                        e
                    );
                }
                std::process::exit(1);
            }
        };

        if json {
            let output = serde_json::json!({
                "page": sca_issues_response.page,
                "total_pages": sca_issues_response.total_pages,
                "total_issues": sca_issues_response.total_issues,
                "results": &sca_issues_response.issues
            });
            println!("{}", serde_json::to_string_pretty(&output).unwrap());
            return;
        }

        let mut table = vec![vec![
            "Issue ID".to_string(),
            "Package".to_string(),
            "Version".to_string(),
            "Fix Version".to_string(),
            "Severity".to_string(),
            "Classification".to_string(),
            "CVE".to_string(),
            "Ecosystem".to_string(),
            "File Path".to_string(),
        ]];
        if include_reachability {
            table[0].push("Reachability".to_string());
        }

        for issue in &sca_issues_response.issues {
            let path = Path::new(&issue.location.path);
            let path_parts: Vec<&str> = path
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect();

            let shortened_path = if path_parts.len() > 2 {
                let base_part = if path_parts[0].len() > 1 {
                    path_parts[0]
                } else {
                    path_parts[1]
                };
                format!("{}/../{}", base_part, path_parts[path_parts.len() - 1]).to_string()
            } else {
                issue.location.path.clone()
            };

            let mut row = vec![
                issue.id.clone(),
                issue.package.name.clone().unwrap_or("N/A".to_string()),
                issue.package.version.clone().unwrap_or("N/A".to_string()),
                issue
                    .package
                    .fix_version
                    .clone()
                    .unwrap_or("N/A".to_string()),
                issue.severity.clone().unwrap_or("N/A".to_string()),
                issue.classification.clone().unwrap_or("N/A".to_string()),
                issue.cve.clone().unwrap_or("N/A".to_string()),
                issue.package.ecosystem.clone().unwrap_or("N/A".to_string()),
                shortened_path,
            ];
            if include_reachability {
                row.push(reachability_field(issue.reachability.as_ref(), "status"));
            }
            table.push(row);
        }

        utils::terminal::print_table(
            table,
            Some(sca_issues_response.page),
            Some(sca_issues_response.total_pages),
        );
    } else if issues || code_quality {
        // The --scan-id route hits /scan/{id}/issues[/quality] and ignores the
        // project.
        let resolved = scan_id
            .is_none()
            .then(|| utils::api::resolve_project_or_exit(&config.get_url(), &selector));
        let project_name = resolved
            .as_ref()
            .map(|r| r.query_name.clone())
            .unwrap_or_default();
        let issue_kind = if code_quality {
            "code quality issues"
        } else {
            "scan issues"
        };
        let fetch_result = if code_quality {
            utils::api::get_quality_issues(
                &config.get_url(),
                &project_name,
                Some(page.unwrap_or(1)),
                page_size,
                scan_id.clone(),
            )
        } else {
            utils::api::get_scan_issues(
                &config.get_url(),
                &project_name,
                Some(page.unwrap_or(1)),
                page_size,
                scan_id.clone(),
                false,
                include_reachability,
            )
        };
        let issues_response = match fetch_result {
            Ok(response) => response,
            Err(e) => {
                debug(&format!("Error Sending Request: {}", e));
                if e.to_string().contains("404") {
                    // `resolved` is None exactly on the --scan-id route.
                    match &resolved {
                        None => log::error!("Scan with ID '{}' doesn't exist. Please run 'corgea scan' to create a new scan for this project.", scan_id.as_ref().unwrap()),
                        Some(r) if r.confirmed => log::error!("Project '{}' has no issues yet. Run 'corgea scan' to create a scan for this project.", project_name),
                        Some(r) => log::error!(
                            "No Corgea project found for {}. Run 'corgea scan' to create one, or pass --project-name <NAME>.",
                            r.tried_label
                        ),
                    }
                } else {
                    log::error!(
                        "Unable to fetch {issue_kind}. Please check your connection and ensure that:\n\
                        - The server URL is reachable.\n\
                        - Your authentication token is valid.\n\n\
                        Check out our docs at https://docs.corgea.app/install_cli#login-with-the-cli {}",
                        e
                    );
                }
                std::process::exit(1);
            }
        };
        let mut render_blocking_rules = false;
        let mut blocking_rules: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();

        // Blocking rules are a security-listing concern. Skip the enrichment for
        // code quality so a blocking-rules API failure can't take down the CQ
        // listing and so Blocking columns aren't driven by non-CQ findings.
        if let Some(id) = scan_id.as_ref().filter(|_| !code_quality) {
            let mut page: u32 = 1;
            loop {
                match utils::api::check_blocking_rules(
                    &config.get_url(),
                    id,
                    Some(page),
                    None,
                    false,
                ) {
                    Ok(rules) => {
                        if rules.block {
                            render_blocking_rules = true;
                            for issue in rules.blocking_issues {
                                blocking_rules.insert(issue.id, issue.triggered_by_rules.join(","));
                            }
                            if rules.total_pages == page {
                                break;
                            }
                            page += 1;
                        } else {
                            break;
                        }
                    }
                    Err(e) => {
                        log::error!("Failed to check blocking rules: {}", e);
                        std::process::exit(1);
                    }
                }
            }
        }

        if json {
            let mut json = serde_json::json!({
                "page": issues_response.page,
                "total_pages": issues_response.total_pages,
                "results": &issues_response.issues
            });
            if render_blocking_rules {
                json["results"] = serde_json::json!(issues_response
                    .issues
                    .unwrap_or_default()
                    .iter()
                    .map(|issue| {
                        serde_json::json!(utils::api::IssueWithBlockingRules {
                            id: issue.id.clone(),
                            scan_id: issue.scan_id.clone(),
                            status: issue.status.clone(),
                            urgency: issue.urgency.clone(),
                            created_at: issue.created_at.clone(),
                            classification: issue.classification.clone(),
                            location: issue.location.clone(),
                            details: issue.details.clone(),
                            auto_triage: issue.auto_triage.clone(),
                            auto_fix_suggestion: issue.auto_fix_suggestion.clone(),
                            reachability: issue.reachability.clone(),
                            blocked: blocking_rules.contains_key(&issue.id),
                            blocking_rules: if blocking_rules.contains_key(&issue.id) {
                                Some(vec![blocking_rules.get(&issue.id).unwrap().clone()])
                            } else {
                                None
                            }
                        })
                    })
                    .collect::<Vec<_>>());
            }
            let output = json!(json);
            println!("{}", serde_json::to_string_pretty(&output).unwrap());
            return;
        }
        let mut table_header = vec![
            "Issue ID".to_string(),
            "Category".to_string(),
            "Urgency".to_string(),
            "File Path".to_string(),
            "Line".to_string(),
        ];
        if include_reachability {
            table_header.push("Reachable".to_string());
            table_header.push("Endpoints".to_string());
        }
        if render_blocking_rules {
            table_header.push("Blocking".to_string());
            table_header.push("Rule ID".to_string());
        }
        let mut table = vec![table_header];

        for issue in &issues_response.issues.unwrap_or_default() {
            let classification_display = issue.classification.id.clone();
            let path = Path::new(&issue.location.file.path);
            let path_parts: Vec<&str> = path
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect();

            let shortened_path = if path_parts.len() > 2 {
                let base_part = if path_parts[0].len() > 1 {
                    path_parts[0]
                } else {
                    path_parts[1]
                };
                format!("{}/../{}", base_part, path_parts[path_parts.len() - 1]).to_string()
            } else {
                issue.location.file.path.clone()
            };
            let mut row = vec![
                issue.id.clone(),
                classification_display,
                issue.urgency.clone(),
                shortened_path,
                issue.location.line_number.to_string(),
            ];
            if include_reachability {
                let reachability = issue.reachability.as_ref();
                row.push(reachability_field(reachability, "is_reachable"));
                row.push(reachability_field(reachability, "endpoint_count"));
            }
            if render_blocking_rules {
                row.push(blocking_rules.contains_key(&issue.id).to_string());
                row.push(
                    blocking_rules
                        .get(&issue.id)
                        .unwrap_or(&"".to_string())
                        .to_string(),
                );
            }
            table.push(row);
        }

        utils::terminal::print_table(table, issues_response.page, issues_response.total_pages);
    } else {
        let resolved = utils::api::resolve_project_or_exit(&config.get_url(), &selector);
        let project_name = &resolved.query_name;
        let (scans, page, total_pages) = match utils::api::query_scan_list(
            &config.get_url(),
            Some(project_name),
            page,
            page_size,
            branch.as_deref(),
            scan_type,
        ) {
            Ok(scans) => {
                let page = scans.page;
                let total_pages = scans.total_pages;
                // The server already filtered by the resolved project; the old
                // client-side `scan.project == cwd_basename` pass would discard
                // every repo-resolved scan. (COR-1577)
                (scans.scans.unwrap_or_default(), page, total_pages)
            }
            Err(e) => {
                if e.to_string().contains("404") {
                    log::error!(
                        "No Corgea project found for {}. Run 'corgea scan' to create one, or pass --project-name <NAME>.",
                        resolved.tried_label
                    );
                } else {
                    log::error!(
                        "Unable to fetch scans. Please check your connection and ensure that:\n\
                        - The server URL is reachable.\n\
                        - Your authentication token is valid.\n\n\
                        Check out our docs at https://docs.corgea.app/install_cli#login-with-the-cli"
                    );
                }
                std::process::exit(1);
            }
        };
        if json {
            let output = json!({
                "page": page,
                "total_pages": total_pages,
                "results": scans
            });
            // The envelope prints first so JSON consumers get valid stdout even
            // when the miss below exits 1.
            println!("{}", serde_json::to_string_pretty(&output).unwrap());
        }
        // An unresolved project is a miss (exit 1, as --issues and `wait`); a
        // confirmed project with no scans is a valid empty result. So is an
        // explicit --project-name: /scans answers 200-empty either way, so the
        // caller's own exact name is the better authority.
        if scans.is_empty() && !resolved.confirmed && selector.name.is_none() {
            // With --branch or --scan-type the empty page may only mean the
            // filter matched nothing, and a page past the first may only be
            // past the end, so the project is asked for any scan at all
            // before it is called missing.
            let filtered =
                branch.is_some() || scan_type.is_some() || page.is_some_and(|page| page > 1);
            let has_scans_outside_the_filter = filtered
                && match utils::api::query_scan_list(
                    &config.get_url(),
                    Some(project_name),
                    Some(1),
                    Some(1),
                    None,
                    None,
                ) {
                    Ok(unfiltered) => !unfiltered.scans.unwrap_or_default().is_empty(),
                    // A failed request says nothing about the project.
                    Err(e) => {
                        log::error!("Unable to check whether the project has any scans: {}", e);
                        std::process::exit(1);
                    }
                };
            if !has_scans_outside_the_filter {
                log::error!(
                    "No Corgea project found for {}. Run 'corgea scan' to create one, or pass --project-name <NAME>.",
                    resolved.tried_label
                );
                std::process::exit(1);
            }
        }
        if json {
            return;
        }
        if scans.is_empty() {
            // An empty page past the first says where the list ends, not
            // that there is nothing to list.
            if let Some(page) = page.filter(|page| *page > 1) {
                println!("Page {} has no scans.", page);
                return;
            }
            if branch.is_none() && scan_type.is_none() {
                println!(
                    "Project '{}' has no scans yet. Run 'corgea scan' to create one.",
                    project_name
                );
                return;
            }
            let kind = scan_type.map_or(String::new(), |t| format!("{} ", t.as_str()));
            let on_branch = branch
                .as_ref()
                .map_or(String::new(), |b| format!(" on branch '{}'", b));
            println!(
                "Project '{}' has no {}scans{}.",
                project_name, kind, on_branch
            );
            return;
        }
        let mut table = vec![vec![
            "Scan ID".to_string(),
            "Project".to_string(),
            "Status".to_string(),
            "Repo".to_string(),
            "Branch".to_string(),
            "SHA".to_string(),
        ]];

        for scan in &scans {
            table.push(vec![
                scan.id.clone(),
                scan.project.clone(),
                scan.status.clone(),
                format_short_repo(scan.repo.as_deref()),
                scan.branch.clone().unwrap_or("N/A".to_string()),
                format_short_sha(scan.git_sha.as_deref()),
            ]);
        }

        utils::terminal::print_table(table, page, total_pages);
    }
}

/// `corgea list --projects`: one page of the projects the caller can see,
/// narrowed to those of `repo` when given.
fn list_projects(
    config: &Config,
    repo: Option<&str>,
    page: Option<u16>,
    page_size: Option<u16>,
    json: bool,
) {
    // The server matches the text inside the stored repository URL, so a full
    // remote is cut down to its path: the stored form may differ in scheme,
    // host alias or `.git`, and a remote can carry a credential.
    let repo_filter = repo.map(|repo| match utils::generic::parse_repo_arg(repo) {
        Ok(repo) => repo.path,
        Err(message) => {
            log::error!("{}", message);
            std::process::exit(1);
        }
    });
    let page = page.unwrap_or(1);
    let mut response = match utils::api::get_projects_page_json(
        &config.get_url(),
        repo_filter.as_deref(),
        page,
        page_size,
    ) {
        Ok(Some(response)) => response,
        Ok(None) => {
            log::error!("This Corgea server does not offer the project listing.");
            std::process::exit(1);
        }
        Err(e) => {
            debug(&format!("Error Sending Request: {}", e));
            log::error!(
                "Unable to fetch projects. Please check your connection and ensure that:\n\
                - The server URL is reachable.\n\
                - Your authentication token is valid.\n\n\
                Check out our docs at https://docs.corgea.app/install_cli#login-with-the-cli {}",
                e
            );
            std::process::exit(1);
        }
    };
    // A 200 without the list is not an empty listing.
    let Some(projects) = response
        .get_mut("projects")
        .and_then(|projects| projects.as_array_mut())
    else {
        debug(&format!("/projects response body: {}", response));
        log::error!("Unable to fetch projects: the server's answer holds no project list.");
        std::process::exit(1);
    };
    // The JSON output is the server's answer, so a credential stored in a
    // repository URL is taken out here, before either output prints it.
    for project in projects.iter_mut() {
        if let Some(repo_url) = project.get_mut("repo_url") {
            if let Some(stored) = repo_url.as_str() {
                *repo_url = json!(utils::generic::strip_remote_credentials(stored));
            }
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&response).unwrap());
        return;
    }
    let projects = response["projects"].as_array().unwrap();
    if projects.is_empty() {
        // An empty page past the first says where the list ends, not that
        // there is nothing to list.
        if page > 1 {
            println!("Page {} has no projects.", page);
            return;
        }
        match &repo_filter {
            Some(repo) => println!("No projects found with '{}' in the repository URL.", repo),
            None => println!("No projects found."),
        }
        return;
    }
    let mut table = vec![vec!["Project".to_string(), "Repo".to_string()]];
    for project in projects {
        let text = |field: &str| project.get(field).and_then(|value| value.as_str());
        table.push(vec![
            text("name").unwrap_or("N/A").to_string(),
            format_short_repo(text("repo_url")),
        ]);
    }
    let page_number = |field: &str| {
        response
            .get(field)
            .and_then(|value| value.as_u64())
            .and_then(|value| u32::try_from(value).ok())
    };
    utils::terminal::print_table(table, page_number("page"), page_number("total_pages"));
}

/// A repository URL as the list tables show it: the path after the host,
/// `owner/repo` or `group/subgroup/repo`, without `.git`. A value with no host
/// is shown as it is. Missing → "N/A".
fn format_short_repo(repo: Option<&str>) -> String {
    let Some(repo) = repo.map(str::trim).filter(|repo| !repo.is_empty()) else {
        return "N/A".to_string();
    };
    utils::generic::repo_path_as_written(repo).unwrap_or_else(|| {
        // Shown as stored, less any credential in it.
        let repo = utils::generic::strip_remote_credentials(repo);
        let slug = repo.trim_end_matches('/');
        slug.strip_suffix(".git").unwrap_or(slug).to_string()
    })
}

/// One field of an issue's `reachability` object as a table cell. "N/A" when
/// the server sent no reachability (it predates the parameter) or no such field.
fn reachability_field(reachability: Option<&serde_json::Value>, field: &str) -> String {
    match reachability.and_then(|r| r.get(field)) {
        None | Some(serde_json::Value::Null) => "N/A".to_string(),
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
    }
}

/// Format a git SHA for the list table. Missing/blank → "N/A"; otherwise first 8 chars.
fn format_short_sha(git_sha: Option<&str>) -> String {
    git_sha
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(8).collect::<String>())
        .unwrap_or_else(|| "N/A".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_short_repo_is_the_path_after_the_host() {
        assert_eq!(format_short_repo(None), "N/A");
        assert_eq!(
            format_short_repo(Some("https://github.com/acme/api.git")),
            "acme/api"
        );
        for (stored, shown) in [
            ("https://github.com/acme/api", "acme/api"),
            ("https://github.com/acme/api/", "acme/api"),
            ("https://github.com/Acme/API.git", "Acme/API"),
            ("git@github.com:acme/api.git", "acme/api"),
            ("acme/api", "acme/api"),
            ("https://gitlab.com/acme/widgets/api", "acme/widgets/api"),
            (
                "https://gitlab.com/acme/api-utils/api",
                "acme/api-utils/api",
            ),
        ] {
            assert_eq!(format_short_repo(Some(stored)), shown, "{stored}");
        }
        assert_eq!(format_short_repo(Some("  ")), "N/A");
        // No path can be read from it, so it is shown whole, without the credential.
        assert_eq!(
            format_short_repo(Some("https://user:secret@git.example/api.git")),
            "https://git.example/api"
        );
    }

    #[test]
    fn reachability_field_reads_what_the_server_sent() {
        let sast = json!({"is_reachable": true, "endpoint_count": 3});
        assert_eq!(reachability_field(Some(&sast), "is_reachable"), "true");
        assert_eq!(reachability_field(Some(&sast), "endpoint_count"), "3");
        let sca = json!({"status": "dead_dependency", "description": null});
        assert_eq!(reachability_field(Some(&sca), "status"), "dead_dependency");
        assert_eq!(reachability_field(Some(&sca), "description"), "N/A");
        assert_eq!(reachability_field(Some(&sca), "missing"), "N/A");
        assert_eq!(reachability_field(None, "status"), "N/A");
    }

    #[test]
    fn format_short_sha_missing_or_blank_is_na() {
        assert_eq!(format_short_sha(None), "N/A");
        assert_eq!(format_short_sha(Some("")), "N/A");
        assert_eq!(format_short_sha(Some("   ")), "N/A");
    }

    #[test]
    fn format_short_sha_truncates_to_eight_chars() {
        assert_eq!(format_short_sha(Some("abcdef0123456789")), "abcdef01");
        assert_eq!(format_short_sha(Some("abc")), "abc");
    }
}
