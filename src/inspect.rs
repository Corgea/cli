use crate::config::Config;
use crate::scanners;
use crate::utils;
use std::time::SystemTime;
pub struct InspectArgs<'a> {
    pub issues: &'a bool,
    pub json: &'a bool,
    pub summary: &'a bool,
    pub fix_explanation: &'a bool,
    pub fix_diff: &'a bool,
    pub include_reachability: bool,
    pub id: &'a String,
}

pub fn run(config: &Config, args: InspectArgs) {
    let InspectArgs {
        issues,
        json,
        summary,
        fix_explanation,
        fix_diff,
        include_reachability,
        id,
    } = args;
    fn print_section(title: &str, value: impl ToString) {
        println!("{:<15}: {}", title, value.to_string());
        println!("-------------------------");
    }
    println!();
    if *issues {
        let show_everything = !*summary && !*fix_explanation && !*fix_diff;
        let issue_details = match utils::api::get_issue(&config.get_url(), id, include_reachability)
        {
            Ok(issue) => issue,
            Err(e) => {
                log::error!(
                    "Failed to fetch issue details for issue ID {} with error:\n{}",
                    id,
                    e
                );
                if e.to_string().contains("404") {
                    println!("If you're trying to inspect a scan make sure to remove the --issue argument");
                }
                std::process::exit(1);
            }
        };
        if *json {
            // `Issue` does not serialize these maps. List and scan-report JSON
            // re-emit that struct, and the blocking-rules list path uses a
            // second struct that never had the fields.
            let mut body = serde_json::to_value(&issue_details).unwrap();
            if let Some(issue) = body
                .get_mut("issue")
                .and_then(|value| value.as_object_mut())
            {
                if let Some(scanner_metadata) = &issue_details.issue.scanner_metadata {
                    issue.insert(
                        "scanner_metadata".to_string(),
                        serde_json::Value::Object(scanner_metadata.clone()),
                    );
                }
                if let Some(metadata) = &issue_details.issue.metadata {
                    issue.insert(
                        "metadata".to_string(),
                        serde_json::Value::Object(metadata.clone()),
                    );
                }
            }
            println!("{}", serde_json::to_string_pretty(&body).unwrap());
            return;
        }
        if *summary || show_everything {
            print_section("Issue ID", &issue_details.issue.id);
            print_section("Urgency", &issue_details.issue.urgency);
            print_section("Category", &issue_details.issue.classification.name);
            print_section("File Path", &issue_details.issue.location.file.path);
            print_section(
                "Line Num",
                issue_details.issue.location.line_number.to_string(),
            );
            print_section(
                "Status",
                utils::generic::get_status(&issue_details.issue.status),
            );
            let scanner_metadata = issue_details.issue.combined_scanner_metadata();
            if !scanner_metadata.is_empty() {
                println!("Scanner Metadata:");
                for (key, value) in &scanner_metadata {
                    println!("  {:<13}: {}", key, value);
                }
                println!("-------------------------");
            }
        }
        // Shown with every section choice: the flag asks for it, so --fix or
        // --diff alone must not fetch it and then print nothing.
        if include_reachability {
            print_reachability(issue_details.issue.reachability.as_ref());
        }
        if let Some(ref details) = issue_details.issue.details {
            if let Some(ref explanation) = details.explanation {
                if *summary || show_everything {
                    println!(
                        "Explanation:\n\n{}\n-------------------------",
                        utils::terminal::format_code(explanation)
                    )
                }
            }
        }
        if let Some(auto_fix_suggestion) = issue_details.issue.auto_fix_suggestion {
            if *fix_explanation || show_everything {
                if show_everything {
                    utils::terminal::prompt_to_continue_or_exit(Some("\nTo continue to viewing the fix explanation please press enter, otherwise Ctrl+C to exit.\n"));
                }
                if let Some(ref patch) = &auto_fix_suggestion.patch {
                    utils::terminal::print_with_pagination(&format!(
                        "Fix Explanation:\n\n{}\n-------------------------",
                        utils::terminal::format_code(&patch.explanation)
                    ));
                }
            }
            if *fix_diff || show_everything {
                if show_everything {
                    utils::terminal::prompt_to_continue_or_exit(Some("\nTo continue to viewing the diff of the fix please press enter, otherwise Ctrl+C to exit.\n"));
                }
                if let Some(ref patch) = &auto_fix_suggestion.patch {
                    utils::terminal::print_with_pagination(&utils::terminal::format_diff(
                        &patch.diff,
                    ));
                }
            }
        }
    } else {
        let scan_details = match utils::api::get_scan(&config.get_url(), id, None) {
            Ok(details) => details,
            Err(e) => {
                log::error!("Failed to fetch scan details for scan ID {}: {}", id, e);
                if e.to_string().contains("404") {
                    println!(
                        "If you're trying to inspect an issues make sure to pass --issue argument"
                    );
                }
                std::process::exit(1);
            }
        };
        if *json {
            println!("{}", serde_json::to_string_pretty(&scan_details).unwrap());
            return;
        }
        print_section("Scan ID", &scan_details.id);
        print_section("Repository", scan_details.repo.as_deref().unwrap_or("N/A"));
        print_section("Branch", scan_details.branch.as_deref().unwrap_or("N/A"));

        print_section("Status", scan_details.status);
        print_section("Project", &scan_details.project);
        print_section("Engine", &scan_details.engine);
        let created_at = chrono::DateTime::<chrono::Utc>::from(SystemTime::now())
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        print_section("Created At", &created_at);
        if let Ok(counts) = utils::api::get_all_issues(
            &config.get_url(),
            &scan_details.project,
            Some(scan_details.id.clone()),
            utils::api::FalsePositives::Exclude,
        )
        .map(|issues| scanners::summary::legacy_urgency_counts(&issues))
        {
            let total_issues = counts.values().sum::<usize>();
            let order = vec!["CR", "HI", "ME", "LO"];
            for urgency in order {
                if let Some(count) = counts.get(urgency) {
                    print_section(&format!("{} Issues", urgency), count.to_string());
                }
            }
            print_section("Total Issues", total_issues);
        };
    }
}

/// The reachability block of `inspect --issue --include-reachability`: whether
/// an endpoint reaches the issue, how many do, and which.
fn print_reachability(reachability: Option<&serde_json::Value>) {
    let Some(reachability) = reachability else {
        println!("{:<15}: N/A", "Reachable");
        println!("-------------------------");
        return;
    };
    let is_reachable = reachability
        .get("is_reachable")
        .and_then(|value| value.as_bool());
    let endpoints = reachability
        .get("endpoints")
        .and_then(|value| value.as_array());
    // Without the endpoint list, the count the server sent is the only
    // number there is; with neither, the count is not known, not zero.
    let endpoint_count = match endpoints {
        Some(endpoints) => endpoints.len().to_string(),
        None => reachability
            .get("endpoint_count")
            .and_then(|value| value.as_u64())
            .map_or("N/A".to_string(), |count| count.to_string()),
    };
    let endpoints = endpoints.map(Vec::as_slice).unwrap_or_default();
    println!(
        "{:<15}: {}",
        "Reachable",
        is_reachable.map_or("N/A".to_string(), |value| value.to_string())
    );
    println!("-------------------------");
    println!("{:<15}: {}", "Endpoint Count", endpoint_count);
    println!("-------------------------");
    if endpoints.is_empty() {
        return;
    }
    println!("Endpoints:");
    for endpoint in endpoints {
        let text = |field: &str| endpoint.get(field).and_then(|value| value.as_str());
        let mut line = format!(
            "  {} {}",
            text("method").unwrap_or("?"),
            text("path").unwrap_or("?")
        );
        if let Some(file_path) = text("file_path") {
            line.push_str(&format!(" ({file_path}"));
            if let Some(line_number) = endpoint.get("line_number").and_then(|v| v.as_u64()) {
                line.push_str(&format!(":{line_number}"));
            }
            line.push(')');
        }
        println!("{line}");
    }
    println!("-------------------------");
}
