use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::{env, fs, io};

pub const DEFAULT_VULN_API_URL: &str = "https://cve-worker-staging.corgea.workers.dev";

/// Whether `DEFAULT_VULN_API_URL` is an endpoint Corgea tokens belong to.
/// The `-staging` hostname is historical: this worker serves as the production
/// vuln-api, so a token may be sent to it and authenticated (fail-closed)
/// verdicts apply by default. Set to `false` if the default is ever repointed
/// at an endpoint that customer tokens should not reach — token-send and
/// fail-closed then both require the explicit opt-in.
pub const DEFAULT_VULN_API_URL_IS_PRODUCTION: bool = true;

#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    pub(crate) url: String,
    pub(crate) debug: i8,
    pub(crate) token: String,
    #[serde(default)]
    pub(crate) default_agent: Option<String>,
    /// Install-gate recency check: block installs of packages published within
    /// `recency_threshold_days`. On by default; toggle off to stop those
    /// failures. Defaulted (not `Option`) so an upgraded config without the
    /// field inherits the gate rather than silently disabling it.
    #[serde(default = "default_recency_gate")]
    pub(crate) recency_gate: bool,
    #[serde(default = "default_recency_threshold_days")]
    pub(crate) recency_threshold_days: u32,
    /// Install gate: fail closed — block unverifiable verdicts, lookup and
    /// resolution errors, skipped targets and a degraded tree — even when no
    /// token is sent. Off by default. Never causes a token to be sent.
    #[serde(default)]
    pub(crate) install_gate_fail_closed: bool,
}

fn default_recency_gate() -> bool {
    true
}

fn default_recency_threshold_days() -> u32 {
    14
}

impl Config {
    fn config_path() -> io::Result<PathBuf> {
        let mut dir_path =
            dirs::home_dir().ok_or(io::Error::other("Unable to get home directory"))?;

        dir_path.push(".corgea");

        if !dir_path.exists() {
            fs::create_dir_all(&dir_path)?;
        }

        let mut file_path = dir_path;
        file_path.push("config.toml");

        Ok(file_path)
    }

    /// The settings a fresh install starts from, before anything is persisted.
    pub fn defaults() -> Self {
        Self {
            url: "https://www.corgea.app".to_string(),
            debug: 0,
            token: "".to_string(),
            default_agent: None,
            recency_gate: default_recency_gate(),
            recency_threshold_days: default_recency_threshold_days(),
            install_gate_fail_closed: false,
        }
    }

    fn apply_env_overrides(&mut self) {
        if let Ok(corgea_debug) = env::var("CORGEA_DEBUG") {
            self.debug = corgea_debug.parse::<i8>().unwrap_or(0);
        }
    }

    pub fn load() -> io::Result<Self> {
        let file_path = Self::config_path()?;

        if !file_path.exists() {
            let toml = toml::to_string(&Self::defaults()).expect("Failed to serialize config");

            fs::write(&file_path, toml)?;
        }

        let contents = fs::read_to_string(&file_path)?;

        // An unparseable config is a normal error, not a bug: it is a file the
        // user can edit. Returning it rather than panicking lets the caller
        // report it as what it is, naming the file to fix.
        let mut config: Self = toml::from_str(&contents).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to parse {}: {}", file_path.display(), e),
            )
        })?;

        config.apply_env_overrides();

        Ok(config)
    }

    pub fn set_token(&mut self, token: String) -> io::Result<()> {
        self.token = token;
        self.save()
    }

    pub fn save(&self) -> io::Result<()> {
        let toml = toml::to_string(self).expect("Failed to serialize config");

        let file_path = Self::config_path()?;

        fs::write(&file_path, toml)?;

        Ok(())
    }

    pub fn set_url(&mut self, url: String) -> io::Result<()> {
        self.url = url;
        self.save()
    }

    pub fn get_url(&self) -> String {
        let url = if let Ok(corgea_url) = env::var("CORGEA_URL") {
            corgea_url
        } else {
            self.url.clone()
        };

        if url.ends_with('/') {
            url.trim_end_matches('/').to_string()
        } else {
            url
        }
    }

    pub fn get_token(&self) -> String {
        if let Ok(corgea_token) = env::var("CORGEA_TOKEN") {
            return corgea_token;
        }

        self.token.clone()
    }
    pub fn get_debug(&self) -> i8 {
        if let Ok(corgea_debug) = env::var("CORGEA_DEBUG") {
            return corgea_debug.parse::<i8>().unwrap_or(0);
        }

        self.debug
    }

    pub fn set_default_agent(&mut self, agent: String) -> io::Result<()> {
        self.default_agent = Some(agent);
        self.save()
    }

    pub fn get_default_agent(&self) -> Option<String> {
        if let Ok(agent) = env::var("CORGEA_DEFAULT_AGENT") {
            if !agent.trim().is_empty() {
                return Some(agent);
            }
        }

        self.default_agent.clone()
    }

    /// Whether the install-gate recency check is enabled. `CORGEA_RECENCY_GATE`
    /// (`1`/`true` | `0`/`false`) overrides the config file.
    pub fn get_recency_gate(&self) -> bool {
        env_bool("CORGEA_RECENCY_GATE").unwrap_or(self.recency_gate)
    }

    /// Whether the install gate fails closed without a token.
    /// `CORGEA_INSTALL_GATE_FAIL_CLOSED` (`1`/`true` | `0`/`false`) overrides
    /// the config file.
    pub fn get_install_gate_fail_closed(&self) -> bool {
        env_bool("CORGEA_INSTALL_GATE_FAIL_CLOSED").unwrap_or(self.install_gate_fail_closed)
    }

    /// Recency window in days. `CORGEA_RECENCY_THRESHOLD_DAYS` overrides the
    /// config file.
    pub fn get_recency_threshold_days(&self) -> u32 {
        if let Ok(v) = env::var("CORGEA_RECENCY_THRESHOLD_DAYS") {
            if let Ok(days) = v.trim().parse::<u32>() {
                return days;
            }
        }

        self.recency_threshold_days
    }
}

/// A boolean env override: `1`/`true` or `0`/`false` (case-insensitive);
/// `None` when unset or anything else, so the config file value stands.
fn env_bool(name: &str) -> Option<bool> {
    match env::var(name).ok()?.trim().to_ascii_lowercase().as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    }
}

/// Base URL for the vuln-api service: `CORGEA_VULN_API_URL` env var,
/// then the public default. Pure env/constant — no config file field.
pub fn vuln_api_url() -> String {
    resolve_vuln_api_url(crate::utils::generic::get_env_var_if_exists(
        "CORGEA_VULN_API_URL",
    ))
}

/// Pure resolution rule, split out so tests never mutate process-global
/// env (`set_var` races concurrent `getenv` under the parallel harness).
fn resolve_vuln_api_url(override_url: Option<String>) -> String {
    override_url
        .unwrap_or_else(|| DEFAULT_VULN_API_URL.to_string())
        .trim()
        .trim_end_matches('/')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recency_gate_defaults_on_for_configs_missing_the_field() {
        // A config written before the recency fields existed must inherit the
        // gate (opt-out), not silently disable it.
        let legacy = r#"
            url = "https://www.corgea.app"
            debug = 0
            token = ""
        "#;
        let config: Config = toml::from_str(legacy).expect("deserialize legacy config");
        assert!(config.recency_gate, "missing recency_gate defaults to on");
        assert_eq!(config.recency_threshold_days, 14);
        assert!(
            !config.install_gate_fail_closed,
            "missing install_gate_fail_closed defaults to off"
        );
    }

    #[test]
    fn install_gate_fail_closed_round_trips_through_toml() {
        let mut config = Config::defaults();
        config.install_gate_fail_closed = true;
        let toml = toml::to_string(&config).expect("serialize");
        let back: Config = toml::from_str(&toml).expect("deserialize");
        assert!(back.install_gate_fail_closed);
    }

    #[test]
    fn vuln_api_url_resolution_order() {
        // Default when the env var is unset (`get_env_var_if_exists`
        // already maps empty/whitespace-only values to None).
        assert_eq!(resolve_vuln_api_url(None), DEFAULT_VULN_API_URL);

        // Override wins; whitespace and trailing slash trimmed.
        assert_eq!(
            resolve_vuln_api_url(Some(" https://env.example.com/ ".to_string())),
            "https://env.example.com"
        );
    }
}
