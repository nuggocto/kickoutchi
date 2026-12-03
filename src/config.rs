//! Runtime config: safe defaults, loading the config file, and CLI overrides.
//!
//! Precedence is built-in defaults, then the config file, then CLI flags. A
//! missing default config file is valid. An invalid file is an error that names
//! the path and value instead of falling back to defaults.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use thiserror::Error;

use crate::display::{sanitize, sanitize_multiline};
use crate::labels::{LABEL_SELECTORS_MAX, LabelInput, LabelRegistry};
use crate::model::SortMode;
use crate::protection;

/// Refresh interval limits shared by config validation and CLI parsing. Zero
/// would busy-loop the collector; the upper bound is one hour.
pub(crate) const REFRESH_INTERVAL_SECONDS_MIN: u64 = 1;
pub(crate) const REFRESH_INTERVAL_SECONDS_MAX: u64 = 3600;

/// Cap on the protected-process list, whose matching cost is linear per row.
pub(crate) const PROTECTED_PROCESSES_MAX: usize = 256;

/// Config is hand-written and tiny in normal use. This cap prevents files,
/// pipes, and special devices from driving unbounded allocation or reads.
pub(crate) const CONFIG_FILE_MAX_BYTES: usize = 64 * 1024;

/// What went wrong while loading config.
#[derive(Debug, Error)]
pub(crate) enum ConfigError {
    /// The selected file could not be read.
    #[error("cannot read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The file failed parsing or validation. `detail` identifies the offending
    /// key or value.
    #[error("invalid config file {path}: {detail}")]
    Invalid { path: PathBuf, detail: String },
}

impl ConfigError {
    /// Render config diagnostics without letting path or I/O text create lines.
    /// TOML detail preserves its source excerpt and caret layout.
    pub(crate) fn render_terminal(&self) -> String {
        match self {
            Self::Read { path, source } => format!(
                "cannot read config file {}: {}",
                sanitize(&path.to_string_lossy()),
                sanitize(&source.to_string()),
            ),
            Self::Invalid { path, detail } => format!(
                "invalid config file {}: {}",
                sanitize(&path.to_string_lossy()),
                sanitize_multiline(detail),
            ),
        }
    }
}

/// Resolved runtime settings shared by the CLI and TUI.
#[derive(Debug, Clone)]
pub(crate) struct Config {
    /// The longest the event loop will sit waiting for input before looping.
    ///
    /// A latency cap, not a polling interval. Queued input wakes the loop.
    pub(crate) tick_interval: Duration,
    /// How often the TUI re-collects ports for auto-refresh.
    pub(crate) refresh_interval: Duration,
    /// Default table sort for the CLI and TUI.
    pub(crate) default_sort: SortMode,
    /// Hide conservative system/service rows from the default view.
    pub(crate) hide_system_processes: bool,
    /// Whether force kill uses the stronger typed confirmation when `--yes` is absent.
    pub(crate) confirm_force_kill: bool,
    /// Process names that require stronger confirmation before termination.
    pub(crate) protected_processes: Vec<String>,
    /// Validated endpoint annotations shared by CLI, TUI, and future diagnostics.
    pub(crate) labels: LabelRegistry,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tick_interval: Duration::from_millis(250),
            refresh_interval: Duration::from_secs(3),
            default_sort: SortMode::Port,
            hide_system_processes: false,
            confirm_force_kill: true,
            // Built-in protections for container runtimes, databases, init
            // systems, and desktop services.
            protected_processes: protection::default_protected_processes(),
            labels: LabelRegistry::default(),
        }
    }
}

/// The on-disk shape of the config file. Every field is optional, so a partial
/// file only changes what it actually names; most fields override their default,
/// while `protected_processes` extends it (see `merge_protected_processes`).
/// Unknown keys are rejected so misspelled settings do not silently do nothing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    refresh_interval_seconds: Option<u64>,
    default_sort: Option<SortMode>,
    hide_system_processes: Option<bool>,
    confirm_force_kill: Option<bool>,
    // Deprecated compatibility keys. They keep their bool shape because
    // persisted configs are strict, but Docker enrichment and automatic update
    // checking no longer exist.
    docker_enrichment: Option<bool>,
    check_for_updates: Option<bool>,
    protected_processes: Option<Vec<String>>,
    ports: Option<PortLabels>,
}

#[derive(Debug)]
struct PortLabels(Vec<PortLabelFile>);

impl<'de> Deserialize<'de> for PortLabels {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(PortLabelsVisitor)
    }
}

struct PortLabelsVisitor;

impl<'de> Visitor<'de> for PortLabelsVisitor {
    type Value = PortLabels;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an array of endpoint label selectors")
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut ports = Vec::new();
        loop {
            let index = ports.len();
            if index == LABEL_SELECTORS_MAX {
                return match sequence.next_element::<IgnoredAny>() {
                    Ok(Some(_)) => Err(A::Error::custom(format!(
                        "ports has more than {LABEL_SELECTORS_MAX} selectors"
                    ))),
                    Ok(None) => Ok(PortLabels(ports)),
                    Err(error) => Err(A::Error::custom(format!("ports[{index}]: {error}"))),
                };
            }
            match sequence.next_element::<PortLabelFile>() {
                Ok(Some(port)) => ports.push(port),
                Ok(None) => return Ok(PortLabels(ports)),
                Err(error) => {
                    return Err(A::Error::custom(format!("ports[{index}]: {error}")));
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortLabelFile {
    protocol: String,
    address: String,
    port: u64,
    scope_id: Option<u64>,
    label: String,
}

impl Config {
    /// Load config from an explicit path or the platform default.
    ///
    /// A missing explicit path is an error. A missing default path selects the
    /// built-in defaults.
    pub(crate) fn load(path_override: Option<&Path>) -> Result<Self, ConfigError> {
        if let Some(path) = path_override {
            return Self::load_from(path);
        }
        Self::load_first(default_config_paths())
    }

    /// Load the first file that exists. No candidate, or none present, selects
    /// the built-in defaults. A file that exists but cannot be read or parsed
    /// is an error rather than a reason to try the next one.
    fn load_first(
        candidates: impl IntoIterator<Item = DefaultConfigFile>,
    ) -> Result<Self, ConfigError> {
        for candidate in candidates {
            match read_default_config_file(&candidate) {
                Ok(text) => return Self::parse(&text, &candidate.path),
                // Read directly to avoid an existence-check race.
                Err(ConfigError::Read { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Self::default())
    }

    /// Load an explicitly selected file. A missing file is an error.
    fn load_from(path: &Path) -> Result<Self, ConfigError> {
        let text = read_config_file(path, None)?;
        Self::parse(&text, path)
    }

    /// Parse and validate file contents independently of filesystem I/O.
    fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let file: ConfigFile = toml::from_str(text).map_err(|error| ConfigError::Invalid {
            path: path.to_path_buf(),
            // TOML errors already identify the key, line, and expected type.
            detail: error.to_string(),
        })?;

        let mut config = Self::default();

        if let Some(seconds) = file.refresh_interval_seconds {
            config.refresh_interval =
                validate_refresh_seconds(seconds).map_err(|detail| ConfigError::Invalid {
                    path: path.to_path_buf(),
                    detail,
                })?;
        }
        if let Some(sort) = file.default_sort {
            config.default_sort = sort;
        }
        if let Some(hide) = file.hide_system_processes {
            config.hide_system_processes = hide;
        }
        if let Some(confirm) = file.confirm_force_kill {
            config.confirm_force_kill = confirm;
        }
        let _ = (file.docker_enrichment, file.check_for_updates);
        if let Some(protected) = file.protected_processes {
            config.protected_processes =
                merge_protected_processes(config.protected_processes, protected).map_err(
                    |detail| ConfigError::Invalid {
                        path: path.to_path_buf(),
                        detail,
                    },
                )?;
        }
        if let Some(PortLabels(ports)) = file.ports {
            let inputs = ports
                .into_iter()
                .map(|port| LabelInput {
                    protocol: port.protocol,
                    address: port.address,
                    port: port.port,
                    scope_id: port.scope_id,
                    label: port.label,
                })
                .collect();
            config.labels =
                LabelRegistry::from_inputs(inputs).map_err(|error| ConfigError::Invalid {
                    path: path.to_path_buf(),
                    detail: error.to_string(),
                })?;
        }

        Ok(config)
    }

    /// Apply CLI overrides after file settings.
    ///
    /// The value's already validated by the time it lands here: clap enforces the
    /// same `REFRESH_INTERVAL_SECONDS_*` bounds at parse time, so a bad flag is a
    /// usage error (exit 2) long before config gets involved.
    pub(crate) fn apply_cli_overrides(&mut self, refresh_interval_seconds: Option<u64>) {
        if let Some(seconds) = refresh_interval_seconds {
            debug_assert!(
                validate_refresh_seconds(seconds).is_ok(),
                "clap must reject out-of-range refresh intervals before this point"
            );
            self.refresh_interval = Duration::from_secs(seconds);
        }
    }
}

fn read_default_config_file(candidate: &DefaultConfigFile) -> Result<String, ConfigError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(invoker) = &candidate.sudo_invoker {
        let file = open_unix_sudo_config_file(&candidate.path, invoker)?;
        return read_config_from(file, &candidate.path);
    }
    read_config_file(&candidate.path, None)
}

fn read_config_file(path: &Path, required_owner: Option<u32>) -> Result<String, ConfigError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let file = open_unix_config_file(path, required_owner)?;
    #[cfg(windows)]
    let file = {
        debug_assert!(required_owner.is_none(), "sudo config exists only on Unix");
        std::fs::File::open(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?
    };
    read_config_from(file, path)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sudo_owner_error(path: &Path, owner: u32) -> ConfigError {
    ConfigError::Invalid {
        path: path.to_path_buf(),
        detail: format!(
            "not a regular file owned by the user who ran sudo (uid {owner}); pass --config FILE to read it anyway"
        ),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn validate_unix_config_file(
    file: std::fs::File,
    path: &Path,
    required_owner: Option<u32>,
) -> Result<std::fs::File, ConfigError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata = file.metadata().map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if let Some(owner) = required_owner
        && (!metadata.is_file() || metadata.uid() != owner)
    {
        return Err(sudo_owner_error(path, owner));
    }
    if !metadata.is_file() && !metadata.file_type().is_char_device() {
        return Err(ConfigError::Invalid {
            path: path.to_path_buf(),
            detail: "not a regular file".to_owned(),
        });
    }
    Ok(file)
}

/// Open a Unix config file without letting its type hang startup.
///
/// A regular file, a symlink to one, or a character device such as
/// `/dev/null` is accepted. A FIFO, socket, directory, or block device is
/// rejected: opening a FIFO blocks until a writer appears, and reading one
/// without a writer would silently yield an empty config, dropping configured
/// protected names. The open is non-blocking and every check runs on the open
/// descriptor, so the path cannot be swapped after them. `O_NONBLOCK` stays
/// set, so a character device read fails or ends instead of waiting.
///
/// `required_owner` is set when root reads the config of the user who ran
/// sudo. That user controls the path, so `O_NOFOLLOW` refuses a leaf symlink
/// before the kernel opens its target, and `fstat` verifies the open descriptor
/// is a regular file owned by that user.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_unix_config_file(
    path: &Path,
    required_owner: Option<u32>,
) -> Result<std::fs::File, ConfigError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut flags = libc::O_NONBLOCK | libc::O_NOCTTY;
    if required_owner.is_some() {
        flags |= libc::O_NOFOLLOW;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|source| {
            if let Some(owner) = required_owner
                && source.raw_os_error() == Some(libc::ELOOP)
            {
                return sudo_owner_error(path, owner);
            }
            ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }
        })?;
    validate_unix_config_file(file, path, required_owner)
}

/// Traverse the invoking user's config path under `sudo` without following
/// symlinks in any user-controlled component under `invoker.home_dir`.
///
/// `invoker.home_dir` itself is opened normally so OS-level symlinks such as
/// `/home -> /var/home` still work; each child directory and the leaf file are
/// opened with `openat(..., O_NOFOLLOW)` so a user symlink cannot probe
/// root-only directories or trigger device `.open()` handlers as root.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_unix_sudo_config_file(
    path: &Path,
    invoker: &SudoInvokerConfig,
) -> Result<std::fs::File, ConfigError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;

    let map_open_error = |source: std::io::Error| {
        if source.raw_os_error() == Some(libc::ELOOP) {
            return sudo_owner_error(path, invoker.owner_uid);
        }
        ConfigError::Read {
            path: path.to_path_buf(),
            source,
        }
    };

    let (leaf, parent_components) = invoker
        .relative_components
        .split_last()
        .expect("sudo config path must include a filename");

    let home_dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(&invoker.home_dir)
        .map_err(map_open_error)?;
    let mut current_dir: OwnedFd = home_dir.into();

    for component in parent_components {
        let name = CString::new(component.as_bytes()).expect("static path component has no NUL");
        // SAFETY: `current_dir` is an open directory descriptor, `name` is NUL
        // terminated, and `openat` does not retain `name`.
        let fd = unsafe {
            libc::openat(
                current_dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let source = std::io::Error::last_os_error();
            // With `O_DIRECTORY | O_NOFOLLOW`, Linux and macOS may report
            // either `ELOOP` or `ENOTDIR` when a component is a symlink.
            if matches!(source.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                return Err(sudo_owner_error(path, invoker.owner_uid));
            }
            return Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
        // SAFETY: `openat` returned a fresh owned descriptor on success.
        current_dir = unsafe { OwnedFd::from_raw_fd(fd) };
    }

    let leaf_name = CString::new(leaf.as_bytes()).expect("static leaf filename has no NUL");
    // SAFETY: `current_dir` is an open directory descriptor, `leaf_name` is NUL
    // terminated, and `openat` does not retain `leaf_name`.
    let leaf_fd = unsafe {
        libc::openat(
            current_dir.as_raw_fd(),
            leaf_name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if leaf_fd < 0 {
        return Err(map_open_error(std::io::Error::last_os_error()));
    }
    // SAFETY: `openat` returned a fresh owned descriptor on success.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(leaf_fd) });
    validate_unix_config_file(file, path, Some(invoker.owner_uid))
}

fn read_config_from(reader: impl Read, path: &Path) -> Result<String, ConfigError> {
    let read_limit = u64::try_from(CONFIG_FILE_MAX_BYTES)
        .expect("config byte limit must fit in u64")
        .checked_add(1)
        .expect("config byte limit + 1 must fit in u64");
    let mut bytes = Vec::new();
    reader
        .take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > CONFIG_FILE_MAX_BYTES {
        return Err(ConfigError::Invalid {
            path: path.to_path_buf(),
            detail: format!("file exceeds the {CONFIG_FILE_MAX_BYTES}-byte limit"),
        });
    }
    String::from_utf8(bytes).map_err(|error| ConfigError::Invalid {
        path: path.to_path_buf(),
        detail: format!("file is not valid UTF-8: {error}"),
    })
}

#[cfg(any(test, fuzzing))]
pub(crate) fn exercise_config_parser(bytes: &[u8]) {
    const FUZZ_INPUT_BYTES_MAX: usize = CONFIG_FILE_MAX_BYTES + 1;
    if bytes.len() > FUZZ_INPUT_BYTES_MAX {
        return;
    }
    let path = Path::new("/synthetic/kickoutchi-fuzz/config.toml");
    if let Ok(text) = read_config_from(std::io::Cursor::new(bytes), path) {
        let _ = Config::parse(&text, path);
    }
}

/// Validate a refresh interval from the config file.
fn validate_refresh_seconds(seconds: u64) -> Result<Duration, String> {
    if !(REFRESH_INTERVAL_SECONDS_MIN..=REFRESH_INTERVAL_SECONDS_MAX).contains(&seconds) {
        return Err(format!(
            "refresh_interval_seconds must be between {REFRESH_INTERVAL_SECONDS_MIN} and \
             {REFRESH_INTERVAL_SECONDS_MAX}, got {seconds}"
        ));
    }
    Ok(Duration::from_secs(seconds))
}

/// Validate the protected-process list size and reject empty names.
///
/// The size bound applies to the merged list, but the user only sees their own
/// file. Keep every stage's count so duplicates do not make the diagnostic lie.
fn validate_protected_processes(
    names: &[String],
    raw_configured_count: usize,
    unique_configured_additions: usize,
    default_count: usize,
) -> Result<(), String> {
    if names.len() > PROTECTED_PROCESSES_MAX {
        return Err(format!(
            "protected_processes has {} merged entries ({raw_configured_count} raw configured \
             entries, {unique_configured_additions} unique configured additions, and \
             {default_count} built-in defaults), the maximum is {PROTECTED_PROCESSES_MAX}",
            names.len(),
        ));
    }
    if names.iter().any(String::is_empty) {
        return Err("protected_processes must not contain empty names".to_owned());
    }
    Ok(())
}

/// Add the user's configured names on top of the built-in safety set.
///
/// Configured names extend the built-in list. Exact de-duplication preserves
/// Unix case sensitivity and bounds matching work.
fn merge_protected_processes(
    mut defaults: Vec<String>,
    configured: Vec<String>,
) -> Result<Vec<String>, String> {
    let default_count = defaults.len();
    let raw_configured_count = configured.len();
    let mut seen: std::collections::HashSet<String> = defaults.iter().cloned().collect();
    for name in configured {
        if !seen.contains(name.as_str()) {
            seen.insert(name.clone());
            defaults.push(name);
        }
    }
    let unique_configured_additions = defaults.len() - default_count;
    validate_protected_processes(
        &defaults,
        raw_configured_count,
        unique_configured_additions,
        default_count,
    )?;
    Ok(defaults)
}

/// The default config paths in the order they are tried. Empty when no config
/// directory is available.
///
/// Under `sudo` the invoking user's file comes first, followed by root's
/// account-database config directory rather than env-derived paths so preserved
/// `XDG_CONFIG_HOME` or `HOME` values cannot redirect root past the ownership
/// check.
fn default_config_paths() -> Vec<DefaultConfigFile> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let sudo_uid = sudo_invoker_uid(
            crate::process::current_user_id(),
            std::env::var_os("SUDO_UID").as_deref(),
        )
        .filter(|&uid| unix_sudo_uid_is_mapped(uid));
        let sudo_home = sudo_uid.and_then(|uid| {
            crate::account::home_dir(uid)
                .and_then(absolute)
                .map(|home| (home, uid))
        });
        let root_config_dir = sudo_uid
            .and_then(|_| crate::account::home_dir(0))
            .and_then(home_config_dir);
        default_config_paths_for_unix(
            sudo_uid.is_some(),
            sudo_home,
            root_config_dir,
            platform_config_dir(),
        )
    }
    #[cfg(windows)]
    {
        platform_config_dir()
            .into_iter()
            .map(|dir| DefaultConfigFile {
                path: dir.join("kickoutchi").join("config.toml"),
            })
            .collect()
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn default_config_paths_for_unix(
    under_sudo: bool,
    sudo_home: Option<(PathBuf, u32)>,
    root_config_dir: Option<PathBuf>,
    env_config_dir: Option<PathBuf>,
) -> Vec<DefaultConfigFile> {
    let mut candidates = Vec::with_capacity(2);
    if under_sudo {
        if let Some((home_dir, owner_uid)) = sudo_home
            && let Some(dir) = home_config_dir(home_dir.clone())
        {
            candidates.push(DefaultConfigFile {
                path: dir.join("kickoutchi").join("config.toml"),
                sudo_invoker: Some(SudoInvokerConfig {
                    home_dir,
                    relative_components: UNIX_SUDO_CONFIG_COMPONENTS,
                    owner_uid,
                }),
            });
        }
        if let Some(dir) = root_config_dir {
            candidates.push(DefaultConfigFile {
                path: dir.join("kickoutchi").join("config.toml"),
                sudo_invoker: None,
            });
        }
    } else if let Some(dir) = env_config_dir {
        candidates.push(DefaultConfigFile {
            path: dir.join("kickoutchi").join("config.toml"),
            sudo_invoker: None,
        });
    }
    // When both name the same file, the owner-checked entry is kept.
    candidates.dedup_by(|later, earlier| later.path == earlier.path);
    candidates
}

#[cfg(target_os = "linux")]
const UNIX_SUDO_CONFIG_COMPONENTS: &[&str] = &[".config", "kickoutchi", "config.toml"];

#[cfg(target_os = "macos")]
const UNIX_SUDO_CONFIG_COMPONENTS: &[&str] = &[
    "Library",
    "Application Support",
    "kickoutchi",
    "config.toml",
];

/// One default config path to try.
struct DefaultConfigFile {
    path: PathBuf,
    /// Set for the path taken from the user who ran sudo: every component under
    /// `home_dir` is traversed without following symlinks and the leaf must be
    /// a regular file owned by `owner_uid`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    sudo_invoker: Option<SudoInvokerConfig>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct SudoInvokerConfig {
    home_dir: PathBuf,
    relative_components: &'static [&'static str],
    owner_uid: u32,
}

/// The per-user config directory: `$XDG_CONFIG_HOME` or `~/.config` on Linux,
/// `~/Library/Application Support` on macOS, and `%APPDATA%` on Windows.
/// Relative or empty values are ignored, as the XDG specification requires.
fn platform_config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .and_then(absolute)
            .or_else(|| std::env::home_dir().and_then(home_config_dir))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::home_dir().and_then(home_config_dir)
    }
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .and_then(absolute)
    }
}

fn absolute(path: PathBuf) -> Option<PathBuf> {
    path.is_absolute().then_some(path)
}

/// The config directory inside a home directory, ignoring a relative home.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn home_config_dir(home: PathBuf) -> Option<PathBuf> {
    let home = absolute(home)?;
    #[cfg(target_os = "linux")]
    return Some(home.join(".config"));
    #[cfg(target_os = "macos")]
    return Some(home.join("Library").join("Application Support"));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sudo_invoker_uid(effective_uid: u32, sudo_uid: Option<&std::ffi::OsStr>) -> Option<u32> {
    if effective_uid != 0 {
        return None;
    }
    let uid = sudo_uid?.to_str()?.parse::<u32>().ok()?;
    (uid != 0).then_some(uid)
}

#[cfg(target_os = "macos")]
const fn unix_sudo_uid_is_mapped(_uid: u32) -> bool {
    true
}

/// Confirm that `SUDO_UID` is actually mapped in this Linux user namespace.
///
/// Inside an unprivileged `unshare --user --map-root-user` namespace (for
/// example rootless containers or namespace-isolated tests that inherit a
/// stale `SUDO_UID` from an outer `sudo`), `geteuid()` is `0` while the
/// single mapped range is `0 <host_uid> 1`, so `SUDO_UID` does not exist in
/// the namespace and `/root` is inaccessible. Ignoring `SUDO_UID` when it is
/// unmapped avoids treating fake userns root as a `sudo` elevation, while
/// failing closed (`true`) whenever `/proc/self/uid_map` cannot be parsed.
#[cfg(target_os = "linux")]
fn unix_sudo_uid_is_mapped(uid: u32) -> bool {
    const UID_MAP_MAX_BYTES: usize = 4_096;
    let Ok(file) = std::fs::File::open("/proc/self/uid_map") else {
        return true;
    };
    let mut bytes = Vec::new();
    let Ok(_) = file
        .take(u64::try_from(UID_MAP_MAX_BYTES + 1).expect("uid_map limit fits u64"))
        .read_to_end(&mut bytes)
    else {
        return true;
    };
    if bytes.len() > UID_MAP_MAX_BYTES {
        return true;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return true;
    };
    uid_map_contains_uid(text, uid).unwrap_or(true)
}

#[cfg(target_os = "linux")]
fn uid_map_contains_uid(uid_map: &str, uid: u32) -> Option<bool> {
    let mut parsed_any = false;
    let target = u64::from(uid);
    for line in uid_map.lines() {
        let mut fields = line.split_whitespace();
        let Some(inside) = fields.next() else {
            continue;
        };
        let inside = inside.parse::<u64>().ok()?;
        let _outside = fields.next()?.parse::<u64>().ok()?;
        let length = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some() {
            return None;
        }
        parsed_any = true;
        if target >= inside && target - inside < length {
            return Some(true);
        }
    }
    parsed_any.then_some(false)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::{self, Read};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;
    use std::time::Duration;

    use super::{
        CONFIG_FILE_MAX_BYTES, Config, ConfigError, LABEL_SELECTORS_MAX, PROTECTED_PROCESSES_MAX,
        read_config_from,
    };
    use crate::model::Protocol;
    use crate::model::SortMode;

    /// Tests call `Config::parse` with a fixed path to isolate parsing and
    /// validation from filesystem I/O.
    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("/tmp/kickoutchi-test/config.toml"))
    }

    fn invalid_detail(result: Result<Config, ConfigError>) -> String {
        match result {
            Err(ConfigError::Invalid { detail, .. }) => detail,
            other => panic!("expected ConfigError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn defaults_are_safe() {
        let config = Config::default();
        assert_eq!(config.refresh_interval, Duration::from_secs(3));
        assert_eq!(config.default_sort, SortMode::Port);
        assert!(!config.hide_system_processes);
        assert!(config.confirm_force_kill);
        assert!(config.protected_processes.contains(&"systemd".to_owned()));
    }

    #[test]
    fn empty_file_yields_defaults() {
        let config = parse("").expect("empty file is valid");
        assert_eq!(config.refresh_interval, Config::default().refresh_interval);
        assert_eq!(config.default_sort, Config::default().default_sort);
        assert_eq!(
            config.hide_system_processes,
            Config::default().hide_system_processes
        );
    }

    #[test]
    fn saved_config_corpus_remains_bounded_and_panic_free() {
        for input in [
            include_bytes!("../fuzz/corpus/config/defaults").as_slice(),
            include_bytes!("../fuzz/corpus/config/labels").as_slice(),
            include_bytes!("../fuzz/corpus/config/invalid-range").as_slice(),
        ] {
            super::exercise_config_parser(input);
        }
    }

    #[test]
    fn endpoint_labels_parse_and_resolve_exact_before_wildcard() {
        let config = parse(
            r#"
[[ports]]
protocol = "tcp"
address = "*"
port = 3000
label = "development"

[[ports]]
protocol = "tcp"
address = "127.0.0.1"
port = 3000
label = "web dev"
"#,
        )
        .expect("valid endpoint labels parse");

        assert_eq!(
            config
                .labels
                .resolve_parts(Protocol::Tcp, IpAddr::V4(Ipv4Addr::LOCALHOST), 3000, None,),
            Some("web dev")
        );
        assert_eq!(
            config.labels.resolve_parts(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                3000,
                None,
            ),
            Some("development")
        );
    }

    #[test]
    fn endpoint_label_errors_name_the_index_without_reflecting_hostile_text() {
        let detail = invalid_detail(parse(
            r#"
[[ports]]
protocol = "tcp"
address = "*"
port = 3000
label = "evil\u001b[2J"
"#,
        ));

        assert!(detail.starts_with("ports[0].label"), "{detail}");
        assert!(!detail.contains("evil"), "{detail}");
        assert!(!detail.contains('\u{1b}'), "{detail}");
    }

    #[test]
    fn endpoint_label_selector_rejects_unknown_fields() {
        let detail = invalid_detail(parse(
            r#"
[[ports]]
protocol = "tcp"
address = "*"
port = 3000
label = "web"
hostname = "localhost"
"#,
        ));

        assert!(detail.contains("ports[0]"), "{detail}");
        assert!(detail.contains("unknown field `hostname`"), "{detail}");
    }

    #[test]
    fn endpoint_label_selector_rejects_port_zero() {
        let detail = invalid_detail(parse(
            r#"
[[ports]]
protocol = "tcp"
address = "*"
port = 0
label = "invalid"
"#,
        ));

        assert!(
            detail.contains("ports[0].port must be in 1..=65535"),
            "{detail}"
        );
    }

    #[test]
    fn endpoint_label_missing_field_names_the_selector_index() {
        let detail = invalid_detail(parse(
            r#"
[[ports]]
protocol = "tcp"
port = 3000
label = "web"
"#,
        ));

        assert!(detail.contains("ports[0]"), "{detail}");
        assert!(detail.contains("missing field `address`"), "{detail}");
    }

    #[test]
    fn endpoint_label_config_accepts_256_selectors_and_rejects_257th() {
        let mut text = String::new();
        for port in 1..=LABEL_SELECTORS_MAX {
            write!(
                text,
                "[[ports]]\nprotocol = \"tcp\"\naddress = \"*\"\nport = {port}\nlabel = \"service\"\n"
            )
            .unwrap();
        }
        let config = parse(&text).expect("256 selectors must be accepted");
        assert_eq!(config.labels.len(), LABEL_SELECTORS_MAX);

        let excess = format!(
            "{text}[[ports]]\nprotocol = \"tcp\"\naddress = \"*\"\nport = 257\nlabel = \"excess\"\n"
        );
        let detail = invalid_detail(parse(&excess));
        assert!(detail.contains("more than 256 selectors"), "{detail}");
    }

    #[test]
    fn partial_file_overrides_only_named_values() {
        let config = parse("refresh_interval_seconds = 10").expect("valid");
        assert_eq!(config.refresh_interval, Duration::from_secs(10));
        // Everything else stays at its default.
        assert_eq!(config.default_sort, SortMode::Port);
        assert!(!config.hide_system_processes);
        assert!(config.confirm_force_kill);
    }

    #[test]
    fn full_file_parses() {
        let config = parse(
            r#"
            refresh_interval_seconds = 5
            default_sort = "scope"
            hide_system_processes = true
            confirm_force_kill = false
            protected_processes = ["redis", "postgres"]
            "#,
        )
        .expect("valid");
        assert_eq!(config.refresh_interval, Duration::from_secs(5));
        assert_eq!(config.default_sort, SortMode::Scope);
        assert!(config.hide_system_processes);
        assert!(!config.confirm_force_kill);
        assert!(config.protected_processes.contains(&"docker".to_owned()));
        assert!(config.protected_processes.contains(&"postgres".to_owned()));
        assert!(config.protected_processes.contains(&"systemd".to_owned()));
        assert!(config.protected_processes.contains(&"redis".to_owned()));
        assert_eq!(
            config
                .protected_processes
                .iter()
                .filter(|name| name.as_str() == "postgres")
                .count(),
            1
        );
    }

    #[test]
    fn repository_example_is_valid_and_demonstrates_label_precedence() {
        let example = include_str!("../config.example.toml");
        let config = parse(example).expect("config.example.toml must remain valid");

        assert_eq!(config.refresh_interval, Duration::from_secs(3));
        assert_eq!(config.default_sort, SortMode::Port);
        assert!(!config.hide_system_processes);
        assert!(config.confirm_force_kill);
        assert!(
            config
                .protected_processes
                .iter()
                .any(|name| name == "redis-server")
        );
        assert_eq!(
            config
                .labels
                .resolve_parts(Protocol::Tcp, IpAddr::V4(Ipv4Addr::LOCALHOST), 3000, None),
            Some("web dev")
        );
        assert_eq!(
            config.labels.resolve_parts(
                Protocol::Tcp,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                3000,
                None,
            ),
            Some("local web services")
        );
        assert!(!example.contains("check_for_updates"));
        assert!(!example.contains("docker_enrichment"));
    }

    #[test]
    fn broken_toml_is_an_invalid_config_error() {
        let error =
            parse("refresh_interval_seconds = \"fast\"").expect_err("invalid TOML value must fail");
        let rendered = error.render_terminal();

        assert!(
            rendered.contains("1 | refresh_interval_seconds = \"fast\""),
            "{rendered}"
        );
        assert!(
            rendered.lines().any(|line| line.contains('^')),
            "{rendered}"
        );
    }

    #[test]
    fn config_error_renderer_keeps_path_and_io_errors_on_one_line() {
        let error = ConfigError::Read {
            path: Path::new("config.toml\nforged: accepted\x1b[2J").to_path_buf(),
            source: io::Error::other("denied\nforged: success\x07"),
        };

        let rendered = error.render_terminal();

        assert_eq!(rendered.lines().count(), 1, "{rendered:?}");
        assert!(!rendered.contains('\x1b'), "{rendered:?}");
        assert!(!rendered.contains('\x07'), "{rendered:?}");
        assert!(!rendered.lines().any(|line| line.starts_with("forged:")));
    }

    #[test]
    fn deprecated_bool_keys_are_accepted_and_ignored() {
        for input in [
            "check_for_updates = true",
            "check_for_updates = false",
            "docker_enrichment = true",
            "docker_enrichment = false",
        ] {
            let config = parse(input).expect("deprecated bool remains accepted");

            assert_eq!(
                config.refresh_interval,
                Config::default().refresh_interval,
                "input: {input}"
            );
            assert_eq!(
                config.default_sort,
                Config::default().default_sort,
                "input: {input}"
            );
            assert_eq!(
                config.protected_processes,
                Config::default().protected_processes,
                "input: {input}"
            );
        }
    }

    #[test]
    fn deprecated_keys_still_require_a_boolean() {
        for key in ["check_for_updates", "docker_enrichment"] {
            let detail = invalid_detail(parse(&format!("{key} = \"yes\"")));
            assert!(detail.contains(key), "detail: {detail}");
            assert!(detail.contains("boolean"), "detail: {detail}");
        }
    }

    #[test]
    fn unknown_key_is_rejected_and_named() {
        let detail = invalid_detail(parse("refresh_intreval_seconds = 3"));
        assert!(
            detail.contains("refresh_intreval_seconds"),
            "detail: {detail}"
        );
    }

    #[test]
    fn bad_sort_value_is_named() {
        let detail = invalid_detail(parse(r#"default_sort = "alphabetical""#));
        assert!(detail.contains("alphabetical"), "detail: {detail}");
    }

    #[test]
    fn zero_refresh_interval_is_rejected_with_the_value_named() {
        let detail = invalid_detail(parse("refresh_interval_seconds = 0"));
        assert!(
            detail.contains("refresh_interval_seconds"),
            "detail: {detail}"
        );
        assert!(detail.contains("got 0"), "detail: {detail}");
    }

    #[test]
    fn refresh_interval_accepts_both_inclusive_boundaries() {
        let minimum = parse("refresh_interval_seconds = 1").expect("minimum is valid");
        let maximum = parse("refresh_interval_seconds = 3600").expect("maximum is valid");

        assert_eq!(minimum.refresh_interval, Duration::from_secs(1));
        assert_eq!(maximum.refresh_interval, Duration::from_hours(1));
    }

    #[test]
    fn oversized_protected_list_is_rejected() {
        let mut names: Vec<String> = (0..=PROTECTED_PROCESSES_MAX)
            .map(|index| format!("\"process-{index}\""))
            .collect();
        names.push("\"docker\"".to_owned());
        let text = format!("protected_processes = [{}]", names.join(", "));
        let detail = invalid_detail(parse(&text));
        assert!(detail.contains("maximum"), "detail: {detail}");
        // The bound covers defaults + configured names, but the user only
        // sees their own file: the message must break the count down so the
        // total is not a mystery.
        assert!(detail.contains("280 merged entries"), "detail: {detail}");
        assert!(
            detail.contains("258 raw configured entries"),
            "detail: {detail}"
        );
        assert!(
            detail.contains("257 unique configured additions"),
            "detail: {detail}"
        );
        assert!(detail.contains("23 built-in defaults"), "detail: {detail}");
    }

    #[test]
    fn duplicate_built_ins_do_not_count_as_unique_additions_or_exceed_merged_limit() {
        let duplicates = std::iter::repeat_n("\"docker\"", PROTECTED_PROCESSES_MAX + 1)
            .collect::<Vec<_>>()
            .join(", ");
        let config = parse(&format!("protected_processes = [{duplicates}]"))
            .expect("raw duplicate built-ins do not enlarge the merged set");

        assert_eq!(
            config.protected_processes,
            Config::default().protected_processes
        );
    }

    #[test]
    fn empty_protected_name_is_rejected() {
        let detail = invalid_detail(parse(r#"protected_processes = ["docker", ""]"#));
        assert!(detail.contains("empty"), "detail: {detail}");
    }

    #[test]
    fn explicitly_requested_missing_file_is_an_error() {
        let result = Config::load(Some(Path::new(
            "/nonexistent/kickoutchi-test/never-here.toml",
        )));
        assert!(matches!(result, Err(ConfigError::Read { .. })));
    }

    #[test]
    fn absent_default_config_yields_defaults() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test clock must be after the epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "kickoutchi-absent-default-config-{}-{unique}",
            std::process::id(),
        ));
        fs::create_dir(&directory).expect("test directory must be created");
        let path = directory.join("config.toml");

        let config = Config::load_first([unchecked(path)]).expect("an absent default is valid");

        assert_eq!(config.refresh_interval, Config::default().refresh_interval);
        assert_eq!(config.default_sort, Config::default().default_sort);
        assert_eq!(
            config.protected_processes,
            Config::default().protected_processes
        );
        fs::remove_dir(directory).expect("test directory must be removed");
    }

    #[test]
    fn first_existing_default_config_wins_and_a_broken_one_is_not_skipped() {
        let directory = std::env::temp_dir().join(format!(
            "kickoutchi-config-candidates-{}",
            std::process::id(),
        ));
        fs::create_dir(&directory).expect("test directory must be created");
        let missing = directory.join("missing.toml");
        let first = directory.join("first.toml");
        let second = directory.join("second.toml");
        let broken = directory.join("broken.toml");
        fs::write(&first, "refresh_interval_seconds = 7").expect("fixture must be written");
        fs::write(&second, "refresh_interval_seconds = 9").expect("fixture must be written");
        fs::write(&broken, "refresh_interval_seconds = ").expect("fixture must be written");

        let config = Config::load_first([missing.clone(), first, second.clone()].map(unchecked))
            .expect("the first existing file must load");
        let rejected = Config::load_first([missing, broken, second].map(unchecked));

        fs::remove_dir_all(directory).expect("test directory must be removed");
        assert_eq!(config.refresh_interval, Duration::from_secs(7));
        assert!(matches!(rejected, Err(ConfigError::Invalid { .. })));
    }

    fn unchecked(path: std::path::PathBuf) -> super::DefaultConfigFile {
        super::DefaultConfigFile {
            path,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            sudo_invoker: None,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sudo_default_paths_ignore_env_config_dir_and_use_account_root_fallback() {
        let paths = super::default_config_paths_for_unix(
            true,
            Some((std::path::PathBuf::from("/home/alice"), 1000)),
            Some(std::path::PathBuf::from("/root/.config")),
            Some(std::path::PathBuf::from("/tmp/evil-xdg")),
        );

        assert_eq!(paths.len(), 2);
        assert!(paths[0].sudo_invoker.is_some());
        assert_eq!(
            paths[1].path,
            Path::new("/root/.config/kickoutchi/config.toml")
        );
        assert!(paths[1].sudo_invoker.is_none());
        assert!(
            !paths
                .iter()
                .any(|candidate| candidate.path.starts_with("/tmp/evil-xdg"))
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sudo_invoker_traversal_rejects_intermediate_and_leaf_symlinks_without_following() {
        use std::os::unix::fs::MetadataExt;

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test clock must be after the epoch")
            .as_nanos();
        let home = std::env::temp_dir().join(format!(
            "kickoutchi-sudo-symlink-{}-{unique}",
            std::process::id(),
        ));
        let real_dir = home.join("real");
        fs::create_dir_all(&real_dir).expect("test dirs must be created");
        let real_file = real_dir.join("config.toml");
        fs::write(&real_file, "refresh_interval_seconds = 7").expect("fixture must be written");
        let owner = fs::metadata(&real_file).expect("fixture must exist").uid();

        // Intermediate directory symlink under home must be rejected.
        let linked_config_dir = home.join(".config");
        std::os::unix::fs::symlink(&real_dir, &linked_config_dir)
            .expect("dir symlink must be created");
        let candidate = super::DefaultConfigFile {
            path: linked_config_dir.join("config.toml"),
            sudo_invoker: Some(super::SudoInvokerConfig {
                home_dir: home.clone(),
                relative_components: &[".config", "config.toml"],
                owner_uid: owner,
            }),
        };
        let err = super::read_default_config_file(&candidate)
            .expect_err("intermediate symlink must be rejected under sudo");
        let detail = invalid_detail(Err(err));
        assert!(
            detail.contains("not a regular file owned"),
            "detail: {detail}"
        );

        // Leaf symlink to an own regular file must also be rejected under sudo.
        fs::remove_file(&linked_config_dir).expect("symlink must be removed");
        fs::create_dir(&linked_config_dir).expect("real .config dir must be created");
        std::os::unix::fs::symlink(&real_file, linked_config_dir.join("config.toml"))
            .expect("leaf symlink must be created");
        let err = super::read_default_config_file(&candidate)
            .expect_err("leaf symlink must be rejected under sudo");
        let detail = invalid_detail(Err(err));
        assert!(
            detail.contains("not a regular file owned"),
            "detail: {detail}"
        );

        // Regular file in real directories succeeds.
        fs::remove_file(linked_config_dir.join("config.toml")).expect("leaf symlink removed");
        fs::write(
            linked_config_dir.join("config.toml"),
            "refresh_interval_seconds = 9",
        )
        .expect("real config written");
        let text = super::read_default_config_file(&candidate)
            .expect("regular file in real directories loads under sudo");
        assert_eq!(text, "refresh_interval_seconds = 9");

        fs::remove_dir_all(&home).expect("test directory must be removed");
    }

    #[test]
    fn config_reader_retries_eintr_at_eof_boundary() {
        struct InterruptOnceAfterPrefix {
            sent_prefix: bool,
            interrupted: bool,
        }

        impl Read for InterruptOnceAfterPrefix {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if !self.sent_prefix {
                    self.sent_prefix = true;
                    let prefix = b"refresh_interval_seconds = 5\n";
                    buffer[..prefix.len()].copy_from_slice(prefix);
                    return Ok(prefix.len());
                }
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "signal"));
                }
                Ok(0)
            }
        }

        let text = read_config_from(
            InterruptOnceAfterPrefix {
                sent_prefix: false,
                interrupted: false,
            },
            Path::new("eintr.toml"),
        )
        .expect("EINTR before EOF must be retried");
        assert_eq!(text, "refresh_interval_seconds = 5\n");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sudo_user_config_must_be_a_regular_file_owned_by_that_user() {
        use std::os::unix::fs::MetadataExt;

        use super::read_config_file;

        let directory =
            std::env::temp_dir().join(format!("kickoutchi-config-owner-{}", std::process::id()));
        fs::create_dir(&directory).expect("test directory must be created");
        let file = directory.join("config.toml");
        let link = directory.join("link.toml");
        fs::write(&file, "refresh_interval_seconds = 7").expect("fixture must be written");
        std::os::unix::fs::symlink("/etc/passwd", &link).expect("symlink must be created");
        let owner = fs::metadata(&file).expect("fixture must exist").uid();

        let accepted = read_config_file(&file, Some(owner));
        let wrong_owner = read_config_file(&file, Some(owner.wrapping_add(1)));
        let foreign_target = read_config_file(&link, Some(owner.wrapping_add(1)));
        let not_a_file = read_config_file(&directory, Some(owner));

        fs::remove_dir_all(directory).expect("test directory must be removed");
        assert_eq!(
            accepted.expect("own file loads"),
            "refresh_interval_seconds = 7"
        );
        for rejected in [wrong_owner, foreign_target] {
            let detail = invalid_detail(rejected.map(|_| Config::default()));
            assert!(
                detail.contains("not a regular file owned"),
                "detail: {detail}"
            );
            assert!(!detail.contains("root:"), "detail: {detail}");
        }
        assert!(not_a_file.is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn config_path_rejects_a_fifo_without_blocking_and_accepts_files_and_dev_null() {
        use super::read_config_file;

        let directory =
            std::env::temp_dir().join(format!("kickoutchi-config-type-{}", std::process::id()));
        fs::create_dir(&directory).expect("test directory must be created");
        let file = directory.join("config.toml");
        let link = directory.join("link.toml");
        let fifo = directory.join("fifo.toml");
        fs::write(&file, "refresh_interval_seconds = 7").expect("fixture must be written");
        std::os::unix::fs::symlink(&file, &link).expect("symlink must be created");
        let fifo_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
            .expect("temporary path has no NUL");
        // SAFETY: the path is NUL terminated and mkfifo does not retain it.
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);

        // A FIFO with no writer blocks a blocking open forever. Run the read
        // on a thread so a regression fails this test instead of hanging it.
        let (sender, receiver) = std::sync::mpsc::channel();
        let fifo_for_reader = fifo.clone();
        std::thread::spawn(move || {
            let _ = sender.send(read_config_file(&fifo_for_reader, None));
        });
        let from_fifo = receiver.recv_timeout(std::time::Duration::from_secs(10));
        let through_link = read_config_file(&link, None);
        let from_directory = read_config_file(&directory, None);
        let from_dev_null = read_config_file(Path::new("/dev/null"), None);

        fs::remove_dir_all(directory).expect("test directory must be removed");
        let from_fifo = from_fifo.expect("opening a FIFO config must not block");
        assert_eq!(
            invalid_detail(from_fifo.map(|_| Config::default())),
            "not a regular file"
        );
        assert_eq!(
            through_link.expect("a symlink to a regular file loads"),
            "refresh_interval_seconds = 7"
        );
        assert!(from_directory.is_err());
        assert_eq!(from_dev_null.expect("/dev/null is an empty config"), "");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sudo_uid_is_honored_only_for_root_and_only_when_it_names_another_user() {
        use std::ffi::OsStr;

        use super::sudo_invoker_uid;

        assert_eq!(sudo_invoker_uid(0, Some(OsStr::new("1000"))), Some(1000));
        assert_eq!(sudo_invoker_uid(1000, Some(OsStr::new("1001"))), None);
        assert_eq!(sudo_invoker_uid(0, Some(OsStr::new("0"))), None);
        assert_eq!(sudo_invoker_uid(0, Some(OsStr::new("-1"))), None);
        assert_eq!(sudo_invoker_uid(0, Some(OsStr::new("someone"))), None);
        assert_eq!(sudo_invoker_uid(0, None), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uid_map_distinguishes_real_sudo_from_single_uid_user_namespace() {
        use super::uid_map_contains_uid;

        // Initial host user namespace: real sudo maps invoker UID.
        assert_eq!(
            uid_map_contains_uid("         0          0 4294967295\n", 1001),
            Some(true)
        );
        // Rootful container with mapped user range: sudo inside container maps invoker UID.
        assert_eq!(
            uid_map_contains_uid("         0     100000      65536\n", 1001),
            Some(true)
        );
        // Unprivileged `unshare --user --map-root-user`: only UID 0 is mapped.
        assert_eq!(
            uid_map_contains_uid("         0       1001          1\n", 1001),
            Some(false)
        );
        // Empty or malformed uid_map fails closed (`None` -> caller treats as mapped).
        assert_eq!(uid_map_contains_uid("", 1001), None);
        assert_eq!(uid_map_contains_uid("not-a-map\n", 1001), None);
    }

    #[test]
    fn config_reader_accepts_exact_byte_limit() {
        let bytes = vec![b' '; CONFIG_FILE_MAX_BYTES];
        let text = read_config_from(bytes.as_slice(), Path::new("boundary.toml"))
            .expect("boundary-sized config must be accepted");
        assert_eq!(text.len(), CONFIG_FILE_MAX_BYTES);
    }

    #[test]
    fn config_reader_rejects_one_byte_over_limit() {
        let path = std::env::temp_dir().join(format!(
            "kickoutchi-oversized-config-{}.toml",
            std::process::id(),
        ));
        fs::write(&path, vec![b' '; CONFIG_FILE_MAX_BYTES + 1])
            .expect("oversized config fixture must be written");

        let detail = match Config::load(Some(&path)) {
            Err(ConfigError::Invalid { detail, .. }) => detail,
            other => panic!("expected oversized ConfigError::Invalid, got {other:?}"),
        };
        assert!(detail.contains("65536-byte limit"), "detail: {detail}");
        fs::remove_file(path).expect("oversized config fixture must be removed");
    }

    #[test]
    fn config_reader_stops_after_limit_plus_one_bytes() {
        let detail = match read_config_from(std::io::repeat(b' '), Path::new("endless.toml")) {
            Err(ConfigError::Invalid { detail, .. }) => detail,
            other => panic!("expected oversized ConfigError::Invalid, got {other:?}"),
        };
        assert!(detail.contains("exceeds"), "detail: {detail}");
    }

    #[test]
    fn config_reader_reports_an_error_after_a_successful_prefix() {
        struct FailedReader;

        impl Read for FailedReader {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "lost input"))
            }
        }

        let reader = io::Cursor::new(b"refresh_interval_seconds = 3\n").chain(FailedReader);
        let path = Path::new("interrupted.toml");
        let error = read_config_from(reader, path).expect_err("trailing read failure must win");

        match error {
            ConfigError::Read {
                path: error_path,
                source,
            } => {
                assert_eq!(error_path, path);
                assert_eq!(source.kind(), io::ErrorKind::ConnectionReset);
                assert_eq!(source.to_string(), "lost input");
            }
            ConfigError::Invalid { .. } => panic!("expected ConfigError::Read"),
        }
    }

    #[test]
    fn cli_flag_overrides_file_value() {
        let mut config = parse("refresh_interval_seconds = 5").expect("valid");
        config.apply_cli_overrides(Some(9));
        assert_eq!(config.refresh_interval, Duration::from_secs(9));
        // No flag given: the file value stands.
        let mut config = parse("refresh_interval_seconds = 5").expect("valid");
        config.apply_cli_overrides(None);
        assert_eq!(config.refresh_interval, Duration::from_secs(5));
    }
}
