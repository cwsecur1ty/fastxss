//! Where the scan's cookie and bearer token come from.
//!
//! Each credential is taken from the first of these that is set:
//!
//! 1. its command-line flag, `--cookie` or `--bearer-token`. Still supported,
//!    but discouraged: other local users can read a process's arguments (for
//!    example with `ps`);
//! 2. a file, `--cookie-file` or `--bearer-token-file`. On Unix the file must
//!    be mode 0600 or stricter (no access for group or others, no execute
//!    bit), or FastXSS refuses it. On Windows the mode isn't checked: NTFS
//!    controls access with ACLs, so keep the file somewhere only your account
//!    can read, such as your user profile;
//! 3. an environment variable, `FASTXSS_COOKIE` or `FASTXSS_BEARER_TOKEN`.
//!    An empty variable counts as unset.
//!
//! A flag and its file are mutually exclusive (clap rejects both together).
//! Leading and trailing whitespace, including a final newline, is removed from
//! a file or variable. Error messages name the flag, file or variable, never
//! the value.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::config::Config;

/// Environment variable holding the cookie header value.
pub const COOKIE_ENV: &str = "FASTXSS_COOKIE";
/// Environment variable holding the bearer token.
pub const BEARER_TOKEN_ENV: &str = "FASTXSS_BEARER_TOKEN";

/// Credential files larger than this are refused.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Where a credential came from, for error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    File(PathBuf),
    Env(&'static str),
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::File(path) => write!(f, "credential file {}", path.display()),
            Origin::Env(name) => write!(f, "environment variable {name}"),
        }
    }
}

/// Why a credential couldn't be loaded. Never includes the credential.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("can't read credential file {}: {source}", path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error(
        "credential file {} has mode {mode:03o}; it must be 0600 or stricter so other users \
         can't read it (run: chmod 600 {})",
        path.display(),
        path.display()
    )]
    Permissions { path: PathBuf, mode: u32 },
    #[error("credential file {} is larger than {MAX_SECRET_FILE_BYTES} bytes", path.display())]
    TooLarge { path: PathBuf },
    #[error("{origin} is not valid UTF-8")]
    NotUtf8 { origin: Origin },
    #[error("{origin} is empty")]
    Empty { origin: Origin },
    #[error("{origin} contains a line break or other character an HTTP header can't carry")]
    InvalidCharacters { origin: Origin },
}

/// Fills `config.cookie` and `config.bearer_token` from their file or
/// environment variable when the flag itself wasn't given. `env` looks up an
/// environment variable (`std::env::var_os` outside tests).
pub fn resolve(
    config: &mut Config,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<(), CredentialError> {
    config.cookie = resolve_secret(
        config.cookie.take(),
        config.cookie_file.as_deref(),
        COOKIE_ENV,
        env,
    )?;
    config.bearer_token = resolve_secret(
        config.bearer_token.take(),
        config.bearer_token_file.as_deref(),
        BEARER_TOKEN_ENV,
        env,
    )?;
    Ok(())
}

/// One credential: the flag's value if given, else the file, else the
/// environment variable, else none.
pub fn resolve_secret(
    flag_value: Option<String>,
    file: Option<&Path>,
    env_name: &'static str,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<String>, CredentialError> {
    if flag_value.is_some() {
        // Passed through unchanged, as before this option existed.
        return Ok(flag_value);
    }
    if let Some(path) = file {
        return read_secret_file(path).map(Some);
    }
    let Some(raw) = env(env_name) else {
        return Ok(None);
    };
    let origin = Origin::Env(env_name);
    let raw = raw.into_string().map_err(|_| CredentialError::NotUtf8 {
        origin: origin.clone(),
    })?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    clean(&raw, origin).map(Some)
}

/// Reads a credential file, refusing it on Unix unless only its owner can
/// read it. The mode is checked on the opened file, so it can't be swapped
/// between the check and the read.
pub fn read_secret_file(path: &Path) -> Result<String, CredentialError> {
    let read_err = |source| CredentialError::Read {
        path: path.to_path_buf(),
        source,
    };
    let file = File::open(path).map_err(read_err)?;
    let metadata = file.metadata().map_err(read_err)?;
    check_permissions(path, &metadata)?;

    let mut bytes = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(read_err)?;
    if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(CredentialError::TooLarge {
            path: path.to_path_buf(),
        });
    }
    let origin = Origin::File(path.to_path_buf());
    let text = String::from_utf8(bytes).map_err(|_| CredentialError::NotUtf8 {
        origin: origin.clone(),
    })?;
    clean(&text, origin)
}

#[cfg(unix)]
fn check_permissions(path: &Path, metadata: &std::fs::Metadata) -> Result<(), CredentialError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode() & 0o777;
    // Owner read/write at most: 0600, 0400 and 0200 pass; any group or other
    // bit, or the owner execute bit, fails.
    if mode & 0o177 != 0 {
        return Err(CredentialError::Permissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _metadata: &std::fs::Metadata) -> Result<(), CredentialError> {
    // No POSIX mode bits on Windows: access is controlled by NTFS ACLs.
    Ok(())
}

/// Trims surrounding whitespace and checks the value can go in a header.
fn clean(raw: &str, origin: Origin) -> Result<String, CredentialError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(CredentialError::Empty { origin });
    }
    // Visible ASCII, space and tab: what an HTTP header value may carry.
    let valid = value
        .bytes()
        .all(|b| b == b'\t' || (0x20..0x7f).contains(&b));
    if !valid {
        return Err(CredentialError::InvalidCharacters { origin });
    }
    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::collections::HashMap;
    use std::io::Write;

    const SECRET: &str = "session=s3cr3t-value; theme=dark";

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    fn env_with(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "fastxss-cred-test-{tag}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn file(&self, name: &str, contents: &str, mode: u32) -> PathBuf {
            let path = self.0.join(name);
            let mut f = File::create(&path).unwrap();
            f.write_all(contents.as_bytes()).unwrap();
            set_mode(&path, mode);
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(not(unix))]
    fn set_mode(_path: &Path, _mode: u32) {}

    fn parse(args: &[&str]) -> Result<Config, clap::Error> {
        let mut argv = vec!["fastxss", "-t", "https://example.com"];
        argv.extend_from_slice(args);
        Config::try_parse_from(argv)
    }

    #[test]
    fn file_with_mode_0600_is_read_and_trimmed() {
        let dir = TempDir::new("ok");
        let path = dir.file("cookie", &format!("{SECRET}\n"), 0o600);
        assert_eq!(read_secret_file(&path).unwrap(), SECRET);
    }

    #[test]
    fn crlf_line_ending_is_trimmed() {
        let dir = TempDir::new("crlf");
        let path = dir.file("token", "abc.def.ghi\r\n", 0o600);
        assert_eq!(read_secret_file(&path).unwrap(), "abc.def.ghi");
    }

    #[cfg(unix)]
    #[test]
    fn file_with_mode_0400_is_accepted() {
        let dir = TempDir::new("ro");
        let path = dir.file("cookie", SECRET, 0o400);
        assert_eq!(read_secret_file(&path).unwrap(), SECRET);
    }

    #[cfg(unix)]
    #[test]
    fn group_or_world_readable_file_is_refused_without_leaking_it() {
        let dir = TempDir::new("perm");
        for mode in [0o644, 0o640, 0o604, 0o660, 0o700, 0o666] {
            let path = dir.file("cookie", SECRET, mode);
            let err = read_secret_file(&path).unwrap_err();
            match &err {
                CredentialError::Permissions { mode: m, .. } => assert_eq!(*m, mode),
                other => panic!("mode {mode:o}: expected Permissions, got {other:?}"),
            }
            let msg = err.to_string();
            assert!(msg.contains("0600"), "{msg}");
            assert!(msg.contains(&format!("{mode:03o}")), "{msg}");
            assert!(!msg.contains("s3cr3t"), "{msg}");
        }
    }

    #[test]
    fn missing_file_is_an_error() {
        let dir = TempDir::new("missing");
        let err = read_secret_file(&dir.0.join("nope")).unwrap_err();
        assert!(matches!(err, CredentialError::Read { .. }), "{err:?}");
    }

    #[test]
    fn empty_file_is_an_error() {
        let dir = TempDir::new("empty");
        let path = dir.file("cookie", " \n", 0o600);
        assert!(matches!(
            read_secret_file(&path).unwrap_err(),
            CredentialError::Empty { .. }
        ));
    }

    #[test]
    fn file_with_a_line_break_inside_is_refused() {
        let dir = TempDir::new("multiline");
        let path = dir.file("cookie", "a=1\nb=2\n", 0o600);
        let err = read_secret_file(&path).unwrap_err();
        assert!(matches!(err, CredentialError::InvalidCharacters { .. }));
        assert!(!err.to_string().contains("a=1"));
    }

    #[test]
    fn oversized_file_is_refused() {
        let dir = TempDir::new("big");
        let big = "a".repeat(MAX_SECRET_FILE_BYTES as usize + 1);
        let path = dir.file("cookie", &big, 0o600);
        assert!(matches!(
            read_secret_file(&path).unwrap_err(),
            CredentialError::TooLarge { .. }
        ));
    }

    #[test]
    fn environment_variable_is_used_when_no_flag_or_file() {
        let env = env_with(&[(COOKIE_ENV, SECRET), (BEARER_TOKEN_ENV, " tok-123 ")]);
        let mut config = parse(&[]).unwrap();
        resolve(&mut config, &env).unwrap();
        assert_eq!(config.cookie.as_deref(), Some(SECRET));
        assert_eq!(config.bearer_token.as_deref(), Some("tok-123"));
    }

    #[test]
    fn empty_environment_variable_counts_as_unset() {
        let env = env_with(&[(COOKIE_ENV, ""), (BEARER_TOKEN_ENV, "  ")]);
        let mut config = parse(&[]).unwrap();
        resolve(&mut config, &env).unwrap();
        assert_eq!(config.cookie, None);
        assert_eq!(config.bearer_token, None);
    }

    #[test]
    fn environment_variable_with_a_line_break_is_refused() {
        let env = env_with(&[(BEARER_TOKEN_ENV, "abc\ndef")]);
        let mut config = parse(&[]).unwrap();
        let err = resolve(&mut config, &env).unwrap_err();
        assert!(matches!(err, CredentialError::InvalidCharacters { .. }));
        assert!(err.to_string().contains(BEARER_TOKEN_ENV));
        assert!(!err.to_string().contains("abc"));
    }

    #[test]
    fn flag_wins_over_environment_variable() {
        let env = env_with(&[(COOKIE_ENV, "from-env")]);
        let mut config = parse(&["--cookie", "from-flag"]).unwrap();
        resolve(&mut config, &env).unwrap();
        assert_eq!(config.cookie.as_deref(), Some("from-flag"));
    }

    #[test]
    fn file_wins_over_environment_variable() {
        let dir = TempDir::new("prec");
        let cookie = dir.file("cookie", "from-file\n", 0o600);
        let token = dir.file("token", "token-from-file", 0o600);
        let env = env_with(&[(COOKIE_ENV, "from-env"), (BEARER_TOKEN_ENV, "from-env")]);
        let mut config = parse(&[
            "--cookie-file",
            cookie.to_str().unwrap(),
            "--bearer-token-file",
            token.to_str().unwrap(),
        ])
        .unwrap();
        resolve(&mut config, &env).unwrap();
        assert_eq!(config.cookie.as_deref(), Some("from-file"));
        assert_eq!(config.bearer_token.as_deref(), Some("token-from-file"));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_refuses_a_readable_cookie_file() {
        let dir = TempDir::new("resolve-perm");
        let cookie = dir.file("cookie", SECRET, 0o644);
        let mut config = parse(&["--cookie-file", cookie.to_str().unwrap()]).unwrap();
        let err = resolve(&mut config, &no_env).unwrap_err();
        assert!(matches!(err, CredentialError::Permissions { .. }));
        assert_eq!(config.cookie, None);
    }

    #[test]
    fn nothing_set_means_no_credentials() {
        let mut config = parse(&[]).unwrap();
        resolve(&mut config, &no_env).unwrap();
        assert_eq!(config.cookie, None);
        assert_eq!(config.bearer_token, None);
    }

    #[test]
    fn flag_and_file_together_are_rejected_without_echoing_the_value() {
        let err = parse(&["--cookie", SECRET, "--cookie-file", "/nonexistent"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        assert!(!err.to_string().contains("s3cr3t"), "{err}");

        let err = parse(&["--bearer-token", "tok", "--bearer-token-file", "/x"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }
}
