use crate::config::Config;
use crate::output::sanitize_for_terminal;
use minisign_verify::{PublicKey, Signature};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BUNDLED_JSON: &str = include_str!(concat!(env!("OUT_DIR"), "/bundled_audited_actions.json"));
const REMOTE_URL: &str = "https://pinprick.rs/audited-actions";

/// Version of the audit detection semantics that catalog verdicts depend on.
/// Bump this deliberately whenever a detection or suppression change could
/// invalidate an existing clean verdict; entries remain inert until they are
/// re-verified and stamped with the new version.
pub(crate) const AUDIT_RULES_VERSION: u32 = 13;

/// Bound replay of a superseded signed catalog. Deployments refresh signatures;
/// an expired catalog produces a warning and falls back to a fresh scan.
const MAX_REMOTE_CATALOG_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Bound future timestamps so a faulty signing clock cannot extend the replay
/// window indefinitely. Larger client clock drift also requires a fresh scan.
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(10 * 60);

/// Freshness verdict for a signed catalog timestamp.
#[derive(Debug, PartialEq, Eq)]
enum CatalogFreshness {
    Fresh,
    /// Older than [`MAX_REMOTE_CATALOG_AGE`] — a superseded catalog being
    /// replayed, or serving infrastructure gone stale.
    Stale,
    /// More than [`MAX_CLOCK_SKEW`] in the future — never legitimate, since
    /// a real signature cannot predate its own signing by more than drift.
    FutureDated,
}

fn catalog_freshness(signed_at: u64, now: u64) -> CatalogFreshness {
    if signed_at > now + MAX_CLOCK_SKEW.as_secs() {
        CatalogFreshness::FutureDated
    } else if now.saturating_sub(signed_at) > MAX_REMOTE_CATALOG_AGE.as_secs() {
        CatalogFreshness::Stale
    } else {
        CatalogFreshness::Fresh
    }
}

/// SLH-DSA public key for the remote catalog, committed at the repo root and
/// embedded at compile time. The remote layer is fail-closed: without a valid
/// key in the build (or a valid signature on the fetched catalog), remote
/// entries are never honored — a compromised CDN must not be able to mark
/// malicious SHAs as audited.
const CATALOG_PUBKEY_FILE: &str = include_str!("../catalog-minisign.pub");

#[derive(Deserialize)]
struct AuditedEntry {
    #[serde(default)]
    action: Option<String>,
    sha: String,
    #[serde(default)]
    pinprick_version: Option<String>,
    #[serde(default)]
    policy_version: Option<u8>,
    #[serde(default)]
    rules_version: Option<u32>,
}

const LOCAL_CACHE_PINPRICK_VERSION: &str = env!("CARGO_PKG_VERSION");
// Retires local verdicts that must not outlive their provenance within one
// pinprick version: those produced with custom runtime trust (before 1) and
// those from a workflow scan that could miss `uses:` keys (before 2).
const LOCAL_CACHE_POLICY_VERSION: u8 = 2;

/// Which layer in the lookup satisfied an audited-action check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditSource {
    /// Compiled into the pinprick binary from `audited-actions/`.
    Bundled,
    /// Read from the XDG cache directory (populated by previous scans).
    LocalCache,
    /// Fetched from `https://pinprick.rs/audited-actions/`.
    Remote,
}

impl AuditSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Bundled => "bundled",
            Self::LocalCache => "local cache",
            Self::Remote => "pinprick.rs",
        }
    }
}

/// Layered lookup for pre-audited action SHAs.
///
/// Resolution order:
/// 1. **Bundled** — compiled into the binary from `audited-actions/`
/// 2. **Local cache** — `$XDG_CACHE_HOME/pinprick/audited/{owner}/{repo}.json`
/// 3. **Remote** — `https://pinprick.rs/audited-actions/{owner}/{repo}.json` (opt-in)
///
/// Misses are silent — "not audited" just means the action is scanned via
/// GitHub. The exception is a remote catalog that fails signature
/// verification, which warns: that is either misconfigured serving
/// infrastructure or tampering, and should not pass unnoticed.
pub struct AuditedActions {
    bundled: HashMap<String, HashSet<String>>,
    cache_dir: Option<PathBuf>,
    /// Key used to verify remote catalog signatures. `None` (a build without
    /// a real public key) disables the remote layer entirely.
    catalog_key: Option<PublicKey>,
    client: reqwest::Client,
    fetch_remote: bool,
    local: HashMap<String, HashSet<String>>,
    remote: HashMap<String, HashSet<String>>,
    /// Remote catalog origin, [`REMOTE_URL`] in production. Only the in-module
    /// tests repoint it (at a local mock), so the production host is fixed.
    remote_url: String,
}

impl AuditedActions {
    pub fn new(fetch_remote: bool) -> Self {
        let catalog_key = parse_catalog_key(CATALOG_PUBKEY_FILE);
        if fetch_remote && catalog_key.is_none() {
            eprintln!(
                "warning: remote audited-actions catalog disabled — this build carries no SLH-DSA catalog public key"
            );
        }
        Self {
            bundled: load_bundled(),
            cache_dir: cache_dir(),
            catalog_key,
            client: crate::github::build_client(),
            fetch_remote,
            local: HashMap::new(),
            remote: HashMap::new(),
            remote_url: REMOTE_URL.to_string(),
        }
    }

    /// Check if an action at a specific SHA has been pre-audited. Returns
    /// which lookup layer satisfied the check, or `None` if no layer matched.
    pub async fn check(
        &mut self,
        owner: &str,
        repo: &str,
        subpath: Option<&str>,
        sha: &str,
    ) -> Option<AuditSource> {
        let keys = action_keys(owner, repo, subpath)?;
        if !is_full_sha(sha) {
            return None;
        }
        let sha = sha.to_ascii_lowercase();

        if keys.iter().any(|key| {
            self.bundled
                .get(key)
                .is_some_and(|shas| shas.contains(&sha))
        }) {
            return Some(AuditSource::Bundled);
        }

        for key in &keys {
            if !self.local.contains_key(key) {
                let shas = self.load_local_cache(owner, repo, key);
                self.local.insert(key.clone(), shas);
            }
            if self.local.get(key).is_some_and(|shas| shas.contains(&sha)) {
                return Some(AuditSource::LocalCache);
            }
        }

        if self.fetch_remote {
            for key in &keys {
                if !self.remote.contains_key(key) {
                    let shas = self.fetch_remote_list(key).await.unwrap_or_default();
                    self.remote.insert(key.clone(), shas);
                }
                if self.remote.get(key).is_some_and(|shas| shas.contains(&sha)) {
                    return Some(AuditSource::Remote);
                }
            }
        }

        None
    }

    /// Record a clean scan result in the local cache.
    pub fn cache_clean(
        &self,
        owner: &str,
        repo: &str,
        subpath: Option<&str>,
        sha: &str,
        tag: &str,
        config: &Config,
    ) {
        if !is_full_sha(sha)
            || !config.trusted_hosts.is_empty()
            || !config.extra_data_formats.is_empty()
        {
            return;
        }
        let Some(cache_dir) = &self.cache_dir else {
            return;
        };
        let Some(path) = cache_path(cache_dir, owner, repo) else {
            return;
        };
        let dir = cache_dir.join(owner);
        let Some(key) = action_key(owner, repo, subpath) else {
            return;
        };

        let mut entries: Vec<serde_json::Value> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();

        // Drop entries written under other scanner provenance before the dedup
        // check. The reader (`parse_local_cache_entries`) already ignores them,
        // so without this a stale same-SHA entry would block the write and the
        // cache would never re-warm. Pruning also avoids accumulating dead
        // entries.
        entries.retain(|e| {
            e.get("pinprick_version").and_then(|v| v.as_str()) == Some(LOCAL_CACHE_PINPRICK_VERSION)
                && e.get("policy_version").and_then(|v| v.as_u64())
                    == Some(u64::from(LOCAL_CACHE_POLICY_VERSION))
                && e.get("rules_version").and_then(|v| v.as_u64())
                    == Some(u64::from(AUDIT_RULES_VERSION))
                && e.get("action").and_then(|v| v.as_str()).is_some()
        });

        if entries.iter().any(|e| {
            e.get("action").and_then(|v| v.as_str()) == Some(key.as_str())
                && e.get("sha").and_then(|s| s.as_str()) == Some(sha)
        }) {
            return;
        }

        entries.push(serde_json::json!({
            "action": key,
            "sha": sha,
            "tag": tag,
            "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
            "policy_version": LOCAL_CACHE_POLICY_VERSION,
            "rules_version": AUDIT_RULES_VERSION
        }));

        if std::fs::create_dir_all(&dir).is_ok()
            && let Some(json) = render_entries(&entries)
        {
            let _ = std::fs::write(&path, json);
        }
    }

    fn load_local_cache(&self, owner: &str, repo: &str, key: &str) -> HashSet<String> {
        let Some(cache_dir) = &self.cache_dir else {
            return HashSet::new();
        };
        let Some(path) = cache_path(cache_dir, owner, repo) else {
            return HashSet::new();
        };
        let Ok(content) = std::fs::read_to_string(path) else {
            return HashSet::new();
        };
        parse_local_cache_entries(&content, key)
    }

    async fn fetch_remote_list(&self, action_key: &str) -> Option<HashSet<String>> {
        // No public key in this build → the remote layer stays dark.
        let key = self.catalog_key.as_ref()?;
        let safe_action_key = sanitize_for_terminal(action_key);

        let url = format!("{}/{action_key}.json", self.remote_url);
        let bytes = match self.fetch_url(&url).await {
            Ok(Some(bytes)) => bytes,
            // 404: the action has no remote catalog — a normal, silent miss.
            Ok(None) => return None,
            // Network or server failure is not absence: the action may well be
            // audited, we just couldn't find out. Say so instead of silently
            // degrading coverage for the rest of the run.
            Err(()) => {
                eprintln!(
                    "warning: could not fetch remote catalog for {safe_action_key} — treating it as unaudited for this run"
                );
                return None;
            }
        };

        // The signature is served next to the catalog file (minisign's `.minisig2`
        // convention for SLH-DSA). A catalog without a valid signature is not honored — a
        // 404 on the catalog itself above is a normal miss, but a present
        // catalog with a missing or bad signature is worth a warning: it means
        // either serving infra is misconfigured or someone tampered with it.
        let sig_bytes = match self.fetch_url(&format!("{url}.minisig2")).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                eprintln!(
                    "warning: remote catalog for {safe_action_key} has no signature — ignoring it"
                );
                return None;
            }
            Err(()) => {
                eprintln!(
                    "warning: could not fetch the signature for {safe_action_key}'s remote catalog — ignoring it"
                );
                return None;
            }
        };
        let sig_text = String::from_utf8_lossy(&sig_bytes);
        let Some(trusted_comment) = verify_catalog_signature(key, &bytes, &sig_text) else {
            eprintln!(
                "warning: remote catalog for {safe_action_key} failed signature verification — ignoring it"
            );
            return None;
        };

        let Some(signed_action) = trusted_comment_action(&trusted_comment) else {
            eprintln!(
                "warning: remote catalog for {safe_action_key} has no signed action identity — ignoring it"
            );
            return None;
        };
        if signed_action != action_key {
            eprintln!(
                "warning: remote catalog for {safe_action_key} was signed for {} — ignoring it",
                sanitize_for_terminal(signed_action)
            );
            return None;
        }

        // Anti-replay: the authenticated trusted comment carries the signing
        // time. A missing timestamp cannot satisfy the replay bound.
        let Some(signed_at) = trusted_comment_timestamp(&trusted_comment) else {
            eprintln!(
                "warning: remote catalog for {safe_action_key} has no signed timestamp — ignoring it"
            );
            return None;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match catalog_freshness(signed_at, now) {
            CatalogFreshness::Fresh => {}
            CatalogFreshness::Stale => {
                eprintln!(
                    "warning: remote catalog for {safe_action_key} was signed more than {} days ago — ignoring it (possible replay of a superseded catalog)",
                    MAX_REMOTE_CATALOG_AGE.as_secs() / 86_400
                );
                return None;
            }
            CatalogFreshness::FutureDated => {
                eprintln!(
                    "warning: remote catalog for {safe_action_key} claims to be signed more than {} minutes in the future — ignoring it (check the signing system's clock; if your own clock is correct this may indicate a compromised or faulty signer)",
                    MAX_CLOCK_SKEW.as_secs() / 60
                );
                return None;
            }
        }

        Some(parse_entries(&String::from_utf8_lossy(&bytes)))
    }

    /// GET a URL and return the (size-capped) body. `Ok(None)` means the
    /// server said the resource doesn't exist (404) — confirmed absence.
    /// `Err(())` is any other failure (network, non-404 status, oversized
    /// body), where absence was NOT confirmed.
    async fn fetch_url(&self, url: &str) -> Result<Option<Vec<u8>>, ()> {
        let resp = self
            .client
            .get(url)
            .header("User-Agent", "pinprick")
            .send()
            .await
            .map_err(|_| ())?;

        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(());
        }

        crate::github::read_capped(resp)
            .await
            .map(Some)
            .map_err(|_| ())
    }
}

/// Parse the embedded `.pub` file into a verification key. Comment lines (and
/// the placeholder file, which is all comments) yield `None`, as does a key for
/// any algorithm but SLH-DSA: minisign-verify also takes Ed25519 keys, and the
/// key alone decides which kind of signature is accepted.
fn parse_catalog_key(content: &str) -> Option<PublicKey> {
    let line = content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("untrusted comment:"))?;
    // The key starts with its algorithm, `SL`, then a random key ID. In base64
    // that is `U0` and one of `w` to `z`.
    if !matches!(line.as_bytes(), [b'U', b'0', b'w'..=b'z', ..]) {
        return None;
    }
    PublicKey::from_base64(line).ok()
}

/// Verify `sig_text` over `data`. On success, returns the signature's trusted
/// comment — which is authenticated: an SLH-DSA signature covers the hash of
/// `data` plus the trusted comment.
///
/// `parse_catalog_key` yields only SLH-DSA keys, and `verify` refuses an
/// Ed25519 signature for one. `allow_legacy` concerns Ed25519 alone.
fn verify_catalog_signature(key: &PublicKey, data: &[u8], sig_text: &str) -> Option<String> {
    let sig = Signature::decode(sig_text).ok()?;
    key.verify(data, &sig, false).ok()?;
    Some(sig.trusted_comment().to_string())
}

/// Extract the `timestamp:<epoch seconds>` token that minisign embeds in its
/// default trusted comment (`timestamp:1700000000\tfile:…\thashed`).
/// `None` when the comment carries no parsable token.
fn trusted_comment_timestamp(comment: &str) -> Option<u64> {
    comment
        .split(['\t', ' '])
        .find_map(|token| token.strip_prefix("timestamp:"))
        .and_then(|value| value.parse().ok())
}

fn trusted_comment_action(comment: &str) -> Option<&str> {
    comment
        .split(['\t', ' '])
        .find_map(|token| token.strip_prefix("action:"))
        .filter(|value| !value.is_empty())
}

fn load_bundled() -> HashMap<String, HashSet<String>> {
    parse_bundled(BUNDLED_JSON)
}

fn parse_bundled(json: &str) -> HashMap<String, HashSet<String>> {
    let map: HashMap<String, Vec<AuditedEntry>> = serde_json::from_str(json).unwrap_or_default();
    map.into_iter()
        .map(|(key, entries)| (key, current_catalog_shas(entries)))
        .collect()
}

fn parse_entries(json: &str) -> HashSet<String> {
    let entries: Vec<AuditedEntry> = serde_json::from_str(json).unwrap_or_default();
    current_catalog_shas(entries)
}

fn current_catalog_shas(entries: impl IntoIterator<Item = AuditedEntry>) -> HashSet<String> {
    entries
        .into_iter()
        .filter(|entry| entry.rules_version == Some(AUDIT_RULES_VERSION))
        .filter_map(|entry| is_full_sha(&entry.sha).then(|| entry.sha.to_ascii_lowercase()))
        .collect()
}

fn parse_local_cache_entries(json: &str, key: &str) -> HashSet<String> {
    let entries: Vec<AuditedEntry> = serde_json::from_str(json).unwrap_or_default();
    entries
        .into_iter()
        .filter(|e| e.pinprick_version.as_deref() == Some(LOCAL_CACHE_PINPRICK_VERSION))
        .filter(|e| e.policy_version == Some(LOCAL_CACHE_POLICY_VERSION))
        .filter(|e| e.rules_version == Some(AUDIT_RULES_VERSION))
        .filter(|e| e.action.as_deref() == Some(key))
        .filter_map(|entry| is_full_sha(&entry.sha).then(|| entry.sha.to_ascii_lowercase()))
        .collect()
}

fn is_full_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Serialize cache entries to their on-disk JSON form. Going through serde
/// (rather than hand-formatting strings) guarantees valid output even when a
/// `tag` contains quotes or backslashes — tags come from arbitrary `# comment`
/// text on a `uses:` line, so they can't be assumed escape-safe.
fn render_entries(entries: &[serde_json::Value]) -> Option<String> {
    serde_json::to_string_pretty(entries)
        .ok()
        .map(|s| format!("{s}\n"))
}

pub fn cache_dir() -> Option<PathBuf> {
    // XDG_CACHE_HOME wins when set to an absolute path; the spec says a
    // relative value must be ignored.
    let base = match std::env::var("XDG_CACHE_HOME") {
        Ok(dir) if dir.starts_with('/') => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var("HOME").ok()?).join(".cache"),
    };
    Some(base.join("pinprick/audited"))
}

/// Build the on-disk cache path for an action, returning `None` if either
/// segment could escape the cache directory. `owner`/`repo` come from `uses:`
/// parsing and are well-formed in practice — this is defense in depth so a
/// crafted ref (`..`, an embedded separator) can't resolve outside the cache.
fn cache_path(cache_dir: &Path, owner: &str, repo: &str) -> Option<PathBuf> {
    (is_safe_segment(owner) && is_safe_segment(repo))
        .then(|| cache_dir.join(owner).join(format!("{repo}.json")))
}

fn action_key(owner: &str, repo: &str, subpath: Option<&str>) -> Option<String> {
    if !is_safe_segment(owner) || !is_safe_segment(repo) {
        return None;
    }
    match subpath {
        Some(subpath) if is_safe_subpath(subpath) => Some(format!("{owner}/{repo}/{subpath}")),
        Some(_) => None,
        None => Some(format!("{owner}/{repo}")),
    }
}

fn action_keys(owner: &str, repo: &str, subpath: Option<&str>) -> Option<Vec<String>> {
    Some(vec![action_key(owner, repo, subpath)?])
}

fn is_safe_subpath(path: &str) -> bool {
    !path.is_empty() && path.split('/').all(is_safe_segment)
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SHA_C: &str = "abc123abc123abc123abc123abc123abc123abcd";

    #[test]
    fn safe_segments_accepted() {
        for s in ["actions", "checkout", "setup-node", "a.b", "..foo", "v1"] {
            assert!(is_safe_segment(s), "{s} should be safe");
        }
    }

    #[test]
    fn unsafe_segments_rejected() {
        for s in ["", ".", "..", "a/b", "a\\b", "/etc", "..\\.."] {
            assert!(!is_safe_segment(s), "{s} should be rejected");
        }
    }

    #[test]
    fn action_key_rejects_unsafe_subpath_components() {
        assert_eq!(
            action_key("owner", "repo", Some("a/b.c")),
            Some("owner/repo/a/b.c".to_string())
        );

        for subpath in ["", ".", "..", "a//b", "a/../b", r"a\\b"] {
            assert_eq!(action_key("owner", "repo", Some(subpath)), None);
        }
        assert_eq!(action_key("owner/name", "repo", Some("a")), None);
        assert_eq!(action_key("owner", "repo/name", Some("a")), None);
        assert_eq!(action_key("owner\u{1b}[31m", "repo", None), None);
    }

    #[test]
    fn subpath_lookup_uses_exact_identity_only() {
        assert_eq!(
            action_keys("owner", "repo", Some("a/b")),
            Some(vec!["owner/repo/a/b".to_string()])
        );
        assert_eq!(
            action_keys("owner", "repo", None),
            Some(vec!["owner/repo".to_string()])
        );
        assert_eq!(action_keys("owner", "repo", Some("../a")), None);
    }

    #[tokio::test]
    async fn parent_bundled_verdict_does_not_cover_subpath() {
        let mut aa = AuditedActions::new(false);
        aa.bundled.clear();
        aa.bundled
            .insert("owner/repo".to_string(), HashSet::from([SHA_A.to_string()]));
        aa.cache_dir = None;

        assert_eq!(
            aa.check("owner", "repo", Some("restore"), SHA_A).await,
            None
        );
    }

    #[tokio::test]
    async fn sibling_bundled_verdict_does_not_cover_subpath() {
        let mut aa = AuditedActions::new(false);
        aa.bundled.clear();
        aa.bundled.insert(
            "owner/repo/save".to_string(),
            HashSet::from([SHA_A.to_string()]),
        );
        aa.cache_dir = None;

        assert_eq!(
            aa.check("owner", "repo", Some("restore"), SHA_A).await,
            None
        );
    }

    #[tokio::test]
    async fn parent_local_cache_verdict_does_not_cover_subpath() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut aa = AuditedActions::new(false);
        aa.bundled.clear();
        aa.cache_dir = Some(dir.path().to_path_buf());
        aa.cache_clean("owner", "repo", None, SHA_A, "v1", &Config::default());

        assert_eq!(
            aa.check("owner", "repo", Some("restore"), SHA_A).await,
            None
        );
    }

    #[test]
    fn cache_path_stays_inside_cache_dir() {
        let base = Path::new("/cache");
        assert_eq!(
            cache_path(base, "actions", "checkout"),
            Some(PathBuf::from("/cache/actions/checkout.json"))
        );
        // A traversal token or separator in either segment yields no path,
        // so the caller silently skips the cache rather than escaping it.
        assert_eq!(cache_path(base, "..", "checkout"), None);
        assert_eq!(cache_path(base, "actions", "../../etc/passwd"), None);
        assert_eq!(cache_path(base, "", "checkout"), None);
    }

    #[test]
    fn render_entries_round_trips() {
        let entries = vec![
            serde_json::json!({ "sha": SHA_A, "tag": "v1", "rules_version": AUDIT_RULES_VERSION }),
            serde_json::json!({ "sha": SHA_B, "tag": "v2", "rules_version": AUDIT_RULES_VERSION }),
        ];
        let rendered = render_entries(&entries).unwrap();
        assert!(rendered.ends_with('\n'));
        let shas = parse_entries(&rendered);
        assert!(shas.contains(SHA_A));
        assert!(shas.contains(SHA_B));
    }

    #[test]
    fn render_entries_escapes_adversarial_tag() {
        // A tag with quotes and a backslash would corrupt hand-formatted JSON.
        // serde escapes it, so the file stays valid and round-trips.
        let entries = vec![serde_json::json!({
            "sha": SHA_C,
            "tag": r#"v1 "stable" \ release"#,
            "rules_version": AUDIT_RULES_VERSION,
        })];
        let rendered = render_entries(&entries).unwrap();
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&rendered).expect("rendered cache must be valid JSON");
        assert_eq!(parsed[0]["sha"], SHA_C);
        assert_eq!(parsed[0]["tag"], r#"v1 "stable" \ release"#);
        // The reader still recovers the sha.
        assert!(parse_entries(&rendered).contains(SHA_C));
    }

    #[test]
    fn catalog_and_local_cache_ignore_unversioned_legacy_entries() {
        let rendered = format!(r#"[{{ "sha": "{SHA_A}", "tag": "v1" }}]"#);
        assert!(!parse_entries(&rendered).contains(SHA_A));
        assert!(!parse_local_cache_entries(&rendered, "owner/repo").contains(SHA_A));
    }

    #[test]
    fn catalog_reader_accepts_only_current_rules_entries() {
        let rendered = serde_json::to_string(&vec![
            serde_json::json!({
                "sha": SHA_A,
                "tag": "current",
                "rules_version": AUDIT_RULES_VERSION,
            }),
            serde_json::json!({
                "sha": SHA_B,
                "tag": "future",
                "rules_version": AUDIT_RULES_VERSION + 1,
            }),
            serde_json::json!({ "sha": SHA_C, "tag": "missing" }),
        ])
        .unwrap();

        let shas = parse_entries(&rendered);
        assert_eq!(shas, HashSet::from([SHA_A.to_string()]));
    }

    #[test]
    fn bundled_reader_filters_mixed_rules_per_entry() {
        let rendered = serde_json::json!({
            "owner/action": [
                { "sha": SHA_A, "rules_version": AUDIT_RULES_VERSION },
                { "sha": SHA_B, "rules_version": AUDIT_RULES_VERSION + 1 },
                { "sha": SHA_C }
            ]
        })
        .to_string();

        assert_eq!(
            parse_bundled(&rendered)["owner/action"],
            HashSet::from([SHA_A.to_string()])
        );
    }

    #[test]
    fn catalog_reader_rejects_abbreviated_or_non_hex_shas() {
        let rendered = serde_json::json!([
            { "sha": "abc123", "tag": "v1", "rules_version": AUDIT_RULES_VERSION },
            { "sha": "gggggggggggggggggggggggggggggggggggggggg", "tag": "v2", "rules_version": AUDIT_RULES_VERSION }
        ])
        .to_string();
        assert!(parse_entries(&rendered).is_empty());
    }

    #[test]
    fn local_cache_ignores_owner_repo_only_entries() {
        let rendered = serde_json::to_string(&vec![serde_json::json!({
            "sha": SHA_A,
            "tag": "v1",
            "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
            "policy_version": LOCAL_CACHE_POLICY_VERSION,
            "rules_version": AUDIT_RULES_VERSION
        })])
        .unwrap();
        assert!(!parse_local_cache_entries(&rendered, "owner/repo").contains(SHA_A));
    }

    #[test]
    fn local_cache_accepts_current_version_entries() {
        let rendered = serde_json::to_string(&vec![serde_json::json!({
            "action": "owner/repo",
            "sha": SHA_A,
            "tag": "v1",
            "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
            "policy_version": LOCAL_CACHE_POLICY_VERSION,
            "rules_version": AUDIT_RULES_VERSION
        })])
        .unwrap();
        assert!(parse_local_cache_entries(&rendered, "owner/repo").contains(SHA_A));
        assert!(!parse_local_cache_entries(&rendered, "owner/repo/subdir").contains(SHA_A));
    }

    #[test]
    fn local_cache_requires_current_rules_version() {
        let base = serde_json::json!({
            "action": "owner/repo",
            "sha": SHA_A,
            "tag": "v1",
            "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
            "policy_version": LOCAL_CACHE_POLICY_VERSION,
        });
        for rules_version in [
            None,
            Some(AUDIT_RULES_VERSION - 1),
            Some(AUDIT_RULES_VERSION + 1),
        ] {
            let mut entry = base.clone();
            if let Some(version) = rules_version {
                entry["rules_version"] = version.into();
            }
            assert!(
                parse_local_cache_entries(&serde_json::json!([entry]).to_string(), "owner/repo")
                    .is_empty()
            );
        }
    }

    #[test]
    fn local_cache_requires_default_policy_provenance() {
        let legacy = serde_json::json!([{
            "action": "owner/repo",
            "sha": SHA_A,
            "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
            "rules_version": AUDIT_RULES_VERSION
        }]);
        assert!(parse_local_cache_entries(&legacy.to_string(), "owner/repo").is_empty());

        let previous = serde_json::json!([{
            "action": "owner/repo",
            "sha": SHA_A,
            "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
            "policy_version": LOCAL_CACHE_POLICY_VERSION - 1,
            "rules_version": AUDIT_RULES_VERSION
        }]);
        assert!(parse_local_cache_entries(&previous.to_string(), "owner/repo").is_empty());

        for config in [
            Config {
                trusted_hosts: vec!["example.com".into()],
                ..Config::default()
            },
            Config {
                extra_data_formats: vec!["bin".into()],
                ..Config::default()
            },
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let mut audited = AuditedActions::new(false);
            audited.cache_dir = Some(dir.path().to_path_buf());
            audited.cache_clean("owner", "repo", None, SHA_A, "v1", &config);
            assert!(!cache_path(dir.path(), "owner", "repo").unwrap().exists());
        }
    }

    #[test]
    fn local_cache_separates_subpath_verdicts() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut aa = AuditedActions::new(false);
        aa.cache_dir = Some(dir.path().to_path_buf());

        aa.cache_clean("owner", "repo", Some("a"), SHA_A, "v1", &Config::default());

        assert!(
            aa.load_local_cache("owner", "repo", "owner/repo/a")
                .contains(SHA_A)
        );
        assert!(
            !aa.load_local_cache("owner", "repo", "owner/repo/b")
                .contains(SHA_A)
        );

        aa.cache_clean("owner", "repo", Some("b"), SHA_A, "v1", &Config::default());
        assert!(
            aa.load_local_cache("owner", "repo", "owner/repo/b")
                .contains(SHA_A)
        );

        let path = cache_path(dir.path(), "owner", "repo").unwrap();
        let on_disk: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(on_disk.len(), 2);
        assert!(
            on_disk
                .iter()
                .all(|entry| entry["rules_version"] == AUDIT_RULES_VERSION)
        );
    }

    #[test]
    fn cache_clean_rewarms_after_rules_version_change() {
        // A same-SHA entry written under other detection semantics must not
        // block re-warming after a source build changes the rules version.
        let dir = tempfile::TempDir::new().unwrap();
        let mut aa = AuditedActions::new(false);
        aa.cache_dir = Some(dir.path().to_path_buf());

        let path = cache_path(dir.path(), "owner", "repo").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            serde_json::json!([{
                "action": "owner/repo",
                "sha": SHA_A,
                "tag": "v1",
                "pinprick_version": LOCAL_CACHE_PINPRICK_VERSION,
                "policy_version": LOCAL_CACHE_POLICY_VERSION,
                "rules_version": AUDIT_RULES_VERSION + 1,
            }])
            .to_string(),
        )
        .unwrap();
        // Pre-state: the stale entry is invisible to the reader.
        assert!(
            !aa.load_local_cache("owner", "repo", "owner/repo")
                .contains(SHA_A)
        );

        aa.cache_clean("owner", "repo", None, SHA_A, "v1", &Config::default());

        // The SHA is now cached under current scanner provenance…
        assert!(
            aa.load_local_cache("owner", "repo", "owner/repo")
                .contains(SHA_A)
        );
        // …and the stale entry was pruned rather than duplicated.
        let on_disk: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(on_disk.len(), 1);
        assert_eq!(on_disk[0]["rules_version"], AUDIT_RULES_VERSION);
    }

    #[test]
    fn embedded_pubkey_parses() {
        // The committed catalog key must be an SLH-DSA key that parses, or
        // every release silently ships with the remote layer disabled.
        assert!(parse_catalog_key(CATALOG_PUBKEY_FILE).is_some());
    }

    #[test]
    fn comment_only_pubkey_yields_no_key() {
        // A placeholder file (all comment lines) must not parse — it keeps
        // the remote layer disabled rather than panicking.
        assert!(parse_catalog_key("untrusted comment: nothing here\n").is_none());
        assert!(parse_catalog_key("").is_none());
    }

    #[test]
    fn slh_dsa_pubkey_parses() {
        // minisign's own release key in the format minisign writes. This tests
        // comment-stripping on a literal, independent of the embedded file.
        // The third character also holds the first two bits of the key ID.
        for c in ['w', 'x', 'y', 'z'] {
            let file = format!(
                "untrusted comment: minisign2 public key\n\
                 U0{c}dTozIP3s57PgrY/1q9ZDA1h28+6Yg2Omth5KCXI18cSA/YcLZe3ks\n"
            );
            assert!(parse_catalog_key(&file).is_some(), "{file}");
        }
    }

    #[test]
    fn ed25519_pubkey_yields_no_key() {
        // The catalog key that SLH-DSA replaced, under both algorithm
        // identifiers that minisign-verify takes for Ed25519.
        for line in [
            "RWRwyp1ae8MrgHSws68tQDd94KGWt1cqdTYZOEcIcPh+cQo9rWJIgC0x",
            "RURwyp1ae8MrgHSws68tQDd94KGWt1cqdTYZOEcIcPh+cQo9rWJIgC0x",
        ] {
            assert!(PublicKey::from_base64(line).is_ok(), "{line}");
            assert!(parse_catalog_key(line).is_none(), "{line}");
        }
    }

    mod remote {
        use super::*;
        use serde_json::json;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn generate_key_pair(algorithm: minisign::KeyAlgorithm) -> minisign::KeyPair {
            minisign::KeyPair::generate_unencrypted_keypair(algorithm).unwrap()
        }

        fn sign_with(sk: &minisign::SecretKey, data: &[u8], trusted: &str) -> String {
            minisign::sign(None, sk, std::io::Cursor::new(data), Some(trusted), None)
                .unwrap()
                .to_string()
        }

        /// Ephemeral signing identity for tests: the verification key (as
        /// parsed from a real `.pub` rendering) and a signer closure.
        fn test_identity() -> (PublicKey, impl Fn(&[u8], &str) -> String) {
            let (key, sign) = test_identity_with_trusted_comment();
            let signer = move |data: &[u8], action_key: &str| {
                sign(
                    data,
                    &format!("timestamp:{}\taction:{action_key}", now_epoch()),
                )
            };
            (key, signer)
        }

        /// Mount a catalog body and its signature at `{key}.json[.minisig2]`.
        async fn mount_signed(server: &MockServer, action_key: &str, body: &str, sig: &str) {
            Mock::given(method("GET"))
                .and(path(format!("/{action_key}.json")))
                .respond_with(
                    ResponseTemplate::new(200).set_body_raw(body.to_string(), "application/json"),
                )
                .mount(server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/{action_key}.json.minisig2")))
                .respond_with(ResponseTemplate::new(200).set_body_string(sig.to_string()))
                .mount(server)
                .await;
        }

        fn catalog_body(entries: &[(&str, &str)]) -> String {
            serde_json::to_string(
                &entries
                    .iter()
                    .map(|(sha, tag)| {
                        json!({
                            "sha": sha,
                            "tag": tag,
                            "rules_version": AUDIT_RULES_VERSION,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        }

        /// Like `test_identity`, but the signer takes an explicit trusted
        /// comment — for forging old or odd `timestamp:` tokens.
        fn test_identity_with_trusted_comment() -> (PublicKey, impl Fn(&[u8], &str) -> String) {
            let minisign::KeyPair { pk, sk } = generate_key_pair(minisign::KeyAlgorithm::SlhDsa);
            let verify_key = parse_catalog_key(&pk.to_box().unwrap().to_string())
                .expect("generated public key must parse");
            let signer = move |data: &[u8], trusted: &str| sign_with(&sk, data, trusted);
            (verify_key, signer)
        }

        fn now_epoch() -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        }

        #[test]
        fn catalog_freshness_boundaries() {
            let now = 2_000_000_000u64;
            let skew = MAX_CLOCK_SKEW.as_secs();
            let max_age = MAX_REMOTE_CATALOG_AGE.as_secs();

            assert_eq!(catalog_freshness(now, now), CatalogFreshness::Fresh);
            // Future timestamps: fresh up to exactly the skew bound, rejected
            // one second past it — a far-future timestamp must not buy an
            // extended replay window.
            assert_eq!(catalog_freshness(now + skew, now), CatalogFreshness::Fresh);
            assert_eq!(
                catalog_freshness(now + skew + 1, now),
                CatalogFreshness::FutureDated
            );
            assert_eq!(
                catalog_freshness(now + max_age, now),
                CatalogFreshness::FutureDated
            );
            // Past timestamps: fresh up to exactly the staleness window,
            // rejected one second past it.
            assert_eq!(
                catalog_freshness(now - max_age, now),
                CatalogFreshness::Fresh
            );
            assert_eq!(
                catalog_freshness(now - max_age - 1, now),
                CatalogFreshness::Stale
            );
            assert_eq!(catalog_freshness(0, now), CatalogFreshness::Stale);
        }

        #[test]
        fn trusted_comment_timestamp_parses_minisign_default_format() {
            assert_eq!(
                trusted_comment_timestamp("timestamp:1700000000\tfile:x.json\thashed"),
                Some(1_700_000_000)
            );
            assert_eq!(
                trusted_comment_timestamp("timestamp:1700000000"),
                Some(1_700_000_000)
            );
            // Space-separated variants and no-token comments.
            assert_eq!(
                trusted_comment_timestamp("file:x.json timestamp:42"),
                Some(42)
            );
            assert_eq!(trusted_comment_timestamp("no clock here"), None);
            assert_eq!(trusted_comment_timestamp("timestamp:not-a-number"), None);
            assert_eq!(trusted_comment_timestamp(""), None);
        }

        #[test]
        fn trusted_comment_action_requires_a_nonempty_token() {
            assert_eq!(
                trusted_comment_action("timestamp:1700000000\taction:actions/checkout"),
                Some("actions/checkout")
            );
            assert_eq!(trusted_comment_action("timestamp:1700000000"), None);
            assert_eq!(trusted_comment_action("action:"), None);
        }

        #[tokio::test]
        async fn fetch_remote_list_stale_signature_is_rejected() {
            // A validly signed catalog whose signed timestamp is past the
            // freshness window must be ignored — that is the replay defense:
            // an old signature stays valid forever, but not fresh forever.
            let (key, sign) = test_identity_with_trusted_comment();
            let body = catalog_body(&[(SHA_A, "v1")]);
            let stale = now_epoch() - MAX_REMOTE_CATALOG_AGE.as_secs() - 86_400;
            let sig = sign(
                body.as_bytes(),
                &format!("timestamp:{stale}\taction:actions/replayed"),
            );

            let server = MockServer::start().await;
            mount_signed(&server, "actions/replayed", &body, &sig).await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/replayed").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_fresh_and_within_skew_timestamps_are_accepted() {
            // Fresh: inside the window. Slightly future: NTP drift, not replay.
            let (key, sign) = test_identity_with_trusted_comment();
            let body = catalog_body(&[(SHA_A, "v1")]);

            let server = MockServer::start().await;
            for (action_key, timestamp) in [
                ("actions/fresh", now_epoch() - 60),
                ("actions/skewed", now_epoch() + MAX_CLOCK_SKEW.as_secs() / 2),
            ] {
                let sig = sign(
                    body.as_bytes(),
                    &format!("timestamp:{timestamp}\taction:{action_key}"),
                );
                mount_signed(&server, action_key, &body, &sig).await;
            }

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(
                aa.fetch_remote_list("actions/fresh")
                    .await
                    .unwrap()
                    .contains(SHA_A)
            );
            assert!(
                aa.fetch_remote_list("actions/skewed")
                    .await
                    .unwrap()
                    .contains(SHA_A)
            );
        }

        #[tokio::test]
        async fn fetch_remote_list_far_future_signature_is_rejected() {
            // A validly signed catalog claiming to be signed well in the
            // future must be ignored: it would otherwise stay "fresh" until
            // its timestamp plus the staleness window, so one signing-clock
            // fault (or a compromised signer) would grant a CDN an extended
            // replay horizon for a later-revoked entry.
            let (key, sign) = test_identity_with_trusted_comment();
            let body = catalog_body(&[(SHA_A, "v1")]);
            let future = now_epoch() + MAX_CLOCK_SKEW.as_secs() + 3_600;
            let sig = sign(
                body.as_bytes(),
                &format!("timestamp:{future}\taction:actions/fromthefuture"),
            );

            let server = MockServer::start().await;
            mount_signed(&server, "actions/fromthefuture", &body, &sig).await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(
                aa.fetch_remote_list("actions/fromthefuture")
                    .await
                    .is_none()
            );
        }

        #[tokio::test]
        async fn fetch_remote_list_signature_without_timestamp_is_rejected() {
            let (key, sign) = test_identity_with_trusted_comment();
            let body = catalog_body(&[(SHA_A, "v1")]);
            let sig = sign(body.as_bytes(), "no clock here");

            let server = MockServer::start().await;
            mount_signed(&server, "actions/untimed", &body, &sig).await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/untimed").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_parses_signed_entries() {
            let (key, sign) = test_identity();
            let body = catalog_body(&[(SHA_A, "v1"), (SHA_B, "v2")]);

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "actions/checkout",
                &body,
                &sign(body.as_bytes(), "actions/checkout"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            let shas = aa.fetch_remote_list("actions/checkout").await.unwrap();
            assert!(shas.contains(SHA_A));
            assert!(shas.contains(SHA_B));
        }

        #[tokio::test]
        async fn fetch_remote_list_ignores_signed_entries_for_other_rules() {
            let (key, sign) = test_identity();
            let body = serde_json::to_string(&json!([
                { "sha": SHA_A, "tag": "missing" },
                { "sha": SHA_B, "tag": "future", "rules_version": AUDIT_RULES_VERSION + 1 }
            ]))
            .unwrap();

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "actions/version-mismatch",
                &body,
                &sign(body.as_bytes(), "actions/version-mismatch"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(
                aa.fetch_remote_list("actions/version-mismatch")
                    .await
                    .unwrap()
                    .is_empty()
            );
        }

        #[tokio::test]
        async fn fetch_remote_list_rejects_signature_relocated_to_another_action() {
            let (key, sign) = test_identity();
            let body = catalog_body(&[(SHA_A, "v1")]);
            let sig = sign(body.as_bytes(), "actions/source");

            let server = MockServer::start().await;
            mount_signed(&server, "actions/destination", &body, &sig).await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/destination").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_non_success_is_none() {
            let (key, _) = test_identity();
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/actions/missing.json"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/missing").await.is_none());
        }

        #[tokio::test]
        async fn fetch_url_distinguishes_absence_from_failure() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/missing.json"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/broken.json"))
                .respond_with(ResponseTemplate::new(500))
                .mount(&server)
                .await;

            let aa = AuditedActions::new(false);
            // 404 is confirmed absence; a server error is not.
            assert_eq!(
                aa.fetch_url(&format!("{}/missing.json", server.uri()))
                    .await,
                Ok(None)
            );
            assert_eq!(
                aa.fetch_url(&format!("{}/broken.json", server.uri())).await,
                Err(())
            );
        }

        #[tokio::test]
        async fn fetch_remote_list_server_error_is_none() {
            let (key, _) = test_identity();
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/actions/flaky.json"))
                .respond_with(ResponseTemplate::new(500))
                .mount(&server)
                .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/flaky").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_missing_signature_is_none() {
            let (key, _) = test_identity();
            let body = catalog_body(&[(SHA_A, "v1")]);

            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/actions/unsigned.json"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
                .mount(&server)
                .await;
            // No .minisig2 mock → 404 on the signature.

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/unsigned").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_never_requests_minisig() {
            // `.minisig` is where minisign puts Ed25519 signatures. Even a
            // valid SLH-DSA signature there is not looked up.
            let (key, sign) = test_identity();
            let body = catalog_body(&[(SHA_A, "v1")]);
            let sig = sign(body.as_bytes(), "actions/legacy");

            let server = MockServer::start().await;
            for (suffix, content) in [("", body), (".minisig", sig)] {
                Mock::given(method("GET"))
                    .and(path(format!("/actions/legacy.json{suffix}")))
                    .respond_with(ResponseTemplate::new(200).set_body_string(content))
                    .mount(&server)
                    .await;
            }

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/legacy").await.is_none());
            let requests = server.received_requests().await.unwrap();
            assert_eq!(
                requests.iter().map(|r| r.url.path()).collect::<Vec<_>>(),
                ["/actions/legacy.json", "/actions/legacy.json.minisig2"]
            );
        }

        #[tokio::test]
        async fn fetch_remote_list_ed25519_signature_is_none() {
            // The SLH-DSA key borrows the Ed25519 signer's key ID, so the
            // algorithm is what tells the two apart.
            let ed25519 = generate_key_pair(minisign::KeyAlgorithm::Ed25519);
            let mut key = generate_key_pair(minisign::KeyAlgorithm::SlhDsa)
                .pk
                .to_bytes();
            key[2..10].copy_from_slice(ed25519.pk.keynum());
            let key = minisign::PublicKey::from_bytes(&key).unwrap().to_base64();
            let key = parse_catalog_key(&key).unwrap();

            let body = catalog_body(&[(SHA_A, "v1")]);
            let trusted = format!("timestamp:{}\taction:actions/ed25519", now_epoch());
            let sig = sign_with(&ed25519.sk, body.as_bytes(), &trusted);
            assert!(matches!(
                key.verify(body.as_bytes(), &Signature::decode(&sig).unwrap(), true),
                Err(minisign_verify::Error::UnexpectedAlgorithm)
            ));

            let server = MockServer::start().await;
            mount_signed(&server, "actions/ed25519", &body, &sig).await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/ed25519").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_tampered_body_is_none() {
            let (key, sign) = test_identity();
            let signed_body = catalog_body(&[(SHA_A, "v1")]);
            let tampered_body = serde_json::to_string(&json!([{
                "sha": "evil",
                "tag": "v1",
                "rules_version": AUDIT_RULES_VERSION,
            }]))
            .unwrap();

            let server = MockServer::start().await;
            // Signature is over the original body; the server returns a
            // different one — verification must reject it.
            mount_signed(
                &server,
                "actions/tampered",
                &tampered_body,
                &sign(signed_body.as_bytes(), "actions/tampered"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/tampered").await.is_none());
        }

        #[tokio::test]
        async fn fetch_remote_list_wrong_key_is_none() {
            let (_, sign) = test_identity();
            let (other_key, _) = test_identity();
            let body = catalog_body(&[(SHA_A, "v1")]);

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "actions/wrongkey",
                &body,
                &sign(body.as_bytes(), "actions/wrongkey"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(other_key);
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/wrongkey").await.is_none());
        }

        #[tokio::test]
        async fn keyless_build_never_fetches() {
            // Even with a perfectly signed catalog available, a build without
            // a public key must not honor remote entries.
            let (_, sign) = test_identity();
            let body = catalog_body(&[(SHA_A, "v1")]);

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "actions/keyless",
                &body,
                &sign(body.as_bytes(), "actions/keyless"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = None;
            aa.remote_url = server.uri();
            assert!(aa.fetch_remote_list("actions/keyless").await.is_none());
        }

        #[tokio::test]
        async fn check_falls_through_to_remote_layer() {
            let (key, sign) = test_identity();
            let sha = "feedfacefeedfacefeedfacefeedfacefeedface";
            let body = catalog_body(&[(sha, "v3")]);

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "some/action",
                &body,
                &sign(body.as_bytes(), "some/action"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            aa.cache_dir = None; // don't consult the real user cache during the test
            // Not bundled, no local cache hit → resolved by the remote layer.
            assert_eq!(
                aa.check("some", "action", None, sha).await,
                Some(AuditSource::Remote)
            );
            // A SHA the remote list doesn't contain stays unaudited.
            assert_eq!(aa.check("some", "action", None, "0000").await, None);
        }

        #[tokio::test]
        async fn check_uses_subpath_remote_identity() {
            let (key, sign) = test_identity();
            let sha = "feedfacefeedfacefeedfacefeedfacefeedface";
            let body = catalog_body(&[(sha, "v3")]);

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "some/action/a",
                &body,
                &sign(body.as_bytes(), "some/action/a"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            aa.cache_dir = None;

            assert_eq!(aa.check("some", "action", Some("b"), sha).await, None);
            assert_eq!(
                aa.check("some", "action", Some("a"), sha).await,
                Some(AuditSource::Remote)
            );
        }

        #[tokio::test]
        async fn parent_remote_verdict_does_not_cover_subpath() {
            let (key, sign) = test_identity();
            let sha = "feedfacefeedfacefeedfacefeedfacefeedface";
            let body = catalog_body(&[(sha, "v3")]);

            let server = MockServer::start().await;
            mount_signed(
                &server,
                "some/action",
                &body,
                &sign(body.as_bytes(), "some/action"),
            )
            .await;

            let mut aa = AuditedActions::new(true);
            aa.bundled.clear();
            aa.catalog_key = Some(key);
            aa.remote_url = server.uri();
            aa.cache_dir = None;

            assert_eq!(aa.check("some", "action", Some("sub"), sha).await, None);
        }
    }
}
