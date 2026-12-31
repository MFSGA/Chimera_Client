//! Local-only versioned edits of explicit, top-level YAML scalar settings.
//! History contains reversible setting deltas, never copies of the subscription.
use anyhow::{Context, Result, ensure};
use axum::{Json, Router, http::StatusCode, routing::post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    sync::{Arc, LazyLock},
};
use tokio::sync::Mutex;
use uuid::Uuid;

const LIMIT: u64 = 4 * 1024 * 1024;
const KEEP: usize = 32;
static NONCE: LazyLock<Uuid> = LazyLock::new(Uuid::new_v4);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Version {
    id: Uuid,
    before: String,
    after: String,
    key: String,
    from: String,
    to: String,
}

fn read(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file() && meta.len() <= LIMIT);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(meta.nlink() == 1);
    }
    let mut data = String::new();
    File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut data)?;
    ensure!(data.len() <= LIMIT as usize);
    Ok(data)
}

fn digest(text: &str) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(Sha256::digest(text.as_bytes()))
}

fn valid(key: &str, value: &str) -> bool {
    matches!(
        (key, value),
        ("mode", "direct" | "global" | "rule") | ("ipv6", "true" | "false")
    )
}

// Preserve comments, line endings, and unknown settings. Reject aliases,
// quoted scalars, duplicate keys and ambiguous layouts instead of reformatting.
fn edit(text: &str, key: &str, to: &str) -> Result<(String, String)> {
    ensure!(valid(key, to));
    let mut expected: serde_yaml::Value = serde_yaml::from_str(text)?;
    let mut found = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix(key).and_then(|s| s.strip_prefix(':'))
        {
            ensure!(found.is_none());
            let value = rest.trim_start();
            let old = value.split_whitespace().next().context("missing scalar")?;
            ensure!(valid(key, old) && old != to);
            let start = offset + line.len() - value.len();
            found = Some((start, old));
        }
        offset += line.len();
    }
    let (start, old) = found.context("explicit setting required")?;
    ensure!(expected[key] == serde_yaml::from_str::<serde_yaml::Value>(old)?);
    expected[key] = serde_yaml::from_str(to)?;
    let mut candidate = text.to_owned();
    candidate.replace_range(start..start + old.len(), to);
    ensure!(
        candidate.len() <= LIMIT as usize
            && expected == serde_yaml::from_str::<serde_yaml::Value>(&candidate)?
    );
    crate::Config::Str(candidate.clone())
        .try_parse()?
        .validate()?;
    Ok((candidate, old.into()))
}

fn stage(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("parent")?)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    Ok(tmp)
}

fn process(path: &Path, request: &Value) -> Result<Value> {
    let absolute = std::path::absolute(path)?;
    let path = absolute.as_path();
    let parent = path.parent().context("parent")?;
    let name = path.file_name().and_then(|n| n.to_str()).context("name")?;
    let journal = parent.join(format!(".{name}.chimera-versions.json"));
    let text = read(path)?;
    let current = digest(&text);
    let raw = match fs::symlink_metadata(&journal) {
        Ok(_) => Some(read(&journal)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let mut history: Vec<Version> =
        serde_json::from_str(raw.as_deref().unwrap_or("[]"))?;
    ensure!(
        history.len() <= KEEP
            && history
                .iter()
                .all(|v| valid(&v.key, &v.from) && valid(&v.key, &v.to))
    );
    let action = &request["action"];
    let (key, to, restore) = match action["kind"].as_str() {
        Some("list") => {
            return Ok(
                json!({"versions":history.iter().rev().map(|v|json!({"versionId":v.id,"field":v.key,"from":v.from,"to":v.to,"restorable":v.after==current})).collect::<Vec<_>>()}),
            );
        }
        Some("persist_config") => {
            match (action["mode"].as_str(), action["ipv6"].as_bool()) {
                (Some(mode), None) => ("mode", mode, None),
                (None, Some(enabled)) => {
                    ("ipv6", if enabled { "true" } else { "false" }, None)
                }
                _ => anyhow::bail!("one setting required"),
            }
        }
        Some("restore_version") => {
            let id = action["version_id"]
                .as_str()
                .context("id")?
                .parse::<Uuid>()?;
            let v = history
                .iter()
                .find(|v| v.id == id && v.after == current)
                .context("stale version")?;
            (v.key.as_str(), v.from.as_str(), Some(v))
        }
        _ => anyhow::bail!("unsupported operation"),
    };
    let (candidate, from) = edit(&text, key, to)?;
    let after = digest(&candidate);
    if let Some(v) = restore {
        ensure!(v.before == after && v.to == from);
    }
    let preview = json!({"field":key,"from":from,"to":to,"revision":Uuid::new_v5(&NONCE,current.as_bytes()),"reloadRequired":true});
    if request["expected"].is_null() {
        return Ok(preview);
    }
    ensure!(request["expected"] == preview);
    let handle = File::open(path)?;
    // Windows mandatory exclusive locks would also block the final read
    // through a second handle. Shared locks allow reads but prevent writes.
    #[cfg(windows)]
    handle.try_lock_shared()?;
    #[cfg(not(windows))]
    handle.try_lock()?;
    let meta = handle.metadata()?;
    ensure!(!meta.permissions().readonly());
    let output = stage(path, candidate.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            meta.uid() == output.as_file().metadata()?.uid()
                && meta.mode() & 0o7022 == 0
        );
    }
    output.as_file().set_permissions(meta.permissions())?;
    output.as_file().sync_all()?;
    let id = Uuid::new_v4();
    history.push(Version {
        id,
        key: key.into(),
        from,
        to: to.into(),
        before: current,
        after,
    });
    if history.len() > KEEP {
        history.remove(0);
    }
    let log = stage(&journal, &serde_json::to_vec(&history)?)?;
    ensure!(read(path)? == text);
    if let Some(original) = raw {
        ensure!(read(&journal)? == original);
        log.persist(&journal)?;
    } else {
        log.persist_noclobber(&journal)?;
    }
    // Journal first. A failed rename leaves at most a non-restorable entry.
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    ensure!(read(path)? == text);
    output.persist(path)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    ensure!(read(path)? == candidate);
    Ok(json!({"status":"saved","versionId":id,"reloadRequired":true}))
}

pub(in crate::app::api) fn routes(global: Arc<Mutex<crate::GlobalState>>) -> Router {
    Router::new().route(
        "/__mcp/versions",
        post(move |Json(request): Json<Value>| async move {
            let file = global
                .lock()
                .await
                .config_path
                .clone()
                .ok_or(StatusCode::CONFLICT)?;
            tokio::task::spawn_blocking(move || process(Path::new(&file), &request))
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .map(Json)
                .map_err(|_| StatusCode::CONFLICT)
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const ORIGINAL: &str =
        "mode: rule  # preserve\r\nipv6: false\r\nsecret: private-test\r\n";
    #[test]
    fn reversible_delta_preserves_yaml_and_never_exports_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, ORIGINAL).unwrap();
        let mut save = json!({"action":{"kind":"persist_config","mode":"direct"}});
        save["expected"] = process(&path, &save).unwrap();
        assert_eq!(read(&path).unwrap(), ORIGINAL);
        let result = process(&path, &save).unwrap();
        assert_eq!(read(&path).unwrap(), ORIGINAL.replace("rule", "direct"));
        let log =
            read(&dir.path().join(".config.yaml.chimera-versions.json")).unwrap();
        assert!(!log.contains("private-test"));
        let list = process(&path, &json!({"action":{"kind":"list"}})).unwrap();
        assert_eq!(list["versions"][0]["restorable"], true);
        assert!(!list.to_string().contains("private-test"));
        let mut undo = json!({"action":{"kind":"restore_version","version_id":result["versionId"]}});
        undo["expected"] = process(&path, &undo).unwrap();
        process(&path, &undo).unwrap();
        assert_eq!(read(&path).unwrap(), ORIGINAL);
        assert!(process(&path, &undo).is_err());
    }

    #[test]
    fn bare_name_has_a_syncable_parent_and_restores_original() {
        let mut tmp = tempfile::Builder::new()
            .prefix(".chimera-test-")
            .tempfile_in(".")
            .unwrap();
        tmp.write_all(ORIGINAL.as_bytes()).unwrap();
        let name = Path::new(tmp.path().file_name().unwrap());
        let journal = std::path::PathBuf::from(format!(
            ".{}.chimera-versions.json",
            name.to_str().unwrap()
        ));
        let mut save = json!({"action":{"kind":"persist_config","ipv6":true}});
        save["expected"] = process(name, &save).unwrap();
        let result = process(name, &save).unwrap();
        let mut restore = json!({"action":{"kind":"restore_version","version_id":result["versionId"]}});
        restore["expected"] = process(name, &restore).unwrap();
        process(name, &restore).unwrap();
        assert_eq!(read(name).unwrap(), ORIGINAL);
        fs::remove_file(journal).unwrap();
    }

    #[test]
    fn refuses_manual_edits_ambiguous_layouts_and_unreviewed_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.yaml");
        fs::write(&path, ORIGINAL).unwrap();
        let mut save = json!({"action":{"kind":"persist_config","ipv6":true}});
        save["expected"] = process(&path, &save).unwrap();
        let changed = format!("{ORIGINAL}# changed");
        fs::write(&path, &changed).unwrap();
        assert!(process(&path, &save).is_err());
        assert_eq!(read(&path).unwrap(), changed);
        for text in [
            "mode: 'rule'",
            "mode: rule\nmode: global",
            "x:\n  mode: rule",
            "mode: &m rule\nother: *m",
        ] {
            assert!(edit(text, "mode", "direct").is_err());
        }
        assert!(edit(ORIGINAL, "secret", "direct").is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(process(&link, &save).is_err());
        }
    }
}
