//! Controller-owned workspace access anchored to directory descriptors.
use crate::{Error, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
pub(crate) struct SessionFiles {
    root: PathBuf,
}
fn descriptor(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
fn directory(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Invalid)
}
fn child(parent: &File, name: &str, create: bool) -> Result<File> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(Error::Invalid);
    }
    let path = descriptor(parent).join(name);
    if create {
        match std::fs::create_dir(&path) {
            Ok(()) => {
                std::os::unix::fs::chown(&path, None, Some(1000))
                    .map_err(|_| Error::Unavailable)?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o2775))
                    .map_err(|_| Error::Unavailable)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    directory(&path)
}
/// Open a regular file inside a session directory without following symlinks.
pub(crate) fn regular(parent: &File, name: &str) -> Result<File> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || name.contains(['/', '\\', '\0'])
    {
        return Err(Error::Invalid);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(descriptor(parent).join(name))
        .map_err(|_| Error::Missing)?;
    if !file.metadata().map_err(|_| Error::Unavailable)?.is_file() {
        return Err(Error::Invalid);
    }
    Ok(file)
}
pub(crate) fn slug(value: &str, fallback: &str) -> String {
    let cleaned = value
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " _-".contains(*c))
        .collect::<String>()
        .trim()
        .replace(' ', "-");
    let mut out = cleaned;
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_matches(['-', '.']);
    if out.is_empty() {
        fallback.into()
    } else {
        out.chars().take(80).collect()
    }
}
pub(crate) fn owner_slug(alias: &str) -> String {
    format!(
        "{}-{}",
        slug(alias.split('@').next().unwrap_or(""), "user")
            .chars()
            .take(40)
            .collect::<String>(),
        crate::safe::hex_prefix(Sha256::digest(alias.as_bytes()), 8)
    )
}
pub(crate) fn valid_session(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'_' | b'-'))
        && slug(id, "session") == id
}
impl SessionFiles {
    pub(crate) fn open(root: PathBuf) -> Result<Self> {
        directory(&root)?;
        Ok(Self { root })
    }
    fn users(&self, create: bool) -> Result<File> {
        let root = directory(&self.root)?;
        child(&child(&root, "discord", create)?, "u", create)
    }
    pub(crate) fn session(&self, owner: &str, id: &str, create: bool) -> Result<File> {
        if !valid_session(id) {
            return Err(Error::Invalid);
        };
        child(
            &child(&self.users(create)?, &owner_slug(owner), create)?,
            id,
            create,
        )
    }
    pub(crate) fn legacy_owner(&self, id: &str) -> Result<Option<String>> {
        if !valid_session(id) {
            return Err(Error::Invalid);
        }
        let users = match self.users(false) {
            Ok(v) => v,
            Err(_) => {
                if !self.root.join("discord/u").exists() {
                    return Ok(None);
                }
                return Err(Error::Unavailable);
            }
        };
        let mut owner = None;
        for entry in std::fs::read_dir(descriptor(&users)).map_err(|_| Error::Unavailable)? {
            let entry = entry.map_err(|_| Error::Unavailable)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| Error::Unavailable)?;
            let dir = child(&users, &name, false)?;
            if std::fs::symlink_metadata(descriptor(&dir).join(id)).is_ok() {
                child(&dir, id, false)?;
                if owner.is_some() {
                    return Err(Error::Conflict);
                }
                owner = Some(name);
            }
        }
        Ok(owner)
    }
    pub(crate) fn path(&self, owner: &str, id: &str, name: &str) -> PathBuf {
        self.root
            .join("discord/u")
            .join(owner_slug(owner))
            .join(id)
            .join(name)
    }
    fn used(dir: &File, depth: usize, budget: &mut usize) -> Result<u64> {
        if depth > 32 {
            return Err(Error::Invalid);
        }
        let mut used = 0u64;
        for entry in std::fs::read_dir(descriptor(dir)).map_err(|_| Error::Unavailable)? {
            if *budget == 0 {
                return Err(Error::Unavailable);
            }
            *budget -= 1;
            let entry = entry.map_err(|_| Error::Unavailable)?;
            let meta = entry.file_type().map_err(|_| Error::Unavailable)?;
            if meta.is_symlink() {
                return Err(Error::Invalid);
            }
            if meta.is_dir() {
                let sub = child(
                    dir,
                    &entry
                        .file_name()
                        .into_string()
                        .map_err(|_| Error::Invalid)?,
                    false,
                )?;
                used = used
                    .checked_add(Self::used(&sub, depth + 1, budget)?)
                    .ok_or(Error::Invalid)?;
            } else if meta.is_file() {
                used = used
                    .checked_add(entry.metadata().map_err(|_| Error::Unavailable)?.len())
                    .ok_or(Error::Invalid)?;
            } else {
                return Err(Error::Invalid);
            }
        }
        Ok(used)
    }
    pub(crate) fn room(&self, dir: &File, need: u64) -> Result<()> {
        let used = Self::used(dir, 0, &mut 10000)?;
        if used.saturating_add(need) > 2 * 1024 * 1024 * 1024
            || fs2::available_space(&self.root)
                .map_err(|_| Error::Unavailable)?
                .saturating_sub(need)
                < 512 * 1024 * 1024
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub(crate) fn write(&self, dir: &File, name: &str, bytes: &[u8]) -> Result<()> {
        if name.is_empty() || name.contains(['/', '\\', '\0']) || name == "." || name == ".." {
            return Err(Error::Invalid);
        }
        self.room(dir, bytes.len() as u64)?;
        let temp = descriptor(dir).join(format!(".publish-{}", uuid::Uuid::new_v4()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temp)
                .map_err(|_| Error::Unavailable)?;
            file.write_all(bytes)
                .and_then(|_| file.sync_all())
                .map_err(|_| Error::Unavailable)?;
            std::fs::rename(&temp, descriptor(dir).join(name)).map_err(|_| Error::Unavailable)
        })();
        let _ = std::fs::remove_file(temp);
        result
    }
    pub(crate) fn publish(&self, root: &File, payload: &Value) -> Result<u64> {
        let files = payload["files"].as_array().ok_or(Error::Invalid)?;
        if files.len() > 128 {
            return Err(Error::Invalid);
        }
        let mut total = 0u64;
        let mut decoded = Vec::new();
        let mut names = std::collections::HashSet::new();
        for item in files {
            let name = item["name"].as_str().ok_or(Error::Invalid)?;
            if name.is_empty()
                || name.len() > 512
                || name.contains(['\\', '\0'])
                || name
                    .split('/')
                    .any(|v| v.is_empty() || v == "." || v == "..")
                || !names.insert(name)
            {
                return Err(Error::Invalid);
            }
            let bytes = STANDARD
                .decode(item["data"].as_str().ok_or(Error::Invalid)?)
                .map_err(|_| Error::Invalid)?;
            total += bytes.len() as u64;
            if total > 32 * 1024 * 1024 {
                return Err(Error::Invalid);
            }
            decoded.push((name, bytes));
        }
        self.room(root, total)?;
        for (name, bytes) in decoded {
            let mut dir = root.try_clone().map_err(|_| Error::Unavailable)?;
            let parts = name.split('/').collect::<Vec<_>>();
            for part in &parts[..parts.len() - 1] {
                dir = child(&dir, part, true)?;
            }
            self.write(&dir, parts[parts.len() - 1], &bytes)?;
        }
        Ok(payload["skipped"].as_u64().unwrap_or(0))
    }
    pub(crate) fn remove(&self, root: &File, name: &str) -> Result<()> {
        if name.contains(['/', '\\', '\0']) || !name.starts_with("asset-") {
            return Err(Error::Invalid);
        }
        match std::fs::remove_file(descriptor(root).join(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(Error::Unavailable),
        }
    }
}

pub(crate) struct Upload {
    pub(crate) file: Option<File>,
    dir: File,
    temp: PathBuf,
}
impl SessionFiles {
    pub(crate) fn begin_upload(&self, dir: File) -> Result<Upload> {
        self.room(&dir, 0)?;
        let temp = descriptor(&dir).join(format!(".upload-{}", uuid::Uuid::new_v4()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o640)
            .open(&temp)
            .map_err(|_| Error::Unavailable)?;
        Ok(Upload {
            file: Some(file),
            dir,
            temp,
        })
    }
    pub(crate) fn upload_room(&self, upload: &Upload) -> Result<()> {
        self.room(&upload.dir, 0)
    }
    pub(crate) fn promote(&self, upload: &Upload, name: &str) -> Result<()> {
        if name.contains(['/', '\\', '\0']) {
            return Err(Error::Invalid);
        }
        self.upload_room(upload)?;
        std::fs::rename(&upload.temp, descriptor(&upload.dir).join(name))
            .map_err(|_| Error::Unavailable)?;
        upload.dir.sync_all().map_err(|_| Error::Unavailable)
    }
}
impl Upload {
    /// The bytes written so far, for inspection before the upload is promoted.
    pub(crate) fn reopen(&self) -> Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.temp)
            .map_err(|_| Error::Unavailable)
    }
}
impl Drop for Upload {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn publication_rejects_traversal_and_symlinks_before_escape() {
        let root = std::env::temp_dir().join(format!("ds-files-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let files = SessionFiles::open(root.clone()).unwrap();
        let dir = directory(&root).unwrap();
        for name in [
            "../outside",
            "/absolute",
            "a/../outside",
            "a//b",
            "a\\b",
            ".",
            "",
        ] {
            assert!(files.publish(&dir,&json!({"files":[{"name":"first.txt","data":"b2s="},{"name":name,"data":"b2s="}]})).is_err());
            assert!(!root.join("first.txt").exists());
        }
        let outside = std::env::temp_dir().join(format!("ds-outside-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("redirect")).unwrap();
        assert!(
            files
                .publish(
                    &dir,
                    &json!({"files":[{"name":"redirect/proof.txt","data":"b2s="}]})
                )
                .is_err()
        );
        assert!(!outside.join("proof.txt").exists());
        std::fs::remove_file(root.join("redirect")).unwrap();
        files
            .publish(
                &dir,
                &json!({"files":[{"name":"proof.txt","data":"b2s="}],"skipped":0}),
            )
            .unwrap();
        assert_eq!(std::fs::read(root.join("proof.txt")).unwrap(), b"ok");
        drop(dir);
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir(outside).unwrap();
    }
}
