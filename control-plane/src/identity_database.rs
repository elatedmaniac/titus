//! Read-only access to the existing identity database; replacement requires restart.
use crate::{Error, Result};
use rusqlite::{Connection, OpenFlags};
use std::{
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

pub(crate) struct IdentityDatabase {
    path: PathBuf,
    connection: Mutex<Connection>,
    identity: (u64, u64),
}
impl IdentityDatabase {
    pub(crate) fn open(path: PathBuf) -> Result<Self> {
        Self::connect(path, false)
    }
    pub(crate) fn writer(path: PathBuf) -> Result<Self> {
        Self::connect(path, true)
    }
    fn connect(path: PathBuf, writable: bool) -> Result<Self> {
        let metadata = std::fs::symlink_metadata(&path).map_err(|_| Error::Unavailable)?;
        if !metadata.is_file() {
            return Err(Error::Unavailable);
        }
        let connection = Connection::open_with_flags(
            &path,
            (if writable {
                OpenFlags::SQLITE_OPEN_READ_WRITE
            } else {
                OpenFlags::SQLITE_OPEN_READ_ONLY
            }) | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let opened = std::fs::symlink_metadata(&path).map_err(|_| Error::Unavailable)?;
        if !opened.is_file() || (metadata.dev(), metadata.ino()) != (opened.dev(), opened.ino()) {
            return Err(Error::Unavailable);
        }
        connection.busy_timeout(std::time::Duration::from_secs(2))?;
        if writable {
            connection.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")?;
        }
        Ok(Self {
            path,
            connection: Mutex::new(connection),
            identity: (metadata.dev(), metadata.ino()),
        })
    }
    pub(crate) fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        let connection = self.connection.lock().map_err(|_| Error::Unavailable)?;
        let metadata = std::fs::symlink_metadata(&self.path).map_err(|_| Error::Unavailable)?;
        if !metadata.is_file() || (metadata.dev(), metadata.ino()) != self.identity {
            return Err(Error::Unavailable);
        }
        Ok(connection)
    }
}
