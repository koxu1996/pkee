//! Changing an entry and writing the database back.
//!
//! The edit keeps the entry's previous state in its history (as KeePassXC does). Saving
//! is careful because keepass-rs writes the whole file anew: the database as read from
//! disk must survive a save and re-read unchanged before anything is written (so a
//! database using something keepass-rs can't carry is refused, not damaged), the edited
//! one must read back exactly as it was saved, the previous file is kept next to it as
//! `<db>.pkee-bak`, and the new one replaces it atomically.

use crate::db::{database_key, open_bytes};
use crate::keyfile::KeyFile;
use anyhow::{Context, Result, anyhow, bail};
use keepass::Database;
use keepass::db::EntryId;
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The fields an edit may set; `None` leaves a field as it is.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Changes {
    pub title: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.username.is_none()
            && self.url.is_none()
            && self.notes.is_none()
            && self.password.is_none()
    }
}

/// Apply `changes` to one entry, recording its previous state in the entry's history.
pub fn apply(db: &mut Database, id: EntryId, changes: &Changes) -> Result<()> {
    let mut entry = db.entry_mut(id).ok_or_else(|| anyhow!("no such entry"))?;
    entry.edit_tracking(|e| {
        if let Some(v) = &changes.title {
            e.set_unprotected("Title", v.as_str());
        }
        if let Some(v) = &changes.username {
            e.set_unprotected("UserName", v.as_str());
        }
        if let Some(v) = &changes.url {
            e.set_unprotected("URL", v.as_str());
        }
        if let Some(v) = &changes.notes {
            e.set_unprotected("Notes", v.as_str());
        }
        if let Some(v) = &changes.password {
            e.set_protected("Password", v.as_str());
        }
    });
    Ok(())
}

/// Serialize `db` and check that it reads back as the same database.
fn serialize_checked(db: &Database, key: &KeyFile) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    db.save(&mut out, database_key(key)).context("serializing the database")?;
    let back = open_bytes(&out, key).context("re-reading the serialized database")?;
    if &back != db {
        bail!("the database does not read back as written; not saving");
    }
    Ok(out)
}

/// Where the previous version is kept.
pub fn backup_path(db_path: &Path) -> PathBuf {
    let mut name = db_path.file_name().unwrap_or_default().to_os_string();
    name.push(".pkee-bak");
    db_path.with_file_name(name)
}

/// Write `edited` over `db_path`, which must still hold `original`'s file (`original_bytes`).
pub fn save(db_path: &Path, original_bytes: &[u8], edited: &Database, key: &KeyFile) -> Result<()> {
    // keepass-rs rewrites the whole file: refuse if the database as it is on disk
    // doesn't survive a round trip (something it can't represent would be lost).
    let original = open_bytes(original_bytes, key).context("reading the database")?;
    serialize_checked(&original, key)
        .context("pkee can't rewrite this database without changing it; edit it in KeePassXC")?;
    let bytes = serialize_checked(edited, key)?;

    if std::fs::read(db_path).with_context(|| format!("reading {}", db_path.display()))? != original_bytes {
        bail!("{} changed on disk meanwhile; try again", db_path.display());
    }
    let backup = backup_path(db_path);
    std::fs::write(&backup, original_bytes).with_context(|| format!("writing {}", backup.display()))?;

    let dir = db_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.pkee-tmp",
        db_path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
    ));
    {
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, db_path).with_context(|| format!("replacing {}", db_path.display()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entries::list_with_ids;

    fn sample() -> Database {
        let mut db = Database::new();
        let mut root = db.root_mut();
        root.add_entry().edit(|e| {
            e.set_unprotected("Title", "FlokiNET account");
            e.set_unprotected("UserName", "old@example.org");
            e.set_protected("Password", "pw");
            e.set_unprotected("URL", "https://flokinet.is");
        });
        let mut g = root.add_group();
        g.name = "Work".into();
        g.add_entry().edit(|e| e.set_unprotected("Title", "other"));
        db
    }

    fn id_of(db: &Database, title: &str) -> EntryId {
        list_with_ids(db).into_iter().find(|(m, _)| m.title == title).unwrap().1
    }

    #[test]
    fn edit_changes_fields_and_keeps_history() {
        let mut db = sample();
        let id = id_of(&db, "FlokiNET account");
        let changes = Changes { username: Some("new@example.org".into()), ..Default::default() };
        apply(&mut db, id, &changes).unwrap();
        let e = db.entry(id).unwrap();
        assert_eq!(e.get_username(), Some("new@example.org"));
        assert_eq!(e.get_password(), Some("pw"));
        let history = e.history.as_ref().unwrap();
        assert_eq!(history.get_entries().len(), 1);
        assert_eq!(history.get_entries()[0].get_username(), Some("old@example.org"));
    }

    #[test]
    fn save_round_trips_and_keeps_a_backup() {
        let key = KeyFile::generate().unwrap();
        let dir = std::env::temp_dir().join(format!("pkee-edit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.kdbx");
        let mut first = Vec::new();
        sample().save(&mut first, database_key(&key)).unwrap();
        std::fs::write(&path, &first).unwrap();

        let mut db = open_bytes(&first, &key).unwrap();
        let id = id_of(&db, "FlokiNET account");
        let changes = Changes {
            username: Some("new@example.org".into()),
            password: Some(Zeroizing::new("new pw".into())),
            ..Default::default()
        };
        apply(&mut db, id, &changes).unwrap();
        save(&path, &first, &db, &key).unwrap();

        let back = crate::db::open(&path, &key).unwrap();
        assert_eq!(back, db);
        let e = back.entry(id).unwrap();
        assert_eq!(e.get_username(), Some("new@example.org"));
        assert_eq!(e.get_password(), Some("new pw"));
        assert_eq!(std::fs::read(backup_path(&path)).unwrap(), first);

        // A file that changed meanwhile is not overwritten.
        let err = save(&path, &first, &db, &key).unwrap_err();
        assert!(format!("{err:#}").contains("changed on disk"), "{err:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
