use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

pub struct Row {
    pub origin: String,
    pub username: String,
    pub blob: Vec<u8>,
    pub last_used: Option<i64>,
}

pub fn copy_login_db(dir: &Path, tmp: &Path) -> Result<PathBuf> {
    let src = dir.join("Login Data");
    let dst = tmp.join("Login Data");
    std::fs::copy(&src, &dst).with_context(|| format!("não copiou {}", src.display()))?;

    for ext in ["-wal", "-shm"] {
        let side = dir.join(format!("Login Data{ext}"));
        if side.exists() {
            let _ = std::fs::copy(&side, tmp.join(format!("Login Data{ext}")));
        }
    }
    Ok(dst)
}

pub fn rows(path: &Path) -> Result<Vec<Row>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .context("não abriu o SQLite copiado")?;

    let mut stmt = conn
        .prepare("SELECT origin_url, username_value, password_value, date_last_used FROM logins")
        .context("consulta falhou (schema inesperado)")?;

    let iter = stmt.query_map([], |r| {
        Ok(Row {
            origin: r.get::<_, String>(0)?,
            username: r.get::<_, String>(1).unwrap_or_default(),
            blob: r.get::<_, Vec<u8>>(2).unwrap_or_default(),
            last_used: r.get::<_, i64>(3).ok(),
        })
    })?;

    Ok(iter.flatten().collect())
}