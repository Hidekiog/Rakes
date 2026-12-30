use std::path::{Path, PathBuf};

use anyhow::Result;
use windows::core::GUID;

pub struct Profile {
    pub browser: &'static str,
    pub clsid: Option<GUID>,
    pub user_data: PathBuf,
    pub dir: PathBuf,
}

const VENDORS: &[(&str, &str, Option<&str>)] = &[
    ("Chrome", r"Google\Chrome\User Data", Some("708860E0-F641-4611-8895-7D867DD3675B")),
    ("Edge", r"Microsoft\Edge\User Data", Some("1FCBE96C-1697-43AF-9140-28908E11A1D7")),
    ("Brave", r"BraveSoftware\Brave-Browser\User Data", Some("576B31AF-6369-4E1B-855B-3B1E7C3C9C8B")),
    ("Vivaldi", r"Vivaldi\User Data", None),
    ("Chromium", r"Chromium\User Data", None),
    ("Opera", r"Opera Software\Opera Stable", None),
];

fn guid(raw: &str) -> Option<GUID> {
    let hex: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    Some(GUID::from_u128(u128::from_str_radix(&hex, 16).ok()?))
}

fn profiles_in(browser: &'static str, clsid: Option<GUID>, user_data: PathBuf) -> Vec<Profile> {
    let mut out = Vec::new();
    let mut candidates = vec![user_data.clone()];

    if let Ok(rd) = std::fs::read_dir(&user_data) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                candidates.push(p);
            }
        }
    }

    for dir in candidates {
        if dir.join("Login Data").exists() || dir.join("Network").join("Cookies").exists() {
            out.push(Profile {
                browser,
                clsid,
                user_data: user_data.clone(),
                dir,
            });
        }
    }
    out
}

pub fn discover() -> Result<Vec<Profile>> {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let roaming = std::env::var("APPDATA").unwrap_or_default();
    let mut out = Vec::new();

    for (browser, rel, clsid) in VENDORS {
        let base: &str = if *browser == "Opera" { &roaming } else { &local };
        if base.is_empty() {
            continue;
        }
        let user_data = Path::new(base).join(rel);
        if !user_data.exists() {
            continue;
        }
        out.extend(profiles_in(browser, clsid.and_then(guid), user_data));
    }
    Ok(out)
}

pub fn from_user_data(dir: PathBuf) -> Vec<Profile> {
    profiles_in("manual", None, dir)
}