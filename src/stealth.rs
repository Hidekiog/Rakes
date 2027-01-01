use std::ffi::OsString;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn stamp() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

pub fn scratch() -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new().prefix("rakes-").tempdir()?)
}

pub fn relocate(deep: bool) -> Result<()> {
    let exe = std::env::current_exe().context("não descobriu o próprio caminho")?;
    let temp = std::env::temp_dir();

    let copy = temp.join(format!("rakes-{}.exe", stamp()));
    std::fs::copy(&exe, &copy)
        .with_context(|| format!("não copiou para {}", copy.display()))?;

    let mut args: Vec<OsString> = std::env::args_os().skip(1).collect();
    args.push("--stealth-child".into());
    args.push("--stealth-origin".into());
    args.push(exe.clone().into_os_string());
    if deep {
        args.push("--stealth-deep".into());
    }

    Command::new(&copy)
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("não executou a cópia")?;

    eprintln!("[>] realocado para {}", copy.display());
    eprintln!("[>] original será apagado após a saída");
    Ok(())
}

fn sweep_temp() {
    let dir = std::env::temp_dir();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with("rakes-") {
            continue;
        }
        let path = e.path();
        let _ = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
    }
}

fn clean_prefetch(names: &[String]) {
    let dir = Path::new(r"C:\Windows\Prefetch");
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_ascii_uppercase();
        if names.iter().any(|x| n.starts_with(x.as_str())) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn clean_history(names: &[String]) {
    let Ok(appdata) = std::env::var("APPDATA") else {
        return;
    };
    let path = Path::new(&appdata)
        .join(r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };

    let total = text.lines().count();
    let kept: Vec<&str> = text
        .lines()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            !names.iter().any(|n| low.contains(&n.to_ascii_lowercase()))
        })
        .collect();

    if kept.len() != total {
        let _ = std::fs::write(&path, format!("{}\r\n", kept.join("\r\n")));
    }
}

pub fn cleanup(origin: &Path, deep: bool) -> Result<()> {
    let self_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rakes.exe"));

    let mut names = vec!["RAKES.EXE-".to_string(), "RAKES-".to_string()];
    if let Some(stem) = self_path.file_name() {
        names.push(format!("{}-", stem.to_string_lossy().to_ascii_uppercase()));
    }

    let mut script = String::from("ping -n 3 127.0.0.1 >nul & ");
    for t in [origin, self_path.as_path()] {
        script.push_str(&format!("del /f /q \"{}\" & ", t.display()));
    }
    script.push_str("exit");

    Command::new("cmd")
        .args(["/c", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .context("não agendou a remoção")?;

    sweep_temp();

    if deep {
        clean_prefetch(&names);
        clean_history(&names);
    }

    eprintln!("[>] rastro limpo");
    Ok(())
}