//! Only change the current user's launch registration on explicit opt-in.
use crate::Result;

pub fn tray_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        // AppIndicator may construct successfully with no visual host.
        std::process::Command::new("/usr/bin/gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.DBus",
                "--object-path",
                "/org/freedesktop/DBus",
                "--method",
                "org.freedesktop.DBus.NameHasOwner",
                "org.kde.StatusNotifierWatcher",
            ])
            .output()
            .is_ok_and(|out| out.status.success() && out.stdout.starts_with(b"(true,"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

pub fn set(enabled: bool) -> Result<()> {
    let path = std::env::current_exe().map_err(|_| "login")?;
    let exe = path
        .to_str()
        .filter(|v| !v.chars().any(char::is_control))
        .ok_or("login")?;
    #[cfg(windows)]
    {
        let run = windows_registry::CURRENT_USER
            .create(r"Software\Microsoft\Windows\CurrentVersion\Run")
            .map_err(|_| "login")?;
        if enabled {
            run.set_string("PathChord", format!("\"{exe}\""))
        } else {
            run.remove_value("PathChord")
        }
        .map_err(|_| "login")
    }
    #[cfg(unix)]
    {
        use std::{io::Write, path::PathBuf};
        let home = PathBuf::from(std::env::var_os("HOME").ok_or("login")?);
        #[cfg(target_os = "macos")]
        let (file, content) = {
            let escaped = exe
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            (
                home.join("Library/LaunchAgents/org.pathchord.desktop.plist"),
                format!(
                    r#"<plist version="1.0"><dict><key>Label</key><string>org.pathchord.desktop</string><key>ProgramArguments</key><array><string>{escaped}</string></array><key>RunAtLoad</key><true/></dict></plist>"#
                ),
            )
        };
        #[cfg(not(target_os = "macos"))]
        let (file, content) = {
            let escaped = exe
                .replace('\\', "\\\\\\\\")
                .replace('"', "\\\"")
                .replace('$', "\\$")
                .replace('`', "\\`")
                .replace('%', "%%");
            let config = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".config"));
            (
                config.join("autostart/org.pathchord.desktop.desktop"),
                format!(
                    "[Desktop Entry]\nType=Application\nName=PathChord\nExec=\"{escaped}\"\nTerminal=false\n"
                ),
            )
        };
        if enabled {
            std::fs::create_dir_all(file.parent().ok_or("login")?).map_err(|_| "login")?;
            let mut w = atomic_write_file::AtomicWriteFile::open(file).map_err(|_| "login")?;
            w.write_all(content.as_bytes())
                .and_then(|_| w.commit())
                .map_err(|_| "login")
        } else {
            match std::fs::remove_file(file) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                _ => Err("login"),
            }
        }
    }
}
