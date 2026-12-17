use std::{env, fs, io, path::Path};

fn main() -> io::Result<()> {
    // tauri-build 2.6 assumes OUT_DIR is <profile>/build/<package-hash>/out.
    // Cargo 1.100 also uses <profile>/build/<package>/<hash>/out.
    let out = env::var_os("OUT_DIR").expect("Cargo OUT_DIR");
    let staging = Path::new(&out)
        .ancestors()
        .nth(3)
        .expect("Cargo build directory");
    let split = staging.ends_with("build");
    let windows = env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let gnu = windows && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu");
    if split && gnu {
        // The upstream loader search expects this directory to exist.
        fs::create_dir_all(staging.join("build"))?;
    }
    tauri_build::build();
    if !split {
        return Ok(());
    }
    let profile = staging.parent().expect("Cargo profile directory");
    for role in ["ctl", "ingressd"] {
        let ext = if windows { ".exe" } else { "" };
        let name = format!("pathchord-desktop-{role}{ext}");
        fs::copy(staging.join(&name), profile.join(&name))?;
    }
    if gnu {
        let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("x86_64") => "x64",
            Ok("x86") => "x86",
            Ok("aarch64") => "arm64",
            _ => return Err(io::Error::other("unsupported WebView2 architecture")),
        };
        copy_loader(staging, profile, arch)?;
    }
    Ok(())
}

fn copy_loader(build: &Path, profile: &Path, arch: &str) -> io::Result<()> {
    const NAME: &str = "WebView2Loader.dll";
    let mut loader = None;
    for entry in fs::read_dir(build.join("webview2-com-sys"))? {
        let source = entry?.path().join("out").join(arch).join(NAME);
        if source.is_file() {
            let bytes = fs::read(&source)?;
            if loader.as_ref().is_some_and(|prior| prior != &bytes) {
                return Err(io::Error::other(
                    "conflicting WebView2 loaders in build cache",
                ));
            }
            println!("cargo:rerun-if-changed={}", source.display());
            loader = Some(bytes);
        }
    }
    let bytes = loader.ok_or_else(|| io::Error::other("missing WebView2 loader"))?;
    fs::write(profile.join(NAME), bytes)
}
