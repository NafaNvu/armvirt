fn main() {
    // Android apps cannot write to /data/local/tmp (Rust's temp_dir fallback there). Without TMPDIR, use the store.
    let unset = |k: &str| std::env::var_os(k).is_none_or(|v| v.is_empty());
    if !unset("ANDROID_ROOT") && unset("TMPDIR") {
        if let Some(h) = std::env::var_os("ARMBOX_HOME").filter(|v| !v.is_empty()) {
            let t = std::path::PathBuf::from(h).join("tmp");
            if std::fs::create_dir_all(&t).is_ok() {
                std::env::set_var("TMPDIR", &t);
            }
        }
    }
    std::process::exit(armbox::cli::run(std::env::args().collect()));
}
