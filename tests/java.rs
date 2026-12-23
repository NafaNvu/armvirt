//! Compiles the thin Java client and runs it against the real `armbox` binary (desktop JVM; NOT Android).
use std::path::PathBuf;
use std::process::Command;

#[test]
fn java_client_against_real_binary() {
    let javac = ["/usr/bin/javac", "/usr/local/bin/javac"].iter().find(|p| std::path::Path::new(p).exists());
    let java = ["/usr/bin/java", "/usr/local/bin/java"].iter().find(|p| std::path::Path::new(p).exists());
    let (Some(javac), Some(java)) = (javac, java) else {
        eprintln!("SKIPPED: no JDK installed");
        return;
    };
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("java");
    let out = std::env::temp_dir().join(format!("armbox-java-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let c = Command::new(javac).arg("-d").arg(&out).arg(src.join("org/armbox/ArmBoxClient.java")).arg(src.join("ArmBoxClientCheck.java")).output().unwrap();
    assert!(c.status.success(), "javac: {}", String::from_utf8_lossy(&c.stderr));
    let home = out.join("home");
    let r = Command::new(java).arg("-cp").arg(&out).arg("ArmBoxClientCheck").arg(env!("CARGO_BIN_EXE_armbox")).arg(&home).output().unwrap();
    assert!(r.status.success(), "java: {}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr));
    assert!(String::from_utf8_lossy(&r.stdout).contains("java client OK"));
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn rfb_client_against_a_mock_vnc_server() {
    let javac = ["/usr/bin/javac", "/usr/local/bin/javac"].iter().find(|p| std::path::Path::new(p).exists());
    let java = ["/usr/bin/java", "/usr/local/bin/java"].iter().find(|p| std::path::Path::new(p).exists());
    let (Some(javac), Some(java)) = (javac, java) else {
        eprintln!("SKIPPED: no JDK installed");
        return;
    };
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("java");
    let out = std::env::temp_dir().join(format!("armbox-rfb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    let c = Command::new(javac).arg("-d").arg(&out).arg(src.join("org/armbox/RfbClient.java")).arg(src.join("RfbCheck.java")).output().unwrap();
    assert!(c.status.success(), "javac: {}", String::from_utf8_lossy(&c.stderr));
    let r = Command::new(java).arg("-cp").arg(&out).arg("RfbCheck").output().unwrap();
    assert!(r.status.success(), "java: {}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr));
    assert!(String::from_utf8_lossy(&r.stdout).contains("rfb client OK"));
    let _ = std::fs::remove_dir_all(&out);
}
