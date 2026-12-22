// icon + version info into vpn-gui.exe

#[path = "../vpn-core/src/icon.rs"]
#[allow(dead_code)]
mod icon;

fn main() {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let ico = out.join("vpn-gui.ico");
    std::fs::write(&ico, icon::ico(&[16, 20, 24, 32, 40, 48, 64, 256], icon::BLUE)).unwrap();
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let rc = out.join("vpn-gui.rc");
    let script =
        icon::resource_script(&ico.display().to_string(), "HST-vpn: Sophos Connect window", "vpn-gui.exe", &version);
    std::fs::write(&rc, script).unwrap();
    embed_resource::compile(&rc, embed_resource::NONE).manifest_optional().unwrap();
    // DLL imports (dwmapi, uxtheme, ...) only from System32, not the exe's folder
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    println!("cargo:rerun-if-changed=../vpn-core/src/icon.rs");
}
