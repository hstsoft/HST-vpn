// icon + version info into vpn.exe

#[path = "../vpn-core/src/icon.rs"]
#[allow(dead_code)]
mod icon;

fn main() {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let ico = out.join("vpn.ico");
    std::fs::write(&ico, icon::ico(&[16, 20, 24, 32, 40, 48, 64, 256], icon::BLUE)).unwrap();
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let rc = out.join("vpn.rc");
    let script = icon::resource_script(
        &ico.display().to_string(),
        "HST-vpn: Sophos Connect from the command line",
        "vpn.exe",
        &version,
    );
    std::fs::write(&rc, script).unwrap();
    embed_resource::compile(&rc, embed_resource::NONE).manifest_optional().unwrap();
    println!("cargo:rerun-if-changed=../vpn-core/src/icon.rs");
}
