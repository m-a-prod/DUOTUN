use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(duotun_gvisor)");
    println!("cargo:rerun-if-changed=netstack");
    for key in ["CC", "CGO_CFLAGS", "MACOSX_DEPLOYMENT_TARGET", "GO"] {
        println!("cargo:rerun-if-env-changed={key}");
    }
    let os = match env::var("CARGO_CFG_TARGET_OS").unwrap().as_str() {
        "macos" => "darwin",
        "linux" => "linux",
        _ => return,
    };
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => return,
    };

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let status = Command::new(env::var_os("GO").unwrap_or_else(|| "go".into()))
        .current_dir("netstack")
        .env("GOOS", os)
        .env("GOARCH", arch)
        .env("GOWORK", "off")
        .env("CGO_ENABLED", "1")
        .args([
            "build",
            "-mod=readonly",
            "-trimpath",
            "-buildvcs=false",
            "-buildmode=c-archive",
            "-o",
        ])
        .arg(out.join("libduotun_netstack.a"))
        .arg(".")
        .status()
        .expect("DUOTUN needs Go with cgo to build gVisor");
    assert!(status.success(), "failed to build the DUOTUN gVisor bridge");
    println!("cargo:rustc-cfg=duotun_gvisor");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=duotun_netstack");
    if os == "darwin" {
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=resolv");
    }
}
