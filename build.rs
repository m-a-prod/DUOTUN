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
        "windows" => "windows",
        _ => return,
    };
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" if os != "windows" => "arm64",
        "x86_64" => "amd64",
        "x86" if os == "windows" => "386",
        _ => return,
    };

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut go = Command::new(env::var_os("GO").unwrap_or_else(|| "go".into()));
    go.current_dir("netstack")
        .env("GOOS", os)
        .env("GOARCH", arch)
        .env("GOWORK", "off")
        .env("CGO_ENABLED", "1")
        .args(["build", "-mod=readonly", "-trimpath", "-buildvcs=false"]);
    if os == "windows" {
        // MSVC does not run the MinGW .ctors that bootstrap a Go archive.
        // Let the DLL initialize its own runtime on both x86 and x64.
        if env::var_os("CC").is_none() && env::var("HOST") != env::var("TARGET") {
            go.env(
                "CC",
                if arch == "386" {
                    "i686-w64-mingw32-gcc"
                } else {
                    "x86_64-w64-mingw32-gcc"
                },
            );
        }
        go.args([
            "-buildmode=c-shared",
            "-ldflags=-s -w -extldflags=-static-libgcc",
            "-o",
        ])
        .arg(out.join("duotun_netstack.dll"));
    } else {
        go.args(["-buildmode=c-archive", "-o"])
            .arg(out.join("libduotun_netstack.a"));
        println!("cargo:rustc-link-lib=static=duotun_netstack");
    }
    let status = go
        .arg(".")
        .status()
        .expect("DUOTUN needs Go with cgo to build gVisor");
    assert!(status.success(), "failed to build the DUOTUN gVisor bridge");
    println!("cargo:rustc-cfg=duotun_gvisor");
    // Also puts the DLL on PATH for cargo run and cargo test on Windows.
    println!("cargo:rustc-link-search=native={}", out.display());
    if os == "darwin" {
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=resolv");
    }
}
