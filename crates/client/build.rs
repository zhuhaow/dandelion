use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap();
    #[cfg(target_os = "macos")]
    generate_bindings(&os);
    #[cfg(not(target_os = "macos"))]
    assert!(
        os != "ios",
        "building for iOS requires a macOS host with Xcode"
    );
}

#[cfg(target_os = "macos")]
fn generate_bindings(os: &str) {
    use std::{path::PathBuf, process::Command};

    let sdk = match (os, env::var("CARGO_CFG_TARGET_ABI").as_deref()) {
        ("ios", Ok("sim")) => "iphonesimulator",
        // Exercise the same resolver code in macOS unit tests.
        ("macos", _) | ("ios", Ok("macabi")) => "macosx",
        ("ios", _) => "iphoneos",
        _ => return,
    };
    let output = Command::new("xcrun")
        .args(["--sdk", sdk, "--show-sdk-path"])
        .output()
        .expect("run xcrun");
    assert!(
        output.status.success(),
        "could not locate {sdk} SDK: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let root = String::from_utf8(output.stdout).unwrap();

    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    println!("cargo:rustc-link-lib=resolv");
    bindgen::Builder::default()
        .header_contents("resolver.h", "#include <resolv.h>")
        .clang_args(["-isysroot", root.trim()])
        .allowlist_function("res_9_(ninit|getservers|ndestroy)")
        .allowlist_var("MAXNS")
        .opaque_type("__res_9_state")
        .derive_default(true)
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .generate()
        .expect("generate libresolv bindings")
        .write_to_file(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("resolv.rs"))
        .unwrap();
}
