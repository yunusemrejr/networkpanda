use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest
        .join("../..")
        .canonicalize()
        .unwrap_or(manifest.join("../.."));
    let c_dir = root.join("c");
    let cpp_dir = root.join("cpp");

    for f in ["np_capture.c", "np_capture.h"] {
        println!("cargo:rerun-if-changed={}", c_dir.join(f).display());
    }
    for f in ["np_ml.cpp", "np_ml.h"] {
        println!("cargo:rerun-if-changed={}", cpp_dir.join(f).display());
    }

    let avx2 = std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.contains("avx2"))
        .unwrap_or(false);

    let mut c = cc::Build::new();
    c.file(c_dir.join("np_capture.c"))
        .include(&c_dir)
        .flag("-std=c11")
        .flag_if_supported("-O3")
        .warnings(true);
    c.compile("np_capture");

    let mut cpp = cc::Build::new();
    cpp.cpp(true)
        .file(cpp_dir.join("np_ml.cpp"))
        .include(&cpp_dir)
        .flag("-std=c++17")
        .flag_if_supported("-O3")
        .flag("-pthread")
        .warnings(true);
    if avx2 {
        cpp.flag("-mavx2").flag("-mfma");
    }
    cpp.compile("np_ml");

    println!("cargo:rustc-link-lib=pthread");
}
