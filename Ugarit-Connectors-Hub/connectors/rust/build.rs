fn main() {
    println!("cargo:rerun-if-env-changed=UGARIT_CLIENT_LIB_DIR");
    if let Ok(directory) = std::env::var("UGARIT_CLIENT_LIB_DIR") {
        println!("cargo:rustc-link-search=native={directory}");
    }
    println!("cargo:rustc-link-lib=dylib=ugarit_client");
}
