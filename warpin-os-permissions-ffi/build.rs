fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        // Avoid embedding the builder's absolute workspace path in LC_ID_DYLIB so
        // the distributed cdylib is relocatable for both dlopen and @rpath linking.
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libwarpin_os_permissions.dylib"
        );
    }
}
