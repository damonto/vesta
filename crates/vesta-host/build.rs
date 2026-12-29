fn main() {
    if std::env::var_os("CARGO_FEATURE_VENDORED_OPENSSL").is_some()
        && std::env::var_os("CARGO_CFG_WINDOWS").is_some()
    {
        // OpenSSL uses BCryptGenRandom. MinGW resolves import libraries in
        // order, so pass bcrypt after the archive containing the reference.
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            println!("cargo::rustc-link-arg=-lbcrypt");
        } else {
            println!("cargo::rustc-link-arg=bcrypt.lib");
        }
    }
    println!("cargo::rerun-if-changed=build.rs");
}
