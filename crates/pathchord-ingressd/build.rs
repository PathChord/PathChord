fn main() {
    // The main thread polls the Ingress startup future. The default 1 MiB
    // Windows stack overflows on debug builds with an Egress profile.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let reserve = match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => "/STACK:8388608",
            Ok("gnu") => "-Wl,--stack,8388608",
            _ => return,
        };
        println!("cargo::rustc-link-arg-bin=pathchord-ingressd={reserve}");
    }
}
