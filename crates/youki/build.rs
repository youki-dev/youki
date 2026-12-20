use anyhow::Result;
use vergen_gitcl::{Emitter, Gitcl, Rustc};

pub fn main() -> Result<()> {
    let mut emitter = Emitter::default();
    // Since vergen 10, a variable that cannot be generated is silently skipped
    // unless fail_on_error is set. Building without `.git` (e.g. via
    // tests/k8s/Dockerfile, as .dockerignore excludes it) would then leave
    // VERGEN_GIT_SHA unset and break `env!("VERGEN_GIT_SHA")`, so make the
    // failures visible and fall back to "unknown" for each group separately.
    emitter.fail_on_error();
    if emitter.add_instructions(&Gitcl::all_git()).is_err() {
        println!("cargo:rustc-env=VERGEN_GIT_SHA=unknown");
    }
    if emitter.add_instructions(&Rustc::all_rustc()).is_err() {
        println!("cargo:rustc-env=VERGEN_RUSTC_SEMVER=unknown");
    }
    emitter.emit()?;

    // Embed libseccomp version at build time (only when seccomp feature is enabled)
    if std::env::var("CARGO_FEATURE_SECCOMP").is_ok() {
        let version = pkg_config::probe_library("libseccomp")
            .map(|lib| lib.version)
            .unwrap_or_else(|_| "unknown".to_string());
        println!("cargo:rustc-env=LIBSECCOMP_VERSION={}", version);
    }

    Ok(())
}
