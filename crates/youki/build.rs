use anyhow::Result;
use vergen_gitcl::{Emitter, Gitcl, Rustc};

pub fn main() -> Result<()> {
    // Variables that cannot be generated (e.g. when building without `.git`) are
    // left unset, so read them with `option_env!`.
    Emitter::default()
        .add_instructions(&Gitcl::all_git())?
        .add_instructions(&Rustc::all_rustc())?
        .emit()?;

    // Embed libseccomp version at build time (only when seccomp feature is enabled)
    if std::env::var("CARGO_FEATURE_SECCOMP").is_ok() {
        let version = pkg_config::probe_library("libseccomp")
            .map(|lib| lib.version)
            .unwrap_or_else(|_| "unknown".to_string());
        println!("cargo:rustc-env=LIBSECCOMP_VERSION={}", version);
    }

    Ok(())
}
