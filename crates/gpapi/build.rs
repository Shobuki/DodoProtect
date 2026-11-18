fn main() {
  println!("cargo:rerun-if-changed=src/utils/certificate/gnutls.c");
  let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
  if target == "windows" {
    if std::env::var_os("CARGO_FEATURE_DESKTOP").is_none() {
      return;
    }
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
      // The portable Rust certificate importer is selected on Windows. The
      // GnuTLS shim is only needed by the MinGW OpenConnect build.
      return;
    }
    assert_eq!(target_env, "gnu", "Windows desktop builds require either MSVC or MinGW");
  }
  if !matches!(target.as_str(), "macos" | "linux" | "freebsd" | "openbsd" | "windows") {
    return;
  }
  let mut package = pkg_config::Config::new();
  package.atleast_version("3.6").cargo_metadata(false);
  let library = package
    .probe("gnutls")
    .expect("GnuTLS development files are required for desktop certificate import");
  let mut build = cc::Build::new();
  build.file("src/utils/certificate/gnutls.c");
  for include in library.include_paths {
    build.include(include);
  }
  build.compile("gp_certificate_import");
  // GNU linkers must see the shim before its GnuTLS dependency (--as-needed).
  package
    .cargo_metadata(true)
    .probe("gnutls")
    .expect("GnuTLS was probed above");
}
