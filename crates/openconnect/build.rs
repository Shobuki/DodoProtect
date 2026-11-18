use std::{
  env,
  io::Write,
  path::PathBuf,
  process::{Command, Stdio},
};

fn apply_openconnect_patch(source: &PathBuf, patch: &PathBuf) {
  let patch_contents = std::fs::read(patch).expect("Failed to read the Windows OpenConnect patch");
  let mut child = Command::new("patch")
    .args(["--batch", "-p1"])
    .current_dir(source)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("MSYS2 patch is required to prepare OpenConnect for Windows");
  child
    .stdin
    .take()
    .expect("Could not open patch input")
    .write_all(&patch_contents)
    .expect("Could not pass the Windows OpenConnect patch to MSYS2");
  let output = child.wait_with_output().expect("Could not wait for MSYS2 patch");
  assert!(
    output.status.success(),
    "Failed to apply the Windows OpenConnect patch: {}{}",
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );
}

fn build_libxml2(deps_dir: &PathBuf, out_dir: &PathBuf) -> PathBuf {
  let libxml2_dir = deps_dir.join("libxml2");
  let install_dir = out_dir.join("libxml2_install");

  // The temporary location where we will build
  let build_src = out_dir.join("libxml2_build");

  // Track changes so cargo rebuilds if submodule changes
  println!("cargo:rerun-if-changed={}", libxml2_dir.display());

  // Prepare the build directory
  // If the directory exists from a previous run, remove it to ensure a clean slate
  if build_src.exists() {
    std::fs::remove_dir_all(&build_src).unwrap();
  }
  if install_dir.exists() {
    std::fs::remove_dir_all(&install_dir).unwrap();
  }
  std::fs::create_dir_all(&install_dir).unwrap();
  std::fs::create_dir_all(&build_src).unwrap();

  // Copy the source code to OUT_DIR
  // We use fs_extra options to copy contents recursively
  let mut options = fs_extra::dir::CopyOptions::new();
  options.overwrite = true;
  options.content_only = true; // Copy content of src into dest, not src folder itself

  fs_extra::dir::copy(&libxml2_dir, &build_src, &options).expect("Failed to copy C source code to OUT_DIR");

  // Build the libxml2 library using autotools
  let dst = {
    let mut config = autotools::Config::new(&build_src);
    config
      .out_dir(&install_dir)
      .reconf("-ivf")
      .enable_static()
      .disable_shared()
      // Disable optional features that complicate static builds
      .with("python", Some("no"))
      .with("icu", Some("no"))
      .with("http", Some("no"))
      .with("ftp", Some("no"))
      .with("catalog", Some("no"))
      .with("docbook", Some("no"))
      .with("legacy", Some("no"))
      .with("threads", Some("no"))
      .with("zlib", Some("no"))
      .with("lzma", Some("no"))
      // Ensure position-independent code (safe for static linking)
      .cflag("-fPIC");
    config.build()
  };

  let lib_dir = dst.join("lib");
  let include_dir = dst.join("include/libxml2");

  // Tell rustc where to find the static library
  println!("cargo:rustc-link-search=native={}", lib_dir.display());

  // Static linking of libxml2
  println!("cargo:rustc-link-lib=static=xml2");

  // Export include path for downstream use (bindgen / cc)
  println!("cargo:include={}", include_dir.display());

  dst
}

fn normalize_crlf_for_autotools(path: &PathBuf) -> std::io::Result<()> {
  for entry in std::fs::read_dir(path)? {
    let entry = entry?;
    let path = entry.path();
    let file_type = entry.file_type()?;
    if file_type.is_dir() {
      normalize_crlf_for_autotools(&path)?;
    } else if file_type.is_file() {
      let bytes = std::fs::read(&path)?;
      // Preserve binaries while making Windows checkouts with core.autocrlf
      // safe for the upstream Autotools regeneration step.
      if bytes.contains(&0) || !bytes.windows(2).any(|pair| pair == b"\r\n") {
        continue;
      }

      let mut normalized = Vec::with_capacity(bytes.len());
      let mut index = 0;
      while index < bytes.len() {
        if bytes[index] == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
          normalized.push(b'\n');
          index += 2;
        } else {
          normalized.push(bytes[index]);
          index += 1;
        }
      }
      std::fs::write(path, normalized)?;
    }
  }
  Ok(())
}

fn build_openconnect(deps_dir: &PathBuf, out_dir: &PathBuf) -> PathBuf {
  let openconnect_dir = deps_dir.join("openconnect");
  let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
  let windows_patch = manifest_dir.join("patches/windows-script-spawn.patch");
  let windows_vpnc_script = manifest_dir.join("assets/vpnc-script-win.js");
  let install_dir = out_dir.join("openconnect_install");

  // The temporary location where we will build
  let build_src = out_dir.join("openconnect_build");

  // Track changes so cargo rebuilds if submodule changes
  println!("cargo:rerun-if-changed={}", openconnect_dir.display());
  println!("cargo:rerun-if-changed={}", windows_patch.display());
  println!("cargo:rerun-if-changed={}", windows_vpnc_script.display());

  // Prepare the build directory
  // If the directory exists from a previous run, remove it to ensure a clean slate
  if build_src.exists() {
    std::fs::remove_dir_all(&build_src).unwrap();
  }
  if install_dir.exists() {
    std::fs::remove_dir_all(&install_dir).unwrap();
  }
  std::fs::create_dir_all(&install_dir).unwrap();
  std::fs::create_dir_all(&build_src).unwrap();

  // Copy the source code to OUT_DIR
  // We use fs_extra options to copy contents recursively
  let mut options = fs_extra::dir::CopyOptions::new();
  options.overwrite = true;
  options.content_only = true; // Copy content of src into dest, not src folder itself

  fs_extra::dir::copy(&openconnect_dir, &build_src, &options).expect("Failed to copy C source code to OUT_DIR");

  if target_os() == "windows" {
    normalize_crlf_for_autotools(&build_src).expect("Failed to normalize OpenConnect source line endings");

    apply_openconnect_patch(&build_src, &windows_patch);
    std::fs::copy(&windows_vpnc_script, build_src.join("vpnc-script-win.js"))
      .expect("Failed to copy the pinned Windows VPN network script");

    // Current MSYS2 UCRT64 headers expose the secure CRT declarations from
    // stdlib.h and no longer ship MinGW's historical sec_api/stdlib_s.h.
    let compat = build_src.join("compat.c");
    let source = std::fs::read_to_string(&compat).expect("Failed to read OpenConnect Windows compatibility source");
    let source = source.replace(
      "#include <sec_api/stdlib_s.h> /* errno_t, size_t */",
      "#include <stdlib.h>",
    );
    std::fs::write(compat, source).expect("Failed to adapt OpenConnect secure CRT include for UCRT64");
  }

  // Build the OpenConnect library using autotools. Keep the upstream LGPL
  // library dynamically linked on macOS so it remains replaceable in the app
  // bundle. Other platforms retain the existing static-link behavior.
  let mut config = autotools::Config::new(&build_src);
  config
    .out_dir(&install_dir)
    .reconf("-ivf")
    .disable("nls", None) // disable translations to save space
    .disable("docs", None)
    .disable("dsa-tests", None)
    .without("libproxy", None)
    .without("stoken", None)
    .without("libpcsclite", None)
    .without("libpskc", None)
    .without("gssapi", None)
    .with("gnutls", None)
    .without("openssl", None)
    .with("gnutls-tss2", Some("no"));

  // Use the vendored Windows script rather than allowing Autotools to fetch a
  // moving upstream branch during a build.
  if target_os() == "windows" {
    config.with("vpnc-script", Some("vpnc-script-win.js"));
  } else {
    config.with("vpnc-script", Some("/etc/vpnc/vpnc-script"));
  }

  if target_os() == "macos" {
    config.disable_static().enable_shared();
    config.ldflag("-liconv");
    config.env("LIBS", "-liconv");
  }

  if target_os() != "macos" {
    config.enable_static().disable_shared();
  }

  if matches!(target_os().as_str(), "freebsd" | "openbsd") {
    config.ldflag("-L/usr/local/lib");
    config.ldflag("-liconv");
    config.env("LIBS", "-liconv");
  }

  let dst = config.build();

  if target_os() == "windows" {
    let script = dst.join("sbin/vpnc-script-win.js");
    assert!(
      script.is_file(),
      "OpenConnect did not install the pinned vpnc-script-win.js asset"
    );
    assert_eq!(
      std::fs::read(&script).expect("Failed to read the installed Windows VPN network script"),
      std::fs::read(&windows_vpnc_script).expect("Failed to read the pinned Windows VPN network script"),
      "OpenConnect installed a different Windows VPN network script than the pinned asset"
    );
    println!("cargo:rustc-env=OPENCONNECT_VPNC_SCRIPT={}", script.display());
    println!("cargo:VPNC_SCRIPT={}", script.display());

    let wintun = dst.join("sbin/wintun.dll");
    if wintun.is_file() {
      println!("cargo:rustc-env=OPENCONNECT_WINTUN_DLL={}", wintun.display());
      println!("cargo:WINTUN_DLL={}", wintun.display());
    }
  }

  let lib_dir = dst.join("lib");
  let include_dir = dst.join("include");

  {
    let configuration = std::fs::read_to_string(dst.join("build/config.h"))
      .expect("Failed to read the OpenConnect TLS backend configuration");
    assert!(
      configuration.lines().any(|line| line == "#define OPENCONNECT_GNUTLS 1")
        && !configuration
          .lines()
          .any(|line| line == "#define OPENCONNECT_OPENSSL 1"),
      "OpenConnect must use GnuTLS"
    );
  }

  if target_os() == "macos" {
    // Do not embed Cargo's temporary build directory in consumers of this library.
    let library = std::fs::canonicalize(lib_dir.join("libopenconnect.dylib")).unwrap();
    let library_name = library.file_name().unwrap().to_str().unwrap();
    let status = std::process::Command::new("install_name_tool")
      .arg("-id")
      .arg(format!("@rpath/{library_name}"))
      .arg(&library)
      .status()
      .expect("Failed to update the OpenConnect dylib install name");
    assert!(status.success(), "Failed to update the OpenConnect dylib install name");
    let status = std::process::Command::new("codesign")
      .args(["--force", "--sign", "-"])
      .arg(&library)
      .status()
      .expect("Failed to sign the OpenConnect dylib");
    assert!(status.success(), "Failed to sign the OpenConnect dylib");
    println!("cargo:lib_dir={}", lib_dir.display());
  }

  println!("cargo:rustc-link-search=native={}", lib_dir.display());

  if target_os() == "macos" {
    println!("cargo:rustc-link-lib=dylib=openconnect");
  }

  if target_os() != "macos" {
    println!("cargo:rustc-link-lib=static=openconnect");
  }

  // Export include path for downstream use (bindgen / cc)
  println!("cargo:include={}", include_dir.display());

  dst
}

fn main() {
  let target = target_os();
  if target == "windows" {
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    assert_eq!(
      target_env, "gnu",
      "OpenConnect on Windows currently requires the x86_64-pc-windows-gnu (MinGW) Rust target; MSVC is not supported"
    );
  }
  assert!(
    matches!(target.as_str(), "macos" | "linux" | "freebsd" | "openbsd" | "windows"),
    "Unsupported OpenConnect target: {target}"
  );
  let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
  let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
  let deps_dir = PathBuf::from(manifest_dir).join("deps");

  let oc_dst = build_openconnect(&deps_dir, &out_dir);
  println!(
    "cargo:rustc-env=OPENCONNECT_PROTOCOL_BUILD={}",
    oc_dst.join("build").display()
  );
  println!(
    "cargo:rustc-env=OPENCONNECT_PROTOCOL_SOURCE={}",
    out_dir.join("openconnect_build").display()
  );

  // Only statically link libxml2 if `LIBXML2_STATIC` is set
  if env::var("LIBXML2_STATIC").is_ok() {
    let _libxml2_dst = build_libxml2(&deps_dir, &out_dir);
  } else {
    // Using pkg-config to find system libxml2
    pkg_config::probe_library("libxml-2.0").unwrap();
  }

  // Using pkg-config to find system deps
  pkg_config::probe_library("zlib").unwrap();
  if target_os() == "macos" {
    pkg_config::probe_library("gnutls").unwrap();
  }

  if target_os() != "macos" {
    pkg_config::probe_library("liblz4").unwrap();
    pkg_config::probe_library("gnutls").unwrap();

    // OpenConnect also uses Hogweed/GMP directly for its GnuTLS backend.
    pkg_config::probe_library("p11-kit-1").unwrap();
    pkg_config::probe_library("hogweed").unwrap();
    pkg_config::probe_library("nettle").unwrap();
    pkg_config::probe_library("gmp").unwrap();
  }

  // Compile the vpn.c file
  println!("cargo:rerun-if-changed=src/ffi/vpn.c");
  println!("cargo:rerun-if-changed=src/ffi/vpn.h");

  if matches!(target_os().as_str(), "freebsd" | "openbsd") {
    println!("cargo:rustc-link-search=native=/usr/local/lib");
    println!("cargo:rustc-link-lib=iconv");
  }

  // Prevent silent fallback to dynamic libraries
  if target_os() == "linux" {
    println!("cargo:rustc-link-arg=-Wl,-Bstatic");
    println!("cargo:rustc-link-arg=-Wl,-Bdynamic");
  }

  cc::Build::new()
    .file("src/ffi/vpn.c")
    .include("src/ffi")
    .include(&oc_dst.join("include"))
    .compile("vpn");

  if target == "windows" {
    // OpenConnect's configure checks these libraries, but libtool does not
    // propagate a static archive's system-library requirements to rustc.
    for library in ["ws2_32", "shlwapi", "secur32", "iphlpapi", "crypt32", "advapi32"] {
      println!("cargo:rustc-link-lib={library}");
    }
  }
}

fn target_os() -> String {
  env::var("CARGO_CFG_TARGET_OS").expect("Cargo target OS")
}
