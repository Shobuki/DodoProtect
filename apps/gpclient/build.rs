use std::{env, fs, path::PathBuf, process::Command};

const UNKNOWN_COMMIT: &str = "unknown";
const DISPLAY_COMMIT_LEN: usize = 9;

fn main() {
  // Installed OpenConnect lives in the private ../lib/gpclient directory.
  // Build executables also locate their exact Cargo library; installers remove that rpath.
  #[cfg(target_os = "macos")]
  {
    println!("cargo:rustc-link-arg=-Wl,-rpath,@executable_path/../lib/gpclient");
    let library_dir = env::var("DEP_OPENCONNECT_LIB_DIR").expect("OpenConnect exports its build library directory");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{library_dir}");
  }

  println!("cargo:rerun-if-env-changed=SOURCE_GIT_COMMIT");
  println!("cargo:rerun-if-env-changed=GPCLIENT_GIT_COMMIT");
  println!("cargo:rerun-if-env-changed=GITHUB_SHA");

  let repo_root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set")).join("../..");
  if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
    copy_windows_runtime_asset("DEP_OPENCONNECT_VPNC_SCRIPT", "vpnc-script-win.js", &repo_root);
    copy_windows_runtime_asset("DEP_OPENCONNECT_WINTUN_DLL", "wintun.dll", &repo_root);
  }
  let source_commit = repo_root.join("SOURCE_COMMIT");
  println!("cargo:rerun-if-changed={}", source_commit.display());

  let commit = env_commit("GPCLIENT_GIT_COMMIT")
    .or_else(|| env_commit("SOURCE_GIT_COMMIT"))
    .or_else(|| env_commit("GITHUB_SHA"))
    .or_else(|| file_commit(&source_commit))
    .or_else(|| git_commit(&repo_root))
    .unwrap_or_else(|| UNKNOWN_COMMIT.to_string());

  println!("cargo:rustc-env=GPCLIENT_GIT_COMMIT={commit}");
}

fn copy_windows_runtime_asset(env_name: &str, file_name: &str, repo_root: &PathBuf) {
  let Ok(source) = env::var(env_name) else {
    return;
  };
  let source = PathBuf::from(source);
  if !source.is_file() {
    return;
  }

  let target_root = env::var_os("CARGO_TARGET_DIR")
    .map(PathBuf::from)
    .map(|path| if path.is_absolute() { path } else { repo_root.join(path) })
    .unwrap_or_else(|| repo_root.join("target"));
  let output = target_root
    .join(env::var("TARGET").expect("Cargo TARGET is set"))
    .join(env::var("PROFILE").expect("Cargo PROFILE is set"));
  fs::create_dir_all(&output).expect("Failed to create Windows runtime asset directory");
  fs::copy(&source, output.join(file_name)).expect("Failed to copy Windows runtime asset");
}

fn env_commit(key: &str) -> Option<String> {
  env::var(key).ok().and_then(|value| normalize_commit(&value))
}

fn file_commit(path: &PathBuf) -> Option<String> {
  fs::read_to_string(path).ok().and_then(|value| normalize_commit(&value))
}

fn git_commit(repo_root: &PathBuf) -> Option<String> {
  let output = Command::new("git")
    .args(["rev-parse", "--short=12", "HEAD"])
    .current_dir(repo_root)
    .output()
    .ok()?;

  if !output.status.success() {
    return None;
  }

  String::from_utf8(output.stdout)
    .ok()
    .and_then(|value| normalize_commit(&value))
}

fn normalize_commit(value: &str) -> Option<String> {
  let value = value.trim();
  if value.is_empty() {
    return None;
  }

  Some(value.chars().take(DISPLAY_COMMIT_LEN).collect())
}
