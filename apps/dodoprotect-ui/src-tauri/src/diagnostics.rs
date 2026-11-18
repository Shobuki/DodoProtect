use chrono::{SecondsFormat, Utc};
use regex::Regex;
use serde_json::{Value, json};
use std::{
  fs::{self, File, OpenOptions},
  io::{BufWriter, Write},
  path::PathBuf,
  sync::{Arc, Mutex, OnceLock},
};

#[derive(Clone, Default)]
pub struct Diagnostics {
  inner: Arc<Mutex<Option<LogFile>>>,
}

struct LogFile {
  file: BufWriter<File>,
  path: PathBuf,
}

impl Diagnostics {
  pub fn start(&self) -> std::io::Result<PathBuf> {
    let directory = std::env::var_os("LOCALAPPDATA")
      .map(PathBuf::from)
      .unwrap_or_else(std::env::temp_dir)
      .join("DodoProtect")
      .join("logs");
    fs::create_dir_all(&directory)?;
    let path = directory.join(format!(
      "diagnostics-{}-{}.jsonl",
      Utc::now().timestamp_millis(),
      std::process::id()
    ));
    let file = OpenOptions::new().write(true).create_new(true).open(&path)?;
    *self
      .inner
      .lock()
      .map_err(|_| std::io::Error::other("diagnostic log state is unavailable"))? = Some(LogFile {
      file: BufWriter::new(file),
      path: path.clone(),
    });
    self.record(
      "ui",
      "diagnostic_log_started",
      json!({ "process_id": std::process::id() }),
    );
    Ok(path)
  }

  pub fn path(&self) -> Option<PathBuf> {
    self.inner.lock().ok()?.as_ref().map(|log| log.path.clone())
  }

  pub fn record(&self, source: &str, event: &str, details: Value) {
    let record = json!({
      "timestamp": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
      "source": source,
      "event": event,
      "details": details,
    });
    let Ok(mut line) = serde_json::to_vec(&record) else {
      return;
    };
    line.push(b'\n');
    if let Ok(mut log) = self.inner.lock()
      && let Some(log) = log.as_mut()
    {
      let _ = log.file.write_all(&line);
      let _ = log.file.flush();
    }
  }

  pub fn output_line(&self, source: &str, stream: &str, line: &str) {
    self.record(
      source,
      "process_output",
      json!({ "stream": stream, "message": redact(line) }),
    );
  }

  pub fn redact_line(&self, line: &str) -> String {
    redact(line)
  }
}

fn redact(line: &str) -> String {
  static SECRET_FIELDS: OnceLock<Regex> = OnceLock::new();
  static CALLBACK_URL: OnceLock<Regex> = OnceLock::new();
  static LOCAL_AUTH_URL: OnceLock<Regex> = OnceLock::new();
  static URL_CREDENTIALS: OnceLock<Regex> = OnceLock::new();

  let secret_fields = SECRET_FIELDS.get_or_init(|| {
    Regex::new(
      r#"(?i)(["']?(?:password|passwd|token|authorization|username|user|[a-z0-9_-]*cookie|samlresponse)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^&\s,;}]+)"#,
    )
    .expect("secret redaction regex is valid")
  });
  let callback_url = CALLBACK_URL.get_or_init(|| {
    Regex::new(r#"(?i)globalprotectcallback://[^\s"'<>]+"#).expect("callback redaction regex is valid")
  });
  let local_auth_url = LOCAL_AUTH_URL.get_or_init(|| {
    Regex::new(r#"(?i)https?://(?:127\.0\.0\.1|localhost):\d+/[^\s"'<>]+"#)
      .expect("local auth URL redaction regex is valid")
  });
  let url_credentials = URL_CREDENTIALS
    .get_or_init(|| Regex::new(r"(?i)(https?://)[^/@\s]+@").expect("URL credential redaction regex is valid"));

  let line = secret_fields.replace_all(line, "$1<REDACTED>");
  let line = callback_url.replace_all(&line, "globalprotectcallback://<REDACTED>");
  let line = local_auth_url
    .replace_all(&line, "http://127.0.0.1:<PORT>/<REDACTED>")
    .into_owned();
  url_credentials.replace_all(&line, "$1<REDACTED>@").into_owned()
}
