use tokio::signal;

pub async fn shutdown_signal() {
  #[cfg(unix)]
  {
    let ctrl_c = async {
      signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
    };
    let terminate = async {
      signal::unix::signal(signal::unix::SignalKind::terminate())
        .expect("failed to install signal handler")
        .recv()
        .await;
    };

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
  }

  #[cfg(windows)]
  {
    let ctrl_c = async {
      signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
    };
    let ctrl_break = async {
      signal::windows::ctrl_break()
        .expect("failed to install Ctrl+Break handler")
        .recv()
        .await;
    };

    tokio::select! {
      _ = ctrl_c => {},
      _ = ctrl_break => {},
    }
  }
}
