use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::session_registry::SessionRegistry;

pub(crate) async fn serve<S>(
  mut stream: S,
  registry: Arc<SessionRegistry>,
  desktop_uid: Option<u32>,
) -> anyhow::Result<()>
where
  S: AsyncRead + AsyncWrite + Unpin,
{
  let credential = registry.issue(env!("CARGO_PKG_VERSION"), desktop_uid)?;
  let session_id = credential.session_id();
  let _lease = SessionLease { registry, session_id };
  let result = async {
    stream.write_all(&credential.encode_frame()?).await?;

    let mut buffer = [0_u8; 1];
    loop {
      match stream.read(&mut buffer).await {
        Ok(0) => break,
        Ok(_) => continue,
        Err(err) => return Err(err.into()),
      }
    }
    Ok(())
  }
  .await;
  result
}

struct SessionLease {
  registry: Arc<SessionRegistry>,
  session_id: uuid::Uuid,
}

impl Drop for SessionLease {
  fn drop(&mut self) {
    self.registry.revoke(self.session_id);
  }
}
