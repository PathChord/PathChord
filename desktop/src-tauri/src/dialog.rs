//! Open native pickers on the UI thread, then await them on the command task.
use std::path::PathBuf;

use rfd::{AsyncFileDialog, FileHandle};
use tauri::AppHandle;
use tokio::sync::oneshot;

use crate::Result;

pub async fn pick<F>(
    app: &AppHandle,
    open: impl FnOnce(AsyncFileDialog) -> F + Send + 'static,
) -> Result<PathBuf>
where
    F: Future<Output = Option<FileHandle>> + Send + 'static,
{
    let (send, receive) = oneshot::channel();
    app.run_on_main_thread(move || {
        let _ = send.send(open(AsyncFileDialog::new()));
    })
    .map_err(|_| "file")?;
    let selection = receive.await.map_err(|_| "file")?.await.ok_or("cancel")?;
    Ok(selection.path().to_owned())
}
