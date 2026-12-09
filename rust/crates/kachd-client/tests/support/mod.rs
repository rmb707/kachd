use std::{path::PathBuf, sync::Arc};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_tungstenite::{
    tungstenite::{handshake::derive_accept_key, protocol::Role},
    WebSocketStream,
};
use uuid::Uuid;

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("kachd-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn storage_key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

pub enum Reply {
    Json(u16, Value),
    WebSocket(Vec<Value>),
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub struct MockServer {
    pub origin: String,
    handle: JoinHandle<()>,
}

impl MockServer {
    pub async fn start(
        make_handler: impl FnOnce(String) -> Box<dyn Fn(Request) -> Reply + Send + Sync>,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let handler = Arc::new(make_handler(origin.clone()));
        let handle = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let (stream, _) = result.unwrap();
                        let handler = handler.clone();
                        connections.spawn(async move { serve(stream, handler.as_ref().as_ref()).await });
                    }
                    result = connections.join_next(), if !connections.is_empty() => {
                        result.unwrap().unwrap().unwrap();
                    }
                }
            }
        });
        Self { origin, handle }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn serve(
    mut stream: TcpStream,
    handler: &(dyn Fn(Request) -> Reply + Send + Sync),
) -> Result<()> {
    use futures_util::SinkExt;
    let mut input = Vec::new();
    let end = loop {
        if let Some(end) = input.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break end + 4;
        }
        if input.len() > 65536 {
            bail!("Oversized test request")
        }
        if stream.read_buf(&mut input).await? == 0 {
            return Ok(());
        }
    };
    let headers = std::str::from_utf8(&input[..end])?;
    let mut lines = headers.split("\r\n");
    let mut start = lines
        .next()
        .context("missing request line")?
        .split_ascii_whitespace();
    let method = start.next().context("missing method")?.to_string();
    let path = start.next().context("missing path")?.to_string();
    let headers: Vec<_> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_string(), value.trim().to_string()))
        .collect();
    let mut request = Request {
        method,
        path,
        headers,
        body: Value::Null,
    };
    if let Some(length) = request.header("content-length") {
        let length: usize = length.parse()?;
        while input.len() < end + length {
            if stream.read_buf(&mut input).await? == 0 {
                bail!("truncated test request")
            }
        }
        if length > 0 {
            request.body = serde_json::from_slice(&input[end..end + length])?;
        }
    }
    let ws_key = request.header("sec-websocket-key").map(str::to_owned);
    match handler(request) {
        Reply::Json(status, body) => {
            let bytes = serde_json::to_vec(&body)?;
            let headers = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
            stream.write_all(headers.as_bytes()).await?;
            stream.write_all(&bytes).await?;
        }
        Reply::WebSocket(events) => {
            let accept = derive_accept_key(ws_key.context("missing websocket key")?.as_bytes());
            let headers = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
            stream.write_all(headers.as_bytes()).await?;
            let mut ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
            for event in events {
                ws.send(tokio_tungstenite::tungstenite::Message::text(
                    event.to_string(),
                ))
                .await?;
            }
            use futures_util::StreamExt;
            while let Some(Ok(message)) = ws.next().await {
                if let Ok(message) = message.to_text() {
                    let parsed: Value = serde_json::from_str(message)?;
                    if parsed["type"] == "ping" {
                        let pong = serde_json::json!({"type":"pong","ts":parsed["ts"]});
                        ws.send(tokio_tungstenite::tungstenite::Message::text(
                            pong.to_string(),
                        ))
                        .await?;
                    }
                }
            }
        }
    }
    Ok(())
}
