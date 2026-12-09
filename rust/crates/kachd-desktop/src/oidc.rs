//! Native OIDC browser handoff: PKCE + a one-shot loopback callback listener.
//!
//! Flow: `POST /auth/native/start` (with our loopback callback + PKCE challenge) ->
//! open the returned `authorizeUrl` in the system browser -> the browser lands on
//! `http://127.0.0.1:<port>/callback?code=..` -> `POST /auth/native/claim` with the
//! PKCE verifier. The token never touches the URL.

use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

pub fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl Pkce {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        let challenge = challenge_for(&verifier);
        Self { verifier, challenge }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    pub code: String,
    pub attempt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallbackError {
    #[error("Sign-in was cancelled in the browser.")]
    Denied,
    #[error("The browser returned an unexpected response.")]
    Malformed,
    #[error("Timed out waiting for the browser. Try again.")]
    TimedOut,
}

/// Parses the request line of the loopback hit (`GET /callback?code=.. HTTP/1.1`).
pub fn parse_callback(request_line: &str) -> Result<Callback, CallbackError> {
    let target = request_line.split_whitespace().nth(1).ok_or(CallbackError::Malformed)?;
    let url = url::Url::parse(&format!("http://localhost{target}")).map_err(|_| CallbackError::Malformed)?;
    if url.path() != "/callback" {
        return Err(CallbackError::Malformed);
    }
    let mut code = None;
    let mut attempt = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "error" => return Err(CallbackError::Denied),
            "code" => code = Some(v.into_owned()),
            "attempt" | "attemptId" | "state" => attempt = Some(v.into_owned()),
            _ => {}
        }
    }
    code.filter(|c| !c.is_empty()).map(|code| Callback { code, attempt }).ok_or(CallbackError::Malformed)
}

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>Kachd</title>\
<body style=\"font-family:system-ui;background:#131313;color:#e6e6ea;display:grid;place-items:center;height:100vh;margin:0\">\
<p>You're signed in. You can close this tab and return to Kachd.</p></body>";

/// Waits for exactly one browser hit on the loopback listener.
pub async fn wait_for_callback(listener: TcpListener, timeout: Duration) -> Result<Callback, CallbackError> {
    let accept = async {
        loop {
            let (mut stream, _) = listener.accept().await.map_err(|_| CallbackError::Malformed)?;
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]);
            let line = head.lines().next().unwrap_or("").to_string();
            let result = parse_callback(&line);
            // Ignore stray requests (favicon etc.) and keep waiting.
            if matches!(result, Err(CallbackError::Malformed)) {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                continue;
            }
            let body = if result.is_ok() { DONE_PAGE } else { "Sign-in was cancelled. You can close this tab." };
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\ncache-control: no-store\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return result;
        }
    };
    tokio::time::timeout(timeout, accept).await.map_err(|_| CallbackError::TimedOut)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_vector() {
        assert_eq!(
            challenge_for("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let p = Pkce::generate();
        assert!(p.verifier.len() >= 43);
        assert_eq!(p.challenge, challenge_for(&p.verifier));
        assert_ne!(Pkce::generate().verifier, p.verifier);
    }

    #[test]
    fn callback_parsing() {
        let ok = parse_callback("GET /callback?code=abc%20d&attempt=42 HTTP/1.1").unwrap();
        assert_eq!(ok, Callback { code: "abc d".into(), attempt: Some("42".into()) });
        assert_eq!(parse_callback("GET /callback?error=access_denied HTTP/1.1"), Err(CallbackError::Denied));
        assert_eq!(parse_callback("GET /favicon.ico HTTP/1.1"), Err(CallbackError::Malformed));
        assert_eq!(parse_callback("GET /callback HTTP/1.1"), Err(CallbackError::Malformed));
        assert_eq!(parse_callback(""), Err(CallbackError::Malformed));
    }

    #[tokio::test]
    async fn loopback_listener_returns_code_and_skips_noise() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let waiter = tokio::spawn(wait_for_callback(listener, Duration::from_secs(5)));
        let hit = |path: &'static str| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n\r\n").as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        assert!(hit("/favicon.ico").await.starts_with("HTTP/1.1 404"));
        assert!(hit("/callback?code=xyz&attempt=a1").await.contains("signed in"));
        let cb = waiter.await.unwrap().unwrap();
        assert_eq!(cb.code, "xyz");
        assert_eq!(cb.attempt.as_deref(), Some("a1"));
    }

    #[tokio::test]
    async fn listener_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(wait_for_callback(listener, Duration::from_millis(50)).await, Err(CallbackError::TimedOut));
    }
}
