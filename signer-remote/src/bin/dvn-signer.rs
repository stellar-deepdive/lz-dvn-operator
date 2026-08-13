//! `dvn-signer` — a signer node.
//!
//! Holds one key and signs digests for an operator that presents the right
//! credential. Running N of these on separate hosts is what makes an M-of-N
//! threshold real; `LocalSigner` inside the operator process is 1-of-1 no matter
//! what the quorum arithmetic says.
//!
//! ```bash
//! DVN_SIGNER_KEY=<32-byte hex> DVN_SIGNER_TOKEN=<shared secret> \
//!   cargo run -p signer-remote --bin dvn-signer
//! ```
//!
//! # Deployment
//!
//! This speaks plain HTTP and authenticates with a bearer token. That is the
//! floor, not a complete posture: run it on a private network or behind mTLS.
//! A token over plaintext HTTP is replayable by anyone on the path.

use signer_remote::server::handle_sign;
use std::env;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use verification_core::signers::{AttestationSigner, LocalSigner};

const MAX_REQUEST_BYTES: usize = 8 * 1024;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("\n❌ {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let key_hex = env::var("DVN_SIGNER_KEY")
        .map_err(|_| "DVN_SIGNER_KEY is required (32-byte hex)".to_string())?;

    // Required, with no default. A signer node that starts without a credential
    // is a signing oracle, and a default would guarantee some deployment runs
    // with it (THREAT-MODEL T-2).
    let token = env::var("DVN_SIGNER_TOKEN").map_err(|_| {
        "DVN_SIGNER_TOKEN is required — refusing to run unauthenticated".to_string()
    })?;
    if token.len() < 32 {
        return Err("DVN_SIGNER_TOKEN must be at least 32 characters".into());
    }

    let key_bytes: [u8; 32] = hex::decode(key_hex.trim_start_matches("0x"))
        .map_err(|e| format!("DVN_SIGNER_KEY: {e}"))?
        .try_into()
        .map_err(|_| "DVN_SIGNER_KEY must be 32 bytes".to_string())?;

    let signer = LocalSigner::from_bytes(&key_bytes).map_err(|e| e.to_string())?;
    let public_key = hex::encode(AttestationSigner::public_key(&signer));

    let port: u16 = env::var("DVN_SIGNER_PORT")
        .unwrap_or_else(|_| "7001".into())
        .parse()
        .map_err(|e| format!("DVN_SIGNER_PORT: {e}"))?;

    let listener = TcpListener::bind(("0.0.0.0", port))
        .await
        .map_err(|e| format!("bind :{port}: {e}"))?;

    println!("=== dvn-signer ===");
    println!("public key: {public_key}");
    println!("listening : http://0.0.0.0:{port}/sign");
    println!("\nAdd to the operator's DVN_REMOTE_SIGNERS as:");
    println!("  {{\"url\":\"http://<host>:{port}/sign\",\"publicKey\":\"{public_key}\"}}");

    let signer = std::sync::Arc::new(signer);
    let token = std::sync::Arc::new(token);

    loop {
        let Ok((mut socket, peer)) = listener.accept().await else {
            continue;
        };
        let signer = signer.clone();
        let token = token.clone();

        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_REQUEST_BYTES];
            let Ok(read) = socket.read(&mut buffer).await else {
                return;
            };

            let request = String::from_utf8_lossy(&buffer[..read]);
            let presented = request.lines().find_map(|line| {
                let lower = line.to_ascii_lowercase();
                lower
                    .strip_prefix("authorization: bearer ")
                    .map(|_| line["authorization: bearer ".len()..].trim().to_string())
            });

            let body = request.split("\r\n\r\n").nth(1).unwrap_or("");

            let (status, payload) =
                match handle_sign(&signer, &token, presented.as_deref(), body).await {
                    Ok(reply) => ("200 OK", reply),
                    Err(error) => {
                        // Logged with the peer so repeated failures are
                        // attributable; the response body stays generic so it
                        // does not become an oracle for why auth failed.
                        eprintln!("[signer] {peer}: {error}");
                        (
                            "401 Unauthorized",
                            "{\"error\":\"unauthorized\"}".to_string(),
                        )
                    }
                };

            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
    }
}
