//! Telemetry endpoint.
//!
//! A hand-rolled HTTP responder over `tokio::net` rather than a web framework.
//! It serves two fixed routes with no request body, and a DVN's dependency
//! surface is audit surface — a framework would be a large addition for a
//! hundred lines of behaviour.
//!
//! The RFP names a public telemetry endpoint as a deliverable, and reviewers
//! prefer third-party-verifiable data over self-reported numbers. This is the
//! self-reported half, produced honestly.

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use workers::Pipeline;

/// Binds the metrics port and serves until aborted.
pub async fn serve(port: u16, pipeline: Arc<Pipeline>) -> std::io::Result<JoinHandle<()>> {
    // Bound before returning, so a port clash fails at startup rather than
    // leaving the operator running with no observability.
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;

    Ok(tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                continue;
            };
            let pipeline = pipeline.clone();

            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let Ok(read) = socket.read(&mut buffer).await else {
                    return;
                };

                let request = String::from_utf8_lossy(&buffer[..read]);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                let (status, content_type, body) = match path {
                    "/metrics" => (
                        "200 OK",
                        "text/plain; version=0.0.4",
                        pipeline.telemetry().to_prometheus("dvn"),
                    ),
                    "/health" => {
                        let s = pipeline.telemetry().snapshot();
                        (
                            "200 OK",
                            "application/json",
                            format!(
                                "{{\"ok\":true,\"attested\":{},\"failures\":{},\"rejected\":{}}}",
                                s.attested, s.failures, s.rejected
                            ),
                        )
                    }
                    _ => (
                        "404 Not Found",
                        "application/json",
                        "{\"error\":\"not_found\"}".to_string(),
                    ),
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    }))
}
