//! Remote signer behaviour against a scripted signer node.
//!
//! Every case here is a way a networked quorum degrades without anyone
//! noticing: a peer answering with the wrong key, a compromised node signing
//! something else, a hung node stalling the batch. None of them are visible to a
//! local-signer test, which is exactly why they need to exist.

use signer_remote::server::handle_sign;
use signer_remote::RemoteSigner;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use verification_core::signers::{AttestationSigner, LocalSigner};

fn local(seed: u8) -> LocalSigner {
    let mut bytes = [1u8; 32];
    bytes[31] = seed;
    LocalSigner::from_bytes(&bytes).unwrap()
}

/// How a scripted node should respond.
#[derive(Clone)]
enum Behaviour {
    /// Sign honestly with the given key.
    Honest(u8),
    /// Sign honestly, but over a different digest than requested.
    WrongDigest(u8),
    /// Sign with a key other than the one the client expects.
    WrongKey(u8),
    /// Return a well-formed body with a garbage signature.
    Garbage(u8),
    Http500,
    /// Accept the connection and never answer.
    Hang,
}

/// Starts a one-shot signer node and returns its URL.
async fn spawn_node(behaviour: Behaviour) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let behaviour = Arc::new(behaviour);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                continue;
            };
            let behaviour = behaviour.clone();

            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let Ok(read) = socket.read(&mut buffer).await else {
                    return;
                };
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();

                let (status, payload) = match &*behaviour {
                    Behaviour::Hang => {
                        // Hold the connection open without replying.
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return;
                    }
                    Behaviour::Http500 => ("500 Internal Server Error", "{}".to_string()),
                    Behaviour::Honest(seed) => (
                        "200 OK",
                        handle_sign(&local(*seed), TOKEN, Some(TOKEN), &body)
                            .await
                            .unwrap(),
                    ),
                    Behaviour::WrongKey(seed) => {
                        // Honest signature, but from a key the client does not expect.
                        (
                            "200 OK",
                            handle_sign(&local(*seed), TOKEN, Some(TOKEN), &body)
                                .await
                                .unwrap(),
                        )
                    }
                    Behaviour::WrongDigest(seed) => {
                        let other = format!("{{\"digest\":\"{}\"}}", hex::encode([0x99u8; 32]));
                        (
                            "200 OK",
                            handle_sign(&local(*seed), TOKEN, Some(TOKEN), &other)
                                .await
                                .unwrap(),
                        )
                    }
                    Behaviour::Garbage(seed) => (
                        "200 OK",
                        format!(
                            "{{\"public_key\":\"{}\",\"signature\":\"{}\"}}",
                            hex::encode(local(*seed).public_key()),
                            hex::encode([0u8; 64])
                        ),
                    ),
                };

                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });

    format!("http://{addr}/sign")
}

const DIGEST: [u8; 32] = [0x7a; 32];
const TOKEN: &str = "test-token-at-least-32-characters-long";

fn remote(url: String, expected_seed: u8, timeout_ms: u64) -> RemoteSigner {
    RemoteSigner::new(
        url,
        local(expected_seed).public_key(),
        Duration::from_millis(timeout_ms),
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn signs_through_a_healthy_remote_node() {
    let url = spawn_node(Behaviour::Honest(1)).await;
    let signer = remote(url, 1, 5_000);

    let response = signer.sign(&DIGEST).await.unwrap();
    assert_eq!(response.public_key, local(1).public_key());
}

/// A peer pointing at the wrong key is misconfiguration or compromise. Both loud.
#[tokio::test]
async fn rejects_a_node_answering_with_an_unexpected_key() {
    let url = spawn_node(Behaviour::WrongKey(2)).await;
    let signer = remote(url, 1, 5_000);

    let err = signer.sign(&DIGEST).await.unwrap_err();
    assert!(err.to_string().contains("unexpected public key"));
}

/// The load-bearing check: a valid signature over the *wrong* payload must not
/// be counted toward this attestation.
#[tokio::test]
async fn rejects_a_signature_over_a_different_digest() {
    let url = spawn_node(Behaviour::WrongDigest(1)).await;
    let signer = remote(url, 1, 5_000);

    let err = signer.sign(&DIGEST).await.unwrap_err();
    assert!(err.to_string().contains("did not verify"));
}

#[tokio::test]
async fn rejects_a_garbage_signature() {
    let url = spawn_node(Behaviour::Garbage(1)).await;
    let signer = remote(url, 1, 5_000);

    assert!(signer.sign(&DIGEST).await.is_err());
}

#[tokio::test]
async fn reports_an_erroring_node_as_transient() {
    let url = spawn_node(Behaviour::Http500).await;
    let signer = remote(url, 1, 5_000);

    let err = signer.sign(&DIGEST).await.unwrap_err();
    assert!(
        err.is_transient(),
        "a failing signer must not look like fraud"
    );
}

/// One unresponsive node must not stall the caller indefinitely.
#[tokio::test]
async fn times_out_a_hung_node() {
    let url = spawn_node(Behaviour::Hang).await;
    let signer = remote(url, 1, 300);

    let started = std::time::Instant::now();
    let err = signer.sign(&DIGEST).await.unwrap_err();

    assert!(err.is_transient());
    assert!(started.elapsed() < Duration::from_secs(5), "must not hang");
}

#[tokio::test]
async fn an_unreachable_node_is_transient() {
    // Nothing is listening here.
    let signer = remote("http://127.0.0.1:1/sign".to_string(), 1, 500);
    assert!(signer.sign(&DIGEST).await.unwrap_err().is_transient());
}

// ---- quorum over real remote signers ---------------------------------------

/// The whole point: a quorum that spans processes, tolerating a bad peer.
#[tokio::test]
async fn forms_a_quorum_across_nodes_despite_one_hostile_peer() {
    use verification_core::signers::collect_quorum;

    let good_a = spawn_node(Behaviour::Honest(1)).await;
    let good_b = spawn_node(Behaviour::Honest(2)).await;
    // Signs a different payload — must not count.
    let hostile = spawn_node(Behaviour::WrongDigest(3)).await;

    let signers: Vec<Box<dyn AttestationSigner>> = vec![
        Box::new(remote(good_a, 1, 5_000)),
        Box::new(remote(good_b, 2, 5_000)),
        Box::new(remote(hostile, 3, 5_000)),
    ];
    let set = vec![
        local(1).public_key(),
        local(2).public_key(),
        local(3).public_key(),
    ];

    let accepted = collect_quorum(&signers, &DIGEST, &set, 2, Duration::from_secs(5))
        .await
        .unwrap();

    assert!(accepted.len() >= 2);
    assert!(
        !accepted
            .iter()
            .any(|r| r.public_key == local(3).public_key()),
        "the hostile signer must not appear in the quorum"
    );
}

/// A hung node must not add its timeout to a quorum that is already satisfied.
#[tokio::test]
async fn a_hung_node_does_not_delay_a_satisfied_quorum() {
    use verification_core::signers::collect_quorum;

    let good_a = spawn_node(Behaviour::Honest(1)).await;
    let good_b = spawn_node(Behaviour::Honest(2)).await;
    let hung = spawn_node(Behaviour::Hang).await;

    let signers: Vec<Box<dyn AttestationSigner>> = vec![
        Box::new(remote(good_a, 1, 30_000)),
        Box::new(remote(good_b, 2, 30_000)),
        Box::new(remote(hung, 3, 30_000)),
    ];
    let set = vec![
        local(1).public_key(),
        local(2).public_key(),
        local(3).public_key(),
    ];

    let started = std::time::Instant::now();
    let accepted = collect_quorum(&signers, &DIGEST, &set, 2, Duration::from_secs(30))
        .await
        .unwrap();

    assert_eq!(accepted.len(), 2);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "returned in {:?} — must not wait for the hung straggler",
        started.elapsed()
    );
}

// ---- authentication (THREAT-MODEL T-2) -------------------------------------

/// A signer node must not sign for an unauthenticated caller. Without this it is
/// a signing oracle: reach the port, get a signature over any digest.
#[tokio::test]
async fn refuses_to_sign_without_a_credential() {
    let body = format!("{{\"digest\":\"{}\"}}", hex::encode(DIGEST));
    let err = handle_sign(&local(1), TOKEN, None, &body)
        .await
        .unwrap_err();

    assert!(err.to_string().contains("missing authorization"));
}

#[tokio::test]
async fn refuses_to_sign_with_a_wrong_credential() {
    let body = format!("{{\"digest\":\"{}\"}}", hex::encode(DIGEST));
    let err = handle_sign(
        &local(1),
        TOKEN,
        Some("wrong-token-wrong-token-wrong-tok"),
        &body,
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("invalid authorization"));
}

#[tokio::test]
async fn signs_for_a_correctly_authenticated_caller() {
    let body = format!("{{\"digest\":\"{}\"}}", hex::encode(DIGEST));
    assert!(handle_sign(&local(1), TOKEN, Some(TOKEN), &body)
        .await
        .is_ok());
}

/// A token that is a prefix of the real one must not pass.
#[tokio::test]
async fn refuses_a_truncated_credential() {
    let body = format!("{{\"digest\":\"{}\"}}", hex::encode(DIGEST));
    let truncated = &TOKEN[..TOKEN.len() - 1];

    assert!(handle_sign(&local(1), TOKEN, Some(truncated), &body)
        .await
        .is_err());
}
