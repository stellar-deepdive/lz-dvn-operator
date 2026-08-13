//! Remote signers: a quorum that spans processes and hosts.
//!
//! `LocalSigner` keeps every key in one process, so an M-of-N built from it is
//! 1-of-1 in security terms — compromise the process and you have all N keys.
//! This crate is what makes the threshold real, and what A4's "≥2 nodes"
//! requires.
//!
//! # The transport is untrusted
//!
//! A remote signer is reached over a network, so the response may have been
//! produced by a compromised node, a man in the middle, or a misconfigured
//! peer pointing at the wrong key. Therefore:
//!
//! **The client verifies every signature before returning it**, against both the
//! expected public key and the digest it actually asked for. Trusting the body
//! of an HTTP response would move the security boundary from "M signers agree"
//! to "whoever can answer on this port".
//!
//! This is defence in depth — `tally` re-checks on the collector side — but the
//! check belongs here too, so a bad signer is attributable to *that signer*
//! rather than surfacing later as an anonymous quorum shortfall.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use verification_core::signers::{verify_signature, AttestationSigner, SignerResponse};
use verification_core::VerificationError;

#[derive(Serialize)]
struct SignRequest<'a> {
    /// Hex-encoded 32-byte digest.
    digest: &'a str,
}

#[derive(Deserialize)]
struct SignReply {
    /// Hex-encoded compressed secp256k1 public key.
    public_key: String,
    /// Hex-encoded signature.
    signature: String,
}

/// A signer reached over HTTP.
pub struct RemoteSigner {
    url: String,
    /// The key this endpoint is expected to hold.
    ///
    /// Pinned at construction from the operator's configured signer set. A
    /// signer that answers with a different key is rejected rather than
    /// silently admitted — that mismatch means misconfiguration or compromise,
    /// and both should be loud.
    expected_public_key: [u8; 33],
    http: reqwest::Client,
    auth_token: Option<String>,
}

impl RemoteSigner {
    pub fn new(
        url: impl Into<String>,
        expected_public_key: [u8; 33],
        timeout: Duration,
        auth_token: Option<String>,
    ) -> Result<Self, VerificationError> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| VerificationError::SourceUnavailable(e.to_string()))?;

        Ok(Self {
            url: url.into(),
            expected_public_key,
            http,
            auth_token,
        })
    }
}

fn unavailable(message: impl std::fmt::Display) -> VerificationError {
    // Signer failures are transient by construction: an unreachable or slow
    // signer says nothing about whether the packet is genuine, and treating it
    // as a rejection would drop real messages during a partial outage.
    VerificationError::SourceUnavailable(format!("remote signer: {message}"))
}

#[async_trait]
impl AttestationSigner for RemoteSigner {
    fn public_key(&self) -> [u8; 33] {
        self.expected_public_key
    }

    async fn sign(&self, digest: &[u8; 32]) -> Result<SignerResponse, VerificationError> {
        let mut request = self.http.post(&self.url).json(&SignRequest {
            digest: &hex::encode(digest),
        });

        if let Some(token) = &self.auth_token {
            request = request.bearer_auth(token);
        }

        let response = request.send().await.map_err(unavailable)?;
        if !response.status().is_success() {
            return Err(unavailable(format!("HTTP {}", response.status())));
        }

        let reply: SignReply = response.json().await.map_err(unavailable)?;

        let public_key: [u8; 33] = hex::decode(&reply.public_key)
            .map_err(|e| unavailable(format!("bad public key hex: {e}")))?
            .try_into()
            .map_err(|_| unavailable("public key is not 33 bytes"))?;

        if public_key != self.expected_public_key {
            return Err(unavailable("signer answered with an unexpected public key"));
        }

        let signature = hex::decode(&reply.signature)
            .map_err(|e| unavailable(format!("bad signature hex: {e}")))?;

        let signer_response = SignerResponse {
            public_key,
            signature,
        };

        // The load-bearing check: verify against the digest *we* asked for.
        // Without it, a compromised node could return a signature over some
        // other payload and have it counted toward this attestation.
        if !verify_signature(&signer_response, digest) {
            return Err(unavailable(
                "signature did not verify against the requested digest",
            ));
        }

        Ok(signer_response)
    }
}

// ---------------------------------------------------------------------------

/// Server side: what a signer node exposes.
///
/// Separate from the client so an operator can run signer nodes from this same
/// codebase, and so the wire format has exactly one definition.
pub mod server {
    use super::{SignReply, SignRequest};
    use verification_core::signers::{AttestationSigner, LocalSigner};
    use verification_core::VerificationError;

    /// Compares two secrets without leaking their contents through timing.
    ///
    /// A naive `==` short-circuits on the first differing byte, letting an
    /// attacker recover a token byte by byte from response latency. Length is
    /// compared first and does leak, which is acceptable for a fixed-length
    /// deployment token.
    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut difference = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            difference |= x ^ y;
        }
        difference == 0
    }

    /// Handles one sign request, returning the JSON reply body.
    ///
    /// `expected_token` is required, not optional. A signer node without
    /// authentication is a signing oracle: anyone who can reach the port obtains
    /// a signature over any digest they choose (THREAT-MODEL T-2). Making the
    /// credential part of the signature means an unauthenticated node cannot be
    /// built by forgetting a configuration flag.
    pub async fn handle_sign(
        signer: &LocalSigner,
        expected_token: &str,
        presented_token: Option<&str>,
        body: &str,
    ) -> Result<String, VerificationError> {
        let presented = presented_token
            .ok_or_else(|| VerificationError::MalformedPacket("missing authorization".into()))?;

        if !constant_time_eq(expected_token.as_bytes(), presented.as_bytes()) {
            return Err(VerificationError::MalformedPacket(
                "invalid authorization".into(),
            ));
        }

        let request: SignRequestOwned = serde_json::from_str(body)
            .map_err(|e| VerificationError::MalformedPacket(format!("bad sign request: {e}")))?;

        let digest: [u8; 32] = hex::decode(&request.digest)
            .map_err(|e| VerificationError::MalformedPacket(format!("bad digest hex: {e}")))?
            .try_into()
            .map_err(|_| VerificationError::MalformedPacket("digest must be 32 bytes".into()))?;

        let response = signer.sign(&digest).await?;

        serde_json::to_string(&SignReplyOwned {
            public_key: hex::encode(response.public_key),
            signature: hex::encode(&response.signature),
        })
        .map_err(|e| VerificationError::MalformedPacket(e.to_string()))
    }

    #[derive(serde::Deserialize)]
    struct SignRequestOwned {
        digest: String,
    }

    #[derive(serde::Serialize)]
    struct SignReplyOwned {
        public_key: String,
        signature: String,
    }

    // Keep the client-side shapes referenced so the wire format stays in one file.
    #[allow(dead_code)]
    fn _shapes(_: SignRequest<'_>, _: SignReply) {}
}
