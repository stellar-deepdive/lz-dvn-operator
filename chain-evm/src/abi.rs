//! Minimal ABI decoding for the events this operator consumes.
//!
//! Hand-written rather than pulled from a general ABI library: the surface
//! needed is one event shape, and every dependency is license and
//! supply-chain surface for a service that handles other people's value.
//!
//! The bounds checking here is not defensive padding — log data is attacker
//! influenceable. A malicious contract can emit an event with this topic and a
//! crafted body, so every offset and length is validated before use. A panic in
//! a listener is a liveness failure for the whole pathway.

use verification_core::VerificationError;

/// `PacketSent(bytes encodedPayload, bytes options, address sendLibrary)`
///
/// Precomputed keccak256 of the signature. Verified by a test below rather than
/// trusted as a literal — a mistyped topic is a listener that silently matches
/// nothing while reporting itself healthy.
pub const PACKET_SENT_TOPIC0: [u8; 32] = [
    0x1a, 0xb7, 0x00, 0xd4, 0xce, 0xd0, 0xc0, 0x05, 0xb1, 0x64, 0xc0, 0xf7, 0x89, 0xfd, 0x09, 0xfc,
    0xbb, 0x01, 0x56, 0xd4, 0xc2, 0x04, 0x1b, 0x8a, 0x3b, 0xfb, 0xcd, 0x96, 0x1c, 0xd1, 0x56, 0x7f,
];

pub const PACKET_SENT_SIGNATURE: &str = "PacketSent(bytes,bytes,address)";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketSent {
    pub encoded_payload: Vec<u8>,
    pub options: Vec<u8>,
    pub send_library: [u8; 20],
}

fn malformed(what: &str) -> VerificationError {
    VerificationError::MalformedPacket(format!("PacketSent: {what}"))
}

/// Reads a 32-byte word at `offset`.
///
/// The end index is computed with `checked_add`: a crafted offset near
/// `usize::MAX` makes `offset + 32` wrap, which panics in debug and silently
/// reads the wrong slice in release. Log data is attacker-influenced, so this is
/// reachable, and a panic here takes down the listener for every packet.
fn word(data: &[u8], offset: usize) -> Result<[u8; 32], VerificationError> {
    let end = offset
        .checked_add(32)
        .ok_or_else(|| malformed("word offset overflow"))?;

    data.get(offset..end)
        .ok_or_else(|| malformed("truncated word"))?
        .try_into()
        .map_err(|_| malformed("truncated word"))
}

/// Reads a word as a length or offset, rejecting anything beyond `usize`.
///
/// A 32-byte word can encode a value far larger than any real buffer. Casting
/// it down without checking is how a crafted log turns into an allocation of
/// nonsense size or a wrapped index.
fn word_as_usize(data: &[u8], offset: usize) -> Result<usize, VerificationError> {
    let raw = word(data, offset)?;
    if raw[..24].iter().any(|b| *b != 0) {
        return Err(malformed("offset or length exceeds addressable range"));
    }
    Ok(u64::from_be_bytes(raw[24..].try_into().expect("8 bytes")) as usize)
}

/// Reads a dynamic `bytes` value whose head word sits at `head_offset`.
fn dynamic_bytes(data: &[u8], head_offset: usize) -> Result<Vec<u8>, VerificationError> {
    let tail = word_as_usize(data, head_offset)?;
    let length = word_as_usize(data, tail)?;

    let start = tail
        .checked_add(32)
        .ok_or_else(|| malformed("offset overflow"))?;
    let end = start
        .checked_add(length)
        .ok_or_else(|| malformed("length overflow"))?;

    data.get(start..end)
        .ok_or_else(|| malformed("bytes extend past log data"))
        .map(<[u8]>::to_vec)
}

/// Decodes the non-indexed body of a `PacketSent` log.
///
/// All three parameters are non-indexed, so the entire tuple lives in `data`
/// and no topic parsing is needed beyond matching topic0.
pub fn decode_packet_sent(data: &[u8]) -> Result<PacketSent, VerificationError> {
    // Three head words: offset, offset, address.
    if data.len() < 96 {
        return Err(malformed("log data shorter than the parameter head"));
    }

    let encoded_payload = dynamic_bytes(data, 0)?;
    let options = dynamic_bytes(data, 32)?;

    let library_word = word(data, 64)?;
    if library_word[..12].iter().any(|b| *b != 0) {
        return Err(malformed("sendLibrary is not a left-padded address"));
    }
    let send_library: [u8; 20] = library_word[12..].try_into().expect("20 bytes");

    Ok(PacketSent {
        encoded_payload,
        options,
        send_library,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use verification_core::recompute::keccak256;

    /// Encodes `(bytes, bytes, address)` the way the EVM would, for round-tripping.
    fn encode(payload: &[u8], options: &[u8], library: [u8; 20]) -> Vec<u8> {
        fn pad32(value: usize) -> [u8; 32] {
            let mut out = [0u8; 32];
            out[24..].copy_from_slice(&(value as u64).to_be_bytes());
            out
        }
        fn tail(bytes: &[u8]) -> Vec<u8> {
            let mut out = pad32(bytes.len()).to_vec();
            out.extend_from_slice(bytes);
            // Pad to a 32-byte boundary.
            let remainder = bytes.len() % 32;
            if remainder != 0 {
                out.extend(std::iter::repeat_n(0u8, 32 - remainder));
            }
            out
        }

        let payload_tail = tail(payload);
        let options_tail = tail(options);

        let mut out = Vec::new();
        out.extend_from_slice(&pad32(96)); // offset of payload
        out.extend_from_slice(&pad32(96 + payload_tail.len())); // offset of options

        let mut library_word = [0u8; 32];
        library_word[12..].copy_from_slice(&library);
        out.extend_from_slice(&library_word);

        out.extend_from_slice(&payload_tail);
        out.extend_from_slice(&options_tail);
        out
    }

    /// The literal must equal the derived hash, or the listener matches nothing.
    #[test]
    fn topic0_matches_the_event_signature() {
        assert_eq!(
            keccak256(PACKET_SENT_SIGNATURE.as_bytes()),
            PACKET_SENT_TOPIC0
        );
    }

    #[test]
    fn decodes_a_well_formed_log() {
        let data = encode(b"encoded-packet-bytes", &[0x00, 0x03], [0xab; 20]);
        let decoded = decode_packet_sent(&data).unwrap();

        assert_eq!(decoded.encoded_payload, b"encoded-packet-bytes");
        assert_eq!(decoded.options, vec![0x00, 0x03]);
        assert_eq!(decoded.send_library, [0xab; 20]);
    }

    #[test]
    fn decodes_empty_dynamic_values() {
        let decoded = decode_packet_sent(&encode(&[], &[], [0x01; 20])).unwrap();
        assert!(decoded.encoded_payload.is_empty());
        assert!(decoded.options.is_empty());
    }

    #[test]
    fn rejects_data_shorter_than_the_head() {
        assert!(decode_packet_sent(&[0u8; 64]).is_err());
    }

    /// A crafted length must not become a huge allocation or a wrapped index.
    #[test]
    fn rejects_an_absurd_length() {
        let mut data = encode(b"abc", b"x", [0x01; 20]);
        // Overwrite the payload length word with u256::MAX.
        for byte in data[96..128].iter_mut() {
            *byte = 0xff;
        }

        assert!(decode_packet_sent(&data).is_err());
    }

    #[test]
    fn rejects_an_offset_past_the_end() {
        let mut data = encode(b"abc", b"x", [0x01; 20]);
        data[24..32].copy_from_slice(&u64::MAX.to_be_bytes());

        assert!(decode_packet_sent(&data).is_err());
    }

    #[test]
    fn rejects_bytes_extending_past_the_log() {
        let mut data = encode(b"abcdef", b"x", [0x01; 20]);
        // Claim a longer payload than the log actually carries.
        data[96..128].copy_from_slice(&{
            let mut w = [0u8; 32];
            w[24..].copy_from_slice(&9_999u64.to_be_bytes());
            w
        });

        assert!(decode_packet_sent(&data).is_err());
    }

    #[test]
    fn rejects_a_non_address_send_library() {
        let mut data = encode(b"abc", b"x", [0x01; 20]);
        data[64] = 0xff; // dirty the padding

        assert!(decode_packet_sent(&data).is_err());
    }

    /// Decoding must never panic, whatever the log body is.
    #[test]
    fn never_panics_on_arbitrary_input() {
        for len in 0..200usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let _ = decode_packet_sent(&data);
        }
    }
}
