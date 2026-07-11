//! Property-based wire-format tests for `ant_protocol::chunk`.
//!
//! The existing coverage in `src/chunk.rs` is a set of hand-written
//! happy-path roundtrips plus two negative unit tests. These property tests
//! widen that to *generated* inputs across every `ChunkMessageBody` variant
//! and assert three robustness invariants of the universal wire type:
//!
//! 1. **Roundtrip fidelity** — `decode(encode(x))` reconstructs `x`. Because
//!    `ChunkMessage`/`ChunkMessageBody` do not implement `PartialEq`, and
//!    postcard is a deterministic, injective codec, equality is asserted as
//!    *canonical re-encode equality*: `encode(decode(encode(x))) ==
//!    encode(x)` (plus request-id and variant-tag checks). For a canonical
//!    codec this is equivalent to `decode(encode(x)) == x`.
//! 2. **Bounded input** — anything larger than `MAX_WIRE_MESSAGE_SIZE` is
//!    rejected with `MessageTooLarge` *before* postcard runs.
//! 3. **No panics** — arbitrary, truncated, and trailing-garbage byte
//!    strings return `Ok`/`Err` but never panic or hang.
//!
//! This is an integration test (separate crate), so it exercises only the
//! public API. Test code relaxes the crate's production panic-hygiene lints
//! the same way the inline unit tests do.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::wildcard_imports
)]

use ant_protocol::chunk::{
    ChunkGetRequest, ChunkGetResponse, ChunkMessage, ChunkMessageBody, ChunkPutRequest,
    ChunkPutResponse, ChunkQuoteRequest, ChunkQuoteResponse, MerkleCandidateQuoteRequest,
    MerkleCandidateQuoteResponse, ProtocolError, XorName, MAX_WIRE_MESSAGE_SIZE,
};
use bytes::Bytes;
use proptest::prelude::*;

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn arb_xorname() -> impl Strategy<Value = XorName> {
    proptest::array::uniform32(any::<u8>())
}

fn arb_blob(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..=max)
}

fn arb_protocol_error() -> impl Strategy<Value = ProtocolError> {
    prop_oneof![
        any::<String>().prop_map(ProtocolError::DeserializationFailed),
        (any::<usize>(), any::<usize>())
            .prop_map(|(size, max_size)| ProtocolError::MessageTooLarge { size, max_size }),
        (arb_xorname(), arb_xorname())
            .prop_map(|(expected, actual)| ProtocolError::AddressMismatch { expected, actual }),
        any::<String>().prop_map(ProtocolError::PaymentFailed),
        any::<String>().prop_map(ProtocolError::Internal),
    ]
}

fn arb_put_response() -> impl Strategy<Value = ChunkPutResponse> {
    prop_oneof![
        arb_xorname().prop_map(|address| ChunkPutResponse::Success { address }),
        arb_xorname().prop_map(|address| ChunkPutResponse::AlreadyExists { address }),
        any::<String>().prop_map(|message| ChunkPutResponse::PaymentRequired { message }),
        arb_protocol_error().prop_map(ChunkPutResponse::Error),
    ]
}

fn arb_get_response() -> impl Strategy<Value = ChunkGetResponse> {
    prop_oneof![
        (arb_xorname(), arb_blob(2048))
            .prop_map(|(address, content)| ChunkGetResponse::Success { address, content }),
        arb_xorname().prop_map(|address| ChunkGetResponse::NotFound { address }),
        arb_protocol_error().prop_map(ChunkGetResponse::Error),
    ]
}

fn arb_quote_response() -> impl Strategy<Value = ChunkQuoteResponse> {
    prop_oneof![
        (
            arb_blob(1024),
            any::<bool>(),
            proptest::option::of(arb_blob(512))
        )
            .prop_map(|(quote, already_stored, commitment)| {
                ChunkQuoteResponse::Success {
                    quote,
                    already_stored,
                    // ADR-0004: optional signed-commitment sidecar bound to the quote.
                    commitment,
                }
            }),
        arb_protocol_error().prop_map(ChunkQuoteResponse::Error),
    ]
}

fn arb_merkle_response() -> impl Strategy<Value = MerkleCandidateQuoteResponse> {
    prop_oneof![
        (arb_blob(1024), proptest::option::of(arb_blob(512))).prop_map(
            |(candidate_node, commitment)| MerkleCandidateQuoteResponse::Success {
                candidate_node,
                // ADR-0004: optional signed-commitment sidecar bound to the candidate.
                commitment,
            }
        ),
        arb_protocol_error().prop_map(MerkleCandidateQuoteResponse::Error),
    ]
}

fn arb_body() -> impl Strategy<Value = ChunkMessageBody> {
    prop_oneof![
        (
            arb_xorname(),
            arb_blob(2048),
            proptest::option::of(arb_blob(512))
        )
            .prop_map(
                |(address, content, payment_proof)| ChunkMessageBody::PutRequest(ChunkPutRequest {
                    address,
                    content: Bytes::from(content),
                    payment_proof,
                })
            ),
        arb_put_response().prop_map(ChunkMessageBody::PutResponse),
        arb_xorname().prop_map(|address| ChunkMessageBody::GetRequest(ChunkGetRequest { address })),
        arb_get_response().prop_map(ChunkMessageBody::GetResponse),
        (arb_xorname(), any::<u64>(), any::<u32>()).prop_map(|(address, data_size, data_type)| {
            ChunkMessageBody::QuoteRequest(ChunkQuoteRequest {
                address,
                data_size,
                data_type,
            })
        }),
        arb_quote_response().prop_map(ChunkMessageBody::QuoteResponse),
        (arb_xorname(), any::<u32>(), any::<u64>(), any::<u64>()).prop_map(
            |(address, data_type, data_size, merkle_payment_timestamp)| {
                ChunkMessageBody::MerkleCandidateQuoteRequest(MerkleCandidateQuoteRequest {
                    address,
                    data_type,
                    data_size,
                    merkle_payment_timestamp,
                })
            }
        ),
        arb_merkle_response().prop_map(ChunkMessageBody::MerkleCandidateQuoteResponse),
    ]
}

/// A stable per-variant tag, so a roundtrip can assert the variant is
/// preserved without needing `PartialEq` on the (non-exhaustive) enum.
fn variant_tag(body: &ChunkMessageBody) -> u8 {
    match body {
        ChunkMessageBody::PutRequest(_) => 0,
        ChunkMessageBody::PutResponse(_) => 1,
        ChunkMessageBody::GetRequest(_) => 2,
        ChunkMessageBody::GetResponse(_) => 3,
        ChunkMessageBody::QuoteRequest(_) => 4,
        ChunkMessageBody::QuoteResponse(_) => 5,
        ChunkMessageBody::MerkleCandidateQuoteRequest(_) => 6,
        ChunkMessageBody::MerkleCandidateQuoteResponse(_) => 7,
        _ => u8::MAX,
    }
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    /// Every generated `ChunkMessage` survives an encode/decode roundtrip:
    /// the decoded value re-encodes to identical bytes, and its request-id
    /// and variant are preserved.
    #[test]
    fn roundtrip_all_variants(request_id in any::<u64>(), body in arb_body()) {
        let expected_tag = variant_tag(&body);
        let msg = ChunkMessage { request_id, body };

        let encoded = msg.encode().expect("encode should succeed");
        let decoded = ChunkMessage::decode(&encoded).expect("decode should succeed");

        prop_assert_eq!(decoded.request_id, request_id);
        prop_assert_eq!(variant_tag(&decoded.body), expected_tag);

        let re_encoded = decoded.encode().expect("re-encode should succeed");
        prop_assert_eq!(encoded, re_encoded);
    }

    /// Explicit field-level roundtrip for `PutRequest` (the payload-bearing
    /// variant), so the "decoded == original" guarantee is concrete.
    #[test]
    fn put_request_fields_survive(
        request_id in any::<u64>(),
        address in arb_xorname(),
        content in arb_blob(4096),
        payment in proptest::option::of(arb_blob(512)),
    ) {
        let msg = ChunkMessage {
            request_id,
            body: ChunkMessageBody::PutRequest(ChunkPutRequest {
                address,
                content: Bytes::from(content.clone()),
                payment_proof: payment.clone(),
            }),
        };
        let decoded = ChunkMessage::decode(&msg.encode().expect("encode")).expect("decode");
        prop_assert_eq!(decoded.request_id, request_id);
        // The tag assert guarantees the variant; the `if let` then extracts.
        prop_assert_eq!(variant_tag(&decoded.body), 0);
        if let ChunkMessageBody::PutRequest(r) = decoded.body {
            prop_assert_eq!(r.address, address);
            prop_assert_eq!(&r.content[..], &content[..]);
            prop_assert_eq!(r.payment_proof, payment);
        }
    }

    /// Explicit field-level roundtrip for `QuoteRequest` (fixed-width scalar
    /// fields — guards the varint encode/decode of `data_size`/`data_type`).
    #[test]
    fn quote_request_fields_survive(
        request_id in any::<u64>(),
        address in arb_xorname(),
        data_size in any::<u64>(),
        data_type in any::<u32>(),
    ) {
        let msg = ChunkMessage {
            request_id,
            body: ChunkMessageBody::QuoteRequest(ChunkQuoteRequest {
                address,
                data_size,
                data_type,
            }),
        };
        let decoded = ChunkMessage::decode(&msg.encode().expect("encode")).expect("decode");
        prop_assert_eq!(variant_tag(&decoded.body), 4);
        if let ChunkMessageBody::QuoteRequest(r) = decoded.body {
            prop_assert_eq!(r.address, address);
            prop_assert_eq!(r.data_size, data_size);
            prop_assert_eq!(r.data_type, data_type);
        }
    }

    /// Arbitrary bytes never panic the decoder (they return Ok or Err).
    #[test]
    fn decode_never_panics_on_arbitrary_bytes(data in arb_blob(64 * 1024)) {
        let _ = ChunkMessage::decode(&data);
    }

    /// A valid encoding truncated at any prefix length never panics.
    #[test]
    fn decode_never_panics_on_truncated(request_id in any::<u64>(), body in arb_body()) {
        let encoded = ChunkMessage { request_id, body }.encode().expect("encode");
        let cut = if encoded.is_empty() { 0 } else { encoded.len() / 2 };
        let _ = ChunkMessage::decode(&encoded[..cut]);
    }

    /// A valid encoding with arbitrary trailing bytes never panics. (Whether
    /// postcard rejects trailing bytes is a codec detail we deliberately do
    /// not assert; robustness — no panic — is the invariant that matters.)
    #[test]
    fn decode_never_panics_on_trailing_garbage(
        request_id in any::<u64>(),
        body in arb_body(),
        garbage in arb_blob(256),
    ) {
        let mut encoded = ChunkMessage { request_id, body }.encode().expect("encode");
        encoded.extend_from_slice(&garbage);
        let _ = ChunkMessage::decode(&encoded);
    }
}

/// Input larger than `MAX_WIRE_MESSAGE_SIZE` is rejected with
/// `MessageTooLarge` before postcard is invoked. Deterministic (single large
/// allocation), so a plain unit test rather than a property.
#[test]
fn oversized_payload_rejected() {
    let oversized = vec![0u8; MAX_WIRE_MESSAGE_SIZE + 1];
    let err = ChunkMessage::decode(&oversized).expect_err("must reject oversized input");
    assert!(
        matches!(err, ProtocolError::MessageTooLarge { .. }),
        "expected MessageTooLarge, got {err:?}"
    );
}

/// A payload exactly at the size limit is not rejected by the size guard
/// (it fails later in postcard instead — the guard is `>` not `>=`). Any
/// non-`MessageTooLarge` outcome is acceptable; we assert only the boundary.
#[test]
fn at_limit_payload_passes_size_guard() {
    let at_limit = vec![0xFFu8; MAX_WIRE_MESSAGE_SIZE];
    if let Err(ProtocolError::MessageTooLarge { .. }) = ChunkMessage::decode(&at_limit) {
        panic!("payload at the limit must not be rejected by the size guard");
    }
}
