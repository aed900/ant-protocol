//! Fuzz target for the tag-dispatched payment-proof decoders in
//! `ant_protocol::payment::proof`.
//!
//! `payment_proof` bytes ride on `ChunkPutRequest` and originate from
//! arbitrary paying clients, so the `rmp_serde` (MessagePack) decoders that
//! parse them are directly attacker-exposed. The tag byte selects the
//! decoder; both branches plus the tag sniffer are driven here so the fuzzer
//! explores every dispatch path:
//!
//! - `detect_proof_type`    — first-byte version-tag sniff.
//! - `deserialize_proof`    — single-node `PaymentProof` (rmp_serde).
//! - `deserialize_merkle_proof` — `MerklePaymentProof` (rmp_serde).
//!
//! Contract under test: each function returns `Ok`/`Err`/`Option` on
//! arbitrary input and never panics or allocates unboundedly.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Tag sniffer: pure, must never panic on any slice (incl. empty).
    let _ = ant_protocol::payment::proof::detect_proof_type(data);

    // Both MessagePack decoders. Each internally checks the leading version
    // tag before handing the remainder to rmp_serde, so feeding the same
    // bytes to both lets the fuzzer reach whichever branch the tag selects.
    let _ = ant_protocol::payment::proof::deserialize_proof(data);
    let _ = ant_protocol::payment::proof::deserialize_merkle_proof(data);
});
