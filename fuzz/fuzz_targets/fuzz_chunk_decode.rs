//! Fuzz target for `ant_protocol::chunk::ChunkMessage::decode`.
//!
//! `ChunkMessage::decode` is the universal wire-decode entry point: every
//! inbound byte string off a QUIC chunk stream is handed to this function
//! before any other processing. It must be robust to arbitrary,
//! attacker-controlled input — a panic or an unbounded allocation here is a
//! denial-of-service vector against every node in the network.
//!
//! This target drives the *production* entry point (not raw
//! `postcard::from_bytes`), so it exercises the `MAX_WIRE_MESSAGE_SIZE`
//! length guard in front of the postcard decode as well as serde's own
//! `cautious` pre-allocation limiting. The contract under test: `decode`
//! returns `Ok`/`Err` but never panics and never allocates unboundedly.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Result is intentionally discarded; we only assert the *absence* of a
    // panic / OOM on hostile input. A crash writes a reproducer into
    // `fuzz/artifacts/fuzz_chunk_decode/`.
    let _ = ant_protocol::chunk::ChunkMessage::decode(data);
});
