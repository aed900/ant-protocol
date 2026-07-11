# ant-protocol fuzz targets

Coverage-guided fuzzing for `ant-protocol`'s untrusted-input decode paths,
built with [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) +
libFuzzer. `ant-protocol` is the universal wire-decode crate — every inbound
byte off a QUIC chunk stream transits `ChunkMessage::decode`, and every
paying client's `payment_proof` transits the `rmp_serde` proof decoders — so
these are the most attacker-exposed functions in the tree.

These are **regression-prevention** assets: the paths are believed sound
today; the fuzzer guards against future changes reintroducing a panic or an
unbounded allocation on hostile input.

## Targets

| Target | Entry point | What it guards |
|---|---|---|
| `fuzz_chunk_decode` | `ant_protocol::chunk::ChunkMessage::decode` | postcard wire decode + `MAX_WIRE_MESSAGE_SIZE` guard |
| `fuzz_payment_proof` | `payment::proof::{detect_proof_type, deserialize_proof, deserialize_merkle_proof}` | tag dispatch + `rmp_serde` MessagePack decode |

## Running locally

```bash
cargo install cargo-fuzz          # one-time
cargo +nightly fuzz build         # build all targets (needs nightly + libFuzzer)

# Run a target (Ctrl-C to stop); reproducers land in fuzz/artifacts/<target>/
cargo +nightly fuzz run fuzz_chunk_decode
cargo +nightly fuzz run fuzz_payment_proof

# Bounded run (what CI does):
cargo +nightly fuzz run fuzz_chunk_decode -- -runs=100000 -max_total_time=60
```

This crate is `[workspace]`-isolated, so `cargo build`/`cargo test` at the
`ant-protocol` root do **not** compile it — it only builds under `cargo fuzz`.

## Seed corpus

`corpus/<target>/` holds checked-in seed inputs so the fuzzer starts from
valid-ish frames instead of random noise. Each file is raw input bytes (no
metadata — do not add README files inside `corpus/<target>/`, libFuzzer
would treat them as inputs).

`fuzz_chunk_decode` seeds are minimal valid postcard encodings of
representative `ChunkMessage` variants:

| File | `ChunkMessage` |
|---|---|
| `get_request` | `{ request_id: 7, GetRequest{ address: [0xCD;32] } }` |
| `quote_request` | `{ request_id: 1, QuoteRequest{ [0x34;32], data_size: 1024, data_type: 0 } }` |
| `put_response_success` | `{ request_id: 99, PutResponse(Success{ [0xEF;32] }) }` |
| `put_request` | `{ request_id: 42, PutRequest{ [0xAB;32], content: 1..=5, payment_proof: None } }` |

`fuzz_payment_proof` seeds are the version-tag prefixes and an unknown tag:
`tag_single_node` (`0x01`), `tag_merkle` (`0x02`), `tag_unknown` (`0xFF`),
`tag_single_node_nil` (`0x01 0xC0` = tag + MessagePack nil).

To grow the corpus from the crate's own encoders (recommended — guarantees
byte-accuracy), dump real encodings from the existing unit tests. For
example, adapting `src/chunk.rs`'s roundtrip tests:

```rust
// one-off helper: writes a real ChunkMessage encoding to the corpus
let msg = ChunkMessage { request_id: 42, body: /* any variant */ };
std::fs::write("fuzz/corpus/fuzz_chunk_decode/put_request_real",
               msg.encode().unwrap()).unwrap();
```

and likewise `serialize_single_node_proof` / `serialize_merkle_proof` from
`src/payment/proof.rs` for `fuzz_payment_proof`. Even without extra seeds,
libFuzzer discovers structure on its own; the seeds only accelerate it.

## CI

`.github/workflows/ci.yml` runs a bounded, **non-blocking** (`continue-on-
error`) `fuzz-smoke` job that builds both targets and runs each for at most
60 s / 100k iterations. It surfaces regressions without gating merges on a
stochastic run; promote it to a required check (or a longer scheduled run)
once the corpus matures.
