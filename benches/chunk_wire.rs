//! Criterion micro-benchmarks for the `ChunkMessage` wire hot path.
//!
//! `ChunkMessage::encode` / `::decode` sit on every chunk transfer, so an
//! accidental allocation or codec regression here taxes the whole network.
//! This bench measures encode and decode throughput across representative
//! payload sizes (empty, 1 KiB, 64 KiB, 1 MiB) using a `PutRequest` — the
//! payload-bearing variant.
//!
//! Run with `cargo bench`. Bench code relaxes the crate's production
//! panic-hygiene lints, as the inline unit tests do; `missing_docs` is
//! allowed because the `criterion_group!` / `criterion_main!` macros expand
//! to undocumented public harness items.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::wildcard_imports,
    missing_docs
)]

use ant_protocol::chunk::{ChunkMessage, ChunkMessageBody, ChunkPutRequest};
use bytes::Bytes;
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

const SIZES: [usize; 4] = [0, 1024, 64 * 1024, 1024 * 1024];

fn make_put(size: usize) -> ChunkMessage {
    ChunkMessage {
        request_id: 1,
        body: ChunkMessageBody::PutRequest(ChunkPutRequest {
            address: [0xAB; 32],
            content: Bytes::from(vec![0u8; size]),
            payment_proof: None,
        }),
    }
}

fn bench_encode(c: &mut Criterion) {
    let mut group = c.benchmark_group("chunk_encode");
    for size in SIZES {
        let msg = make_put(size);
        group.throughput(Throughput::Bytes(
            u64::try_from(size).expect("size fits u64"),
        ));
        group.bench_with_input(BenchmarkId::from_parameter(size), &msg, |b, m| {
            b.iter(|| black_box(m.encode().expect("encode should succeed")));
        });
    }
    group.finish();
}

fn bench_decode(c: &mut Criterion) {
    let mut group = c.benchmark_group("chunk_decode");
    for size in SIZES {
        let encoded = make_put(size).encode().expect("encode should succeed");
        group.throughput(Throughput::Bytes(
            u64::try_from(encoded.len()).expect("len fits u64"),
        ));
        group.bench_with_input(BenchmarkId::from_parameter(size), &encoded, |b, e| {
            b.iter(|| {
                black_box(ChunkMessage::decode(black_box(e)).expect("decode should succeed"))
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_encode, bench_decode);
criterion_main!(benches);
