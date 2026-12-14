//! Phase 0 only. Both engines receive the same in-memory purchase fixture.
use serde_json::{Value, json};
use std::{hint::black_box, time::Instant};

pub fn purchase(amount: i64) -> Value {
    json!({
        "agent":"agent-a","grant":"grt_01","revoked":false,
        "used_calls":4,"budget_spent":40000,
        "context":{
            "args":{"supplier":"Supplier X"},
            "caller_kid":"key-1","manifest_sha256":"pin",
            "now":"2026-12-14T00:00:00Z","approved_step_ups":[],
            "cost":{"unit":"USD_CENTS","amount":amount},
            "wallet_labels":[],"agent_labels":[]
        }
    })
}

pub fn benchmark<T>(mut evaluate: impl FnMut(&Value) -> T) {
    let request = purchase(15000);
    for _ in 0..500 {
        black_box(evaluate(black_box(&request)));
    }
    let mut samples = Vec::with_capacity(10000);
    for _ in 0..10000 {
        let start = Instant::now();
        black_box(evaluate(black_box(&request)));
        samples.push(start.elapsed().as_nanos());
    }
    samples.sort_unstable();
    println!("n=10000 p50={} ns p99={} ns", samples[4999], samples[9899]);
}
