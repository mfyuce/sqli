// R2-5(a) empirical bench: HashSet vs Cuckoo vs Bloom
//
// Loads N synthetic 32-byte fingerprints, inserts each into three
// membership structures, then measures:
//  - memory: process RSS delta (Linux /proc/self/status)
//  - hit-lookup latency (per-call, averaged over many probes)
//  - miss-lookup latency (per-call on unseen 32-byte keys)
//  - empirical false-allow rate (for probabilistic backends)
//
// Output: bench/data/membership_bench_results.json
//
// Run at two scales:
//   cargo run --release -- --n 1270000  --out current.json
//   cargo run --release -- --n 25000000 --out mature.json

use ahash::AHashSet;
use cuckoofilter::CuckooFilter;
use rand::{RngCore, SeedableRng};
use rand::rngs::StdRng;
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::time::Instant;

// ---------- Manual Bloom filter ----------

struct Bloom {
    bits: Vec<u64>,
    m: usize, // # bits
    k: usize, // # hash functions
}

impl Bloom {
    fn new_for(n: usize, target_eps: f64, k_target: usize) -> Self {
        // m = -n ln(eps) / (ln 2)^2 -- optimal, not rounded to power of 2.
        // We use modulo for indexing (slower than bitmask, honest measurement).
        let m = (-(n as f64) * target_eps.ln() / (2f64.ln()).powi(2)).ceil() as usize;
        let m = m.max(64);
        let words = m / 64 + 1;
        Self {
            bits: vec![0u64; words],
            m,
            k: k_target,
        }
    }

    #[inline(always)]
    fn hashes(&self, key: &[u8; 32]) -> (u64, u64) {
        // Use two independent hashes (double hashing trick).
        let mut h1 = DefaultHasher::new();
        h1.write(key);
        let a = h1.finish();
        let mut h2 = DefaultHasher::new();
        h2.write(&[0xA5u8]);
        h2.write(key);
        let b = h2.finish();
        (a, b)
    }

    #[inline(always)]
    fn insert(&mut self, key: &[u8; 32]) {
        let (a, b) = self.hashes(key);
        for i in 0..self.k {
            let bit = (a.wrapping_add((i as u64).wrapping_mul(b))) as usize % self.m;
            self.bits[bit / 64] |= 1u64 << (bit % 64);
        }
    }

    #[inline(always)]
    fn contains(&self, key: &[u8; 32]) -> bool {
        let (a, b) = self.hashes(key);
        for i in 0..self.k {
            let bit = (a.wrapping_add((i as u64).wrapping_mul(b))) as usize % self.m;
            if self.bits[bit / 64] & (1u64 << (bit % 64)) == 0 {
                return false;
            }
        }
        true
    }

    fn memory_bytes(&self) -> usize {
        self.bits.len() * 8
    }
}

// ---------- RSS measurement ----------

fn rss_kb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let nums: Vec<&str> = rest.split_whitespace().collect();
            return nums.first().and_then(|x| x.parse().ok());
        }
    }
    None
}

// ---------- Helpers ----------

fn fmt_bytes(b: u64) -> String {
    if b > 1_073_741_824 {
        format!("{:.2} GB", b as f64 / 1_073_741_824.0)
    } else if b > 1_048_576 {
        format!("{:.2} MB", b as f64 / 1_048_576.0)
    } else if b > 1024 {
        format!("{:.2} KB", b as f64 / 1024.0)
    } else {
        format!("{} B", b)
    }
}

fn fmt_ns(ns: f64) -> String {
    if ns > 1000.0 {
        format!("{:.3} µs", ns / 1000.0)
    } else {
        format!("{:.1} ns", ns)
    }
}

#[derive(Serialize)]
struct BackendResult {
    backend: String,
    insert_total_ms: f64,
    hit_lookup_ns_avg: f64,
    miss_lookup_ns_avg: f64,
    rss_delta_bytes: u64,
    structural_memory_bytes: Option<u64>,
    empirical_false_allow_rate: Option<f64>,
}

#[derive(Serialize)]
struct BenchResult {
    n: usize,
    seed: u64,
    lookups_per_test: usize,
    backends: Vec<BackendResult>,
}

// ---------- Main bench ----------

fn parse_args() -> (usize, String, u64, usize) {
    let mut args = std::env::args().skip(1);
    let mut n: usize = 1_270_000;
    let mut out = String::from("bench/data/membership_bench_results.json");
    let mut seed: u64 = 42;
    let mut probes: usize = 1_000_000;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--n" => n = args.next().unwrap().parse().unwrap(),
            "--out" => out = args.next().unwrap(),
            "--seed" => seed = args.next().unwrap().parse().unwrap(),
            "--probes" => probes = args.next().unwrap().parse().unwrap(),
            _ => panic!("unknown arg {a}"),
        }
    }
    (n, out, seed, probes)
}

fn gen_fingerprints(n: usize, seed: u64) -> Vec<[u8; 32]> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let mut k = [0u8; 32];
        rng.fill_bytes(&mut k);
        out.push(k);
    }
    out
}

fn time_lookups<F: Fn(&[u8; 32]) -> bool>(keys: &[[u8; 32]], probes: usize, f: F) -> (f64, u64) {
    let mut hits: u64 = 0;
    let start = Instant::now();
    for i in 0..probes {
        let k = &keys[i % keys.len()];
        if f(k) {
            hits += 1;
        }
    }
    let elapsed = start.elapsed().as_nanos() as f64;
    (elapsed / probes as f64, hits)
}

fn main() {
    let (n, out_path, seed, probes) = parse_args();

    eprintln!("=== R2-5(a) membership bench ===");
    eprintln!("n = {n}, seed = {seed}, probes = {probes}");
    eprintln!();

    eprintln!("Generating {n} fingerprints + {probes} miss-probes...");
    let inserts = gen_fingerprints(n, seed);
    let miss_probes = gen_fingerprints(probes.min(1_000_000), seed.wrapping_add(1));
    eprintln!("  done.");

    let mut results: Vec<BackendResult> = Vec::new();

    // ---------- HashSet ----------
    {
        eprintln!("\n[HashSet<[u8;32]>] (ahash)");
        let rss_before = rss_kb().unwrap_or(0);
        let t0 = Instant::now();
        let mut hs: AHashSet<[u8; 32]> = AHashSet::with_capacity(n);
        for k in &inserts {
            hs.insert(*k);
        }
        let insert_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let rss_after = rss_kb().unwrap_or(0);
        let rss_delta = (rss_after.saturating_sub(rss_before)) * 1024;

        // hit lookups
        let (hit_ns, hits) = time_lookups(&inserts, probes, |k| hs.contains(k));
        // miss lookups
        let (miss_ns, miss_hits) = time_lookups(&miss_probes, probes, |k| hs.contains(k));
        // SwissTable layout (hashbrown, used by ahash): one 1-byte control
        // tag per slot plus the slot itself (32-byte key, no value).  Pad
        // for the trailing duplicated control group used for SIMD lookahead
        // (16 extra bytes).  hs.capacity() returns the number of items the
        // table can hold before resizing, which after with_capacity(n) and
        // n insertions equals the live slot count at load-factor 7/8.
        let slot_count = (hs.capacity() as u64).saturating_mul(8) / 7;
        let structural_bytes = slot_count.saturating_mul(33).saturating_add(16);
        eprintln!("  insert: {:.0} ms", insert_ms);
        eprintln!("  RSS delta: {} ({} KB)", fmt_bytes(rss_delta), rss_delta / 1024);
        eprintln!("  structural: {} ({} bits/entry)",
            fmt_bytes(structural_bytes),
            (structural_bytes as f64 * 8.0) / (n as f64));
        eprintln!("  hit lookup avg: {} (hits/probes={}/{})", fmt_ns(hit_ns), hits, probes);
        eprintln!("  miss lookup avg: {} (false-hits={}/{})", fmt_ns(miss_ns), miss_hits, probes);
        results.push(BackendResult {
            backend: format!("HashSet<[u8;32]>"),
            insert_total_ms: insert_ms,
            hit_lookup_ns_avg: hit_ns,
            miss_lookup_ns_avg: miss_ns,
            rss_delta_bytes: rss_delta,
            structural_memory_bytes: Some(structural_bytes),
            empirical_false_allow_rate: Some(miss_hits as f64 / probes as f64),
        });
        drop(hs);
    }

    // ---------- Cuckoo (cuckoofilter crate) ----------
    // The cuckoofilter Rust crate uses fixed 8-bit fingerprints with 4-slot
    // buckets. Higher capacity hint => more buckets => lower load factor =>
    // fewer false-allow collisions; structural memory grows linearly.
    // Use two capacity hints (n*1.5 and n*3.0) to expose this trade-off.
    for &(name, capacity_mult) in &[("Cuckoo (8-bit fp, capacity=1.5n)", 1.5_f64), ("Cuckoo (8-bit fp, capacity=3.0n)", 3.0_f64)] {
        let target_bits = capacity_mult * 8.0;
        let _ = target_bits;
        eprintln!("\n[{name}]");
        let rss_before = rss_kb().unwrap_or(0);
        let target_capacity = ((n as f64) * capacity_mult).ceil() as usize;
        let t0 = Instant::now();
        let mut cf: CuckooFilter<DefaultHasher> = CuckooFilter::with_capacity(target_capacity);
        let mut insert_failures = 0;
        for k in &inserts {
            if cf.add(k).is_err() {
                insert_failures += 1;
            }
        }
        let insert_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let rss_after = rss_kb().unwrap_or(0);
        let rss_delta = (rss_after.saturating_sub(rss_before)) * 1024;
        let mem_bytes = cf.memory_usage();
        let (hit_ns, hits) = time_lookups(&inserts, probes, |k| cf.contains(k));
        let (miss_ns, miss_hits) = time_lookups(&miss_probes, probes, |k| cf.contains(k));
        let fp_rate = miss_hits as f64 / probes as f64;
        eprintln!("  insert: {:.0} ms (failures: {})", insert_ms, insert_failures);
        eprintln!("  structural memory: {} ({:.2} bits/entry)", fmt_bytes(mem_bytes as u64), (mem_bytes as f64 * 8.0) / n as f64);
        eprintln!("  RSS delta: {} ({} KB)", fmt_bytes(rss_delta), rss_delta / 1024);
        eprintln!("  hit lookup avg: {} (hits/probes={}/{})", fmt_ns(hit_ns), hits, probes);
        eprintln!("  miss lookup avg: {} (false-allow rate {:.6}%)", fmt_ns(miss_ns), fp_rate * 100.0);
        results.push(BackendResult {
            backend: name.to_string(),
            insert_total_ms: insert_ms,
            hit_lookup_ns_avg: hit_ns,
            miss_lookup_ns_avg: miss_ns,
            rss_delta_bytes: rss_delta,
            structural_memory_bytes: Some(mem_bytes as u64),
            empirical_false_allow_rate: Some(fp_rate),
        });
        drop(cf);
    }

    // ---------- Bloom k=20, eps=1e-6 ----------
    {
        let target_eps = 1e-6;
        let k = 20;
        eprintln!("\n[Bloom k={k}, eps={target_eps}]");
        let rss_before = rss_kb().unwrap_or(0);
        let t0 = Instant::now();
        let mut bf = Bloom::new_for(n, target_eps, k);
        for key in &inserts {
            bf.insert(key);
        }
        let insert_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let rss_after = rss_kb().unwrap_or(0);
        let rss_delta = (rss_after.saturating_sub(rss_before)) * 1024;
        let mem = bf.memory_bytes() as u64;
        let (hit_ns, hits) = time_lookups(&inserts, probes, |k| bf.contains(k));
        let (miss_ns, miss_hits) = time_lookups(&miss_probes, probes, |k| bf.contains(k));
        let fp_rate = miss_hits as f64 / probes as f64;
        eprintln!("  insert: {:.0} ms", insert_ms);
        eprintln!("  structural memory: {} ({:.2} bits/entry, m={} bits)", fmt_bytes(mem), (mem as f64 * 8.0) / n as f64, bf.m);
        eprintln!("  RSS delta: {} ({} KB)", fmt_bytes(rss_delta), rss_delta / 1024);
        eprintln!("  hit lookup avg: {} (hits/probes={}/{})", fmt_ns(hit_ns), hits, probes);
        eprintln!("  miss lookup avg: {} (false-allow rate {:.6}%)", fmt_ns(miss_ns), fp_rate * 100.0);
        results.push(BackendResult {
            backend: format!("Bloom k={k} eps=1e-6"),
            insert_total_ms: insert_ms,
            hit_lookup_ns_avg: hit_ns,
            miss_lookup_ns_avg: miss_ns,
            rss_delta_bytes: rss_delta,
            structural_memory_bytes: Some(mem),
            empirical_false_allow_rate: Some(fp_rate),
        });
    }

    let res = BenchResult { n, seed, lookups_per_test: probes, backends: results };
    let json = serde_json::to_string_pretty(&res).unwrap();
    std::fs::write(&out_path, json).unwrap();
    eprintln!("\nWritten: {}", out_path);
}
