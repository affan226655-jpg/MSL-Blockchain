// Reproducible execution-only stress. This imports the actual Rust shard kernel.
include!("engine.rs");
use std::sync::mpsc::sync_channel;
use std::time::Instant;

fn main() {
    // Keep the historical full run as the default; allow a reproducible
    // bounded smoke workload on development machines.
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => {
            for total in [1_000_000u64, 10_000_000] {
                stress(total)
            }
        }
        [flag, count] if flag == "--count" => {
            let total = count.parse::<u64>().expect("count must be an integer");
            assert!((1..=10_000_000).contains(&total), "count must be 1–10000000");
            stress(total)
        }
        _ => panic!("usage: stress-run [--count N]"),
    }
}
fn stress(total: u64) {
    let mut balances = [100_000_000_000u64; 64];
    let mut nonces = [0u64; 64];
    let mut burn = 0u64;
    let mut cross = 0u64;
    let mut senders = Vec::new();
    let mut receivers = Vec::new();
    let mut workers = Vec::new();
    type Job = Vec<(usize, Entry)>;
    for lane in 0..8 {
        let (tx, rx) = sync_channel::<(u32, Job)>(1);
        let (done, result) = sync_channel::<Job>(1);
        workers.push(std::thread::spawn(move || {
            let mut ops = Vec::with_capacity(64);
            while let Ok((lanes, mut batch)) = rx.recv() {
                ops.clear();
                ops.extend(batch.iter().map(|x| x.1));
                prepare(lane, lanes, 100, &mut ops).unwrap();
                for (entry, op) in batch.iter_mut().zip(&ops) {
                    entry.1 = *op
                }
                done.send(batch).unwrap();
            }
        }));
        senders.push(tx);
        receivers.push(result);
    }
    let start = Instant::now();
    let mut jobs: Vec<Job> = (0..8).map(|_| Vec::with_capacity(64)).collect();
    let mut lanes = 2;
    let mut quiet = 0;
    let mut blocks = 0;
    let mut remaining = total;
    let mut splits = 0;
    let mut merges = 0;
    while remaining > 0 {
        let width = remaining.min(if blocks % 1024 < 4 { 1 } else { 32 }) as usize;
        for a in 0..width {
            let b = 32 + (a + blocks + 1) % 32;
            let amount = 1 + ((blocks * 31 + a * 7) % 1000) as u64;
            let from = msl_shard(a as u32, lanes) as usize;
            let to = msl_shard(b as u32, lanes) as usize;
            cross += (from != to) as u64;
            jobs[from].push((
                a,
                Entry {
                    prefix: a as u64,
                    before: balances[a],
                    nonce: nonces[a],
                    requested: nonces[a],
                    amount,
                    fee: 100,
                    debit: 1,
                    ..Default::default()
                },
            ));
            jobs[to].push((
                b,
                Entry {
                    prefix: b as u64,
                    before: balances[b],
                    nonce: nonces[b],
                    amount,
                    ..Default::default()
                },
            ));
        }
        let mut sent = 0;
        for i in 0..lanes as usize {
            if !jobs[i].is_empty() {
                senders[i]
                    .send((lanes, std::mem::take(&mut jobs[i])))
                    .unwrap();
                sent |= 1 << i;
            }
        }
        for i in 0..lanes as usize {
            if sent & (1 << i) != 0 {
                jobs[i] = receivers[i].recv().unwrap()
            }
        }
        // Publish only when all touched shards have prepared successfully.
        let mut delta = 0i128;
        for batch in jobs.iter_mut() {
            for (id, e) in batch.drain(..) {
                assert_eq!(balances[id], e.before);
                assert_eq!(nonces[id], e.nonce);
                balances[id] = e.after;
                nonces[id] = e.next;
                delta += e.before as i128 - e.after as i128;
            }
        }
        assert_eq!(delta, 100 * width as i128);
        burn += 100 * width as u64;
        remaining -= width as u64;
        blocks += 1;
        let code = msl_layout(lanes, quiet, width as u32);
        let next = code & 255;
        splits += usize::from(next > lanes);
        merges += usize::from(next < lanes);
        lanes = next;
        quiet = code >> 8;
    }
    let seconds = start.elapsed().as_secs_f64();
    drop(senders);
    for w in workers {
        w.join().unwrap()
    }
    assert_eq!(nonces.iter().sum::<u64>(), total);
    assert_eq!(balances.iter().sum::<u64>() + burn, 64 * 100_000_000_000);
    assert_eq!(burn, total * 100);
    println!("transfers={total} cross_shard={cross} batches={blocks} splits={splits} merges={merges} seconds={seconds:.3} core_transfers_per_second={:.0} balance_and_nonce_checks=PASS",total as f64/seconds);
}
