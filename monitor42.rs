// Local first-order Markov model. A one bit is a missed vote.
// Fit only on the prefix, then score the held-out eight observations.
#[no_mangle]
pub extern "C" fn miss_model42(window: u64, samples: u32) -> u32 {
    if !(32..=64).contains(&samples) {
        return 0;
    }
    let bit = |i: u32| ((window >> i) & 1) as usize;
    let mut transitions = [[1u64; 2]; 2];
    for i in 8..samples - 1 {
        transitions[bit(i + 1)][bit(i)] += 1;
    }
    // Probability of at least the observed number of misses conditional
    // on the last training observation. Fixed-point scale 10^12.
    let mut dist = [[0u64; 9]; 2];
    dist[bit(8)][0] = 1_000_000_000_000;
    for step in 0..8 {
        let mut next = [[0u64; 9]; 2];
        for state in 0..2 {
            let [a, b] = transitions[state];
            for misses in 0..=step {
                let mass = dist[state][misses];
                let missed = mass * b / (a + b);
                next[0][misses] += mass - missed;
                next[1][misses + 1] += missed;
            }
        }
        dist = next;
    }
    let k = (window & 255).count_ones() as usize;
    let tail: u64 = dist.iter().map(|row| row[k..].iter().sum::<u64>()).sum();
    (1_000_000 - tail / 1_000_000) as u32
}

#[test]
fn learns_vote_patterns42() {
    assert_eq!(miss_model42(255, 31), 0);
    assert_eq!(miss_model42(0, 64), 0);
    assert!(miss_model42(255, 64) > 990_000);
    assert!(miss_model42(u64::MAX, 64) < 200_000);
    assert!(miss_model42(0xaaaaaaaaaaaaaaaa, 64) < 500_000);
    assert_eq!(miss_model42(0, 65), 0);
}
