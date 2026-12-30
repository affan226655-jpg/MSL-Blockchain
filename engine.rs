mod monitor42;
mod scan40;
mod capacity39;
mod poes;
#[cfg(not(test))] mod storage9;
// MSL uses decimal strings at the API boundary and integer base units internally.
const MAX_MONEY: u64 = 999_999_999_999_999_999;
const MAX_NONCE: u64 = 9_007_199_254_740_991;

#[repr(C)]
#[derive(Default, Debug, PartialEq)]
pub struct Change {
    debit: u64,
    credit: u64,
    nonce: u64,
}

fn transition(
    from: u64,
    to: u64,
    current: u64,
    requested: u64,
    value: u64,
    fee: u64,
    minimum: u64,
) -> Result<Change, i32> {
    if value == 0 || [from, to, value].iter().any(|&x| x > MAX_MONEY) {
        return Err(1);
    }
    if !((100..=100000).contains(&minimum) && (minimum..=100000).contains(&fee) || matches!(minimum, 200000 | 500000 | 1000000) && fee == minimum) {
        return Err(2);
    }
    if current != requested || current >= MAX_NONCE {
        return Err(3);
    }
    let total = value.checked_add(fee).ok_or(4)?;
    let debit = from.checked_sub(total).ok_or(4)?;
    let credit = to.checked_add(value).filter(|v| *v <= MAX_MONEY).ok_or(5)?;
    Ok(Change {
        debit,
        credit,
        nonce: current + 1,
    })
}

// The Go caller provides one exclusive writable Change for this call.
// Pointers are never retained. Failed transitions do not write any bytes.
#[no_mangle]
pub unsafe extern "C" fn msl_transition(
    from: u64,
    to: u64,
    current: u64,
    requested: u64,
    value: u64,
    fee: u64,
    minimum: u64,
    out: *mut Change,
) -> i32 {
    if out.is_null() {
        return 6;
    }
    match transition(from, to, current, requested, value, fee, minimum) {
        Ok(change) => {
            unsafe { out.write(change) };
            0
        }
        Err(code) => code,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_spend() {
        assert_eq!(
            transition(350, 25, 4, 4, 250, 100, 100),
            Ok(Change {
                debit: 0,
                credit: 275,
                nonce: 5
            })
        );
    }
    #[test]
    fn invalid_inputs() {
        assert_eq!(transition(350, 0, 4, 3, 250, 100, 100), Err(3));
        assert_eq!(transition(350, 0, 4, 4, 250, 100, 101), Err(2));
        assert_eq!(transition(349, 0, 4, 4, 250, 100, 100), Err(4));
        assert_eq!(transition(350, MAX_MONEY, 4, 4, 250, 100, 100), Err(5));
        assert_eq!(
            transition(350, 0, MAX_NONCE, MAX_NONCE, 1, 100, 100),
            Err(3)
        );
        assert!(transition(350, 0, 0, 0, 0, 100, 100).is_err());
    }
    #[test]
    fn conserved() {
        for i in 1..=10000 {
            let t = transition(50000, i, 0, 0, i, 100, 100).unwrap();
            assert_eq!(t.debit + t.credit + 100, 50000 + i);
        }
    }
}

// A uniform input in 0..720 selects one of the 6! seat permutations.
// Each timeout slides the four-seat committee, promoting one reserve.
#[no_mangle]
pub extern "C" fn msl_seats(mut draw: u32, round: u32) -> u32 {
    let mut ids = [0u32, 1, 2, 3, 4, 5];
    for i in (1..6).rev() {
        let radix = i as u32 + 1;
        ids.swap(i, (draw % radix) as usize);
        draw /= radix;
    }
    ids.rotate_left((round % 6) as usize);
    ids.iter().rev().fold(0, |a, &i| (a << 4) | i)
}
#[test]
fn all_draws() {
    let mut seen = std::collections::HashSet::new();
    for draw in 0..720 {
        assert!(seen.insert(msl_seats(draw, 0)));
        let leaders: std::collections::HashSet<_> =
            (0..6).map(|r| msl_seats(draw, r) & 15).collect();
        assert_eq!(leaders.len(), 6);
    }
}

// Three-nearest-neighbours on synthetic 10-second request windows.
// Inputs are bounded before squaring. Return the percentage of risky neighbours.
#[no_mangle]
pub extern "C" fn msl_risk(requests: u32, invalid: u32, cost: u32) -> u32 {
    let train = [
        (1, 0, 1, 0),
        (18, 1, 35, 0),
        (55, 0, 100, 0),
        (110, 2, 200, 0),
        (170, 1, 350, 0),
        (10, 9, 20, 1),
        (30, 12, 40, 1),
        (75, 15, 120, 1),
        (180, 20, 600, 1),
        (300, 1, 450, 1),
        (400, 0, 600, 1),
        (520, 5, 900, 1),
        (80, 2, 760, 1),
    ];
    let mut distances = train.map(|(r, b, c, label)| {
        let d1 = requests.min(1000) as i64 - r;
        let d2 = (invalid.min(100) as i64 - b) * 30;
        let d3 = (cost.min(3000) as i64 - c) / 3;
        (d1 * d1 + d2 * d2 + d3 * d3, label)
    });
    distances.sort_unstable();
    distances[..3].iter().map(|x| x.1).sum::<u32>() * 100 / 3
}
#[test]
fn traffic() {
    assert_eq!(msl_risk(18, 0, 40), 0);
    assert!(msl_risk(40, 14, 80) >= 66);
    assert!(msl_risk(u32::MAX, 0, u32::MAX) >= 66)
}

// Split on sustained batch pressure and merge after four light blocks.
// Low hash bits select stable subtrees, so reassignment never moves balances.
#[no_mangle]
pub extern "C" fn msl_layout(lanes: u32, quiet: u32, load: u32) -> u32 {
    let n = match lanes {
        1 | 2 | 4 | 8 => lanes,
        _ => 2,
    };
    let (next, idle) = if load >= n * 4 && n < 8 {
        (n * 2, 0)
    } else if load <= n && n > 1 {
        if quiet >= 3 {
            (n / 2, 0)
        } else {
            (n, quiet + 1)
        }
    } else {
        (n, 0)
    };
    next | (idle << 8)
}
#[no_mangle]
pub extern "C" fn msl_shard(prefix: u32, lanes: u32) -> u32 {
    prefix & (lanes.clamp(1, 8) - 1)
}
#[test]
fn split_merge() {
    assert_eq!(msl_layout(2, 0, 12), 4);
    assert_eq!(msl_layout(4, 3, 1), 2);
    assert_eq!(msl_layout(8, 0, 32), 8);
    for b in 0..256 {
        assert_eq!(msl_shard(b, 8) % 4, msl_shard(b, 4))
    }
}

// One job owns exactly one shard. The caller gives each job a private output
// buffer. Debit and credit results remain speculative until all jobs succeed.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Entry {
    prefix: u64,
    before: u64,
    nonce: u64,
    requested: u64,
    amount: u64,
    fee: u64,
    debit: u64,
    after: u64,
    next: u64,
}
fn prepare(id: u32, lanes: u32, minimum: u64, ops: &mut [Entry]) -> Result<(), i32> {
    if !matches!(lanes, 1 | 2 | 4 | 8) || id >= lanes {
        return Err(7);
    }
    for op in ops {
        if op.prefix > 255
            || msl_shard(op.prefix as u32, lanes) != id
            || op.nonce > MAX_NONCE
            || op.before > MAX_MONEY
            || op.amount == 0
            || op.amount > MAX_MONEY
        {
            return Err(8);
        }
        match op.debit {
            1 => {
                let c = transition(
                    op.before,
                    0,
                    op.nonce,
                    op.requested,
                    op.amount,
                    op.fee,
                    minimum,
                )?;
                op.after = c.debit;
                op.next = c.nonce
            }
            0 => {
                op.after = op
                    .before
                    .checked_add(op.amount)
                    .filter(|x| *x <= MAX_MONEY)
                    .ok_or(5)?;
                op.next = op.nonce
            }
            _ => return Err(9),
        }
    }
    Ok(())
}
#[no_mangle]
pub unsafe extern "C" fn msl_prepare(
    id: u32,
    lanes: u32,
    minimum: u64,
    ops: *mut Entry,
    count: usize,
) -> i32 {
    if ops.is_null() || count == 0 || count > 64 {
        return 6;
    }
    prepare(
        id,
        lanes,
        minimum,
        std::slice::from_raw_parts_mut(ops, count),
    )
    .err()
    .unwrap_or(0)
}
#[link(name = "crypto")]
extern "C" {
    fn SHA256(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
}
// The caller has populated the changed leaf digests. Recompute their union
// of ancestor paths, exactly once per internal node, bottom up.
#[no_mangle]
pub unsafe extern "C" fn msl_merkle(nodes: *mut [u8; 32], changed: *const u8) -> i32 {
    if nodes.is_null() || changed.is_null() {
        return -1;
    }
    let tree = std::slice::from_raw_parts_mut(nodes, 512);
    let mut dirty = [false; 512];
    for (i, &flag) in std::slice::from_raw_parts(changed, 256).iter().enumerate() {
        if flag != 0 {
            dirty[(256 + i) / 2] = true
        }
    }
    let mut count = 0;
    let mut input = [1u8; 65];
    for i in (1..256).rev() {
        if dirty[i] {
            input[1..33].copy_from_slice(&tree[2 * i]);
            input[33..].copy_from_slice(&tree[2 * i + 1]);
            if SHA256(input.as_ptr(), 65, tree[i].as_mut_ptr()).is_null() {
                return -1;
            }
            dirty[i / 2] = true;
            count += 1;
        }
    }
    count
}
#[test]
fn receiver_overflow() {
    let mut ops = [Entry {
        prefix: 1,
        before: MAX_MONEY,
        amount: 1,
        ..Default::default()
    }];
    assert_eq!(prepare(1, 2, 100, &mut ops), Err(5));
    assert_eq!(prepare(0, 2, 100, &mut ops), Err(8));
}

// Lower the work allowance as independent authenticated senders enter cooldown.
#[no_mangle]
pub extern "C" fn msl_budget(score: u32, cooling: u32, active: u32) -> u32 {
    let cap: u32 = if score >= 66 {400} else {900};
    let pressure = 30 * cooling.min(6) + 4 * active.min(32);
    cap.saturating_sub(pressure).max(180)
}
#[test]
fn adaptive_pressure() {
    assert_eq!(msl_budget(0,0,0),900);
    assert!(msl_budget(80,2,8) < msl_budget(80,0,0));
    assert_eq!(msl_budget(u32::MAX,u32::MAX,u32::MAX),180);
}

// Compute the merchant remainder without allowing over-allocation or dust.
#[no_mangle]
pub extern "C" fn msl_remainder15(total:u64, allocated:u64) -> u64 {
    if total >= 2_500_000_000 { return 0; }
    total.checked_sub(allocated).unwrap_or(0)
}
#[cfg(test)]
#[test]
fn split_bounds15() {
    assert_eq!(msl_remainder15(150, 35), 115);
    assert_eq!(msl_remainder15(100, 101), 0);
    assert_eq!(msl_remainder15(u64::MAX, 1), 0);
}

// MSL 22. Values are base units. No floating point in consensus.
#[no_mangle]
pub extern "C" fn msl_tier22(amount: u64) -> u32 {
    match amount {
        0..=500_000_000 => 0,
        500_000_001..=2_499_999_999 => 1,
        2_500_000_000..=10_000_000_000 => 2,
        10_000_000_001..=99_999_999_999 => 3,
        _ => 4,
    }
}
#[cfg(test)]
#[test]
fn tiers22() {
    assert_eq!(msl_tier22(2_499_999_999), 1);
    assert_eq!(msl_tier22(2_500_000_000), 2);
    assert_eq!(msl_tier22(100_000_000_000), 4);
}
