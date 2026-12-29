// Pure integer rules. Unknown policy values fail closed at the Go boundary.
#[no_mangle]
pub extern "C" fn poes_lock(reward: u64, tier: u32) -> u64 {
    let bps: u128 = match tier {
        0 | 4 => 10000,
        1 => 9500,
        2 => 8000,
        3 => 7000,
        _ => return u64::MAX,
    };
    (u128::from(reward) * bps / 10000) as u64
}
#[no_mangle]
pub extern "C" fn poes_days(tier: u32) -> u32 {
    match tier {
        0 | 4 => 365,
        1 | 2 => 180,
        3 => 90,
        _ => 0,
    }
}
#[no_mangle]
pub extern "C" fn poes_release(reserve: u64, mature: u64, floor: u64, held: u64) -> u64 {
    mature.min(reserve.saturating_sub(floor.max(held)))
}
#[no_mangle]
pub extern "C" fn poes_loss(reserve: u64, probability: u32, slash: u32, value: u32) -> u64 {
    if [probability, slash, value].iter().any(|x| *x > 10000) {
        return 0;
    }
    (u128::from(reserve) * u128::from(probability) * u128::from(slash) * u128::from(value)
        / 1_000_000_000_000) as u64
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rounding_and_caps() {
        for tier in 0..5 {
            for n in (0..10001).chain([u64::MAX]) {
                let x = poes_lock(n, tier);
                assert_eq!((n - x) + x, n);
                assert!(poes_release(n, x, n / 3, n / 2) <= n - n / 2);
            }
        }
        assert_eq!(poes_lock(1000, 2), 800);
        assert_eq!(poes_lock(1000, 3), 700);
        assert_eq!(poes_loss(144000, 9000, 10000, 10000), 129600);
        assert_eq!(poes_loss(u64::MAX, 10000, 10000, 10000), u64::MAX);
        assert_eq!(poes_loss(u64::MAX, 10000, 10000, 0), 0);
    }
}
