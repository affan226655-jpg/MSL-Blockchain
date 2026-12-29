// Deterministic limits. Return KiB, high/low streaks and next epoch price.
#[no_mangle]
pub extern "C" fn epoch39(
    size: u32,
    cap: u32,
    high: u32,
    low: u32,
    used: u64,
    work: u64,
    paused: u32,
) -> u64 {
    if !size.is_power_of_two()
        || !cap.is_power_of_two()
        || size < 256
        || size > cap
        || cap > 16384
        || high > 1
        || low > 2
    {
        return 0;
    }
    let total = u64::from(size) * 65536;
    if used > total || work > 64 * 32768 {
        return 0;
    }
    let mut h = if used * 4 > total * 3 && paused == 0 {
        high + 1
    } else {
        0
    };
    let mut l = if used * 4 < total { low + 1 } else { 0 };
    let mut n = size;
    if h == 2 {
        n = cap.min(size * 2);
        h = 0
    }
    if l == 3 {
        n = 256.max(size / 2);
        l = 0
    }
    let p = (used * 100).max(work * total * 100 / (64 * 32768));
    let price: u64 = if p < 25 * total {
        10000
    } else if p <= 50 * total {
        100000
    } else if p <= 75 * total {
        200000
    } else if p <= 90 * total {
        500000
    } else {
        1000000
    };
    u64::from(n) | (u64::from(h) << 16) | (u64::from(l) << 20) | (price << 24)
}
#[test]
fn limits39() {
    for size in [256, 512, 1024, 2048, 4096, 8192, 16384] {
        let full = u64::from(size) * 65536;
        assert_eq!(
            epoch39(size, 16384, 1, 0, full, 0, 0) & 65535,
            (size * 2).min(16384) as u64
        );
        assert_eq!(epoch39(size, 16384, 1, 0, full, 0, 1) & 65535, size as u64);
        assert_eq!(
            epoch39(size, 16384, 0, 2, 0, 0, 0) & 65535,
            (size / 2).max(256) as u64
        );
        assert_eq!(epoch39(size, 16384, 0, 0, full + 1, 0, 0), 0);
        assert_eq!(epoch39(size, 16384, 0, 0, 0, 64 * 32768, 0) >> 24, 1000000);
    }
}
