// Independently decode canonical base units and check liquid balances.
// Go owns the borrowed buffer for the duration of this call.
fn total(buf: &[u8]) -> Option<u64> {
    let mut sum = 0u64;
    for field in buf.split(|byte| *byte == b'\n') {
        if field.is_empty() || field.len() > 18 || field.len() > 1 && field[0] == b'0' {
            return None;
        }
        let mut n = 0u64;
        for &digit in field {
            if !digit.is_ascii_digit() { return None; }
            n = n * 10 + (digit - b'0') as u64;
        }
        sum = sum.checked_add(n)?;
    }
    Some(sum)
}

#[no_mangle]
pub unsafe extern "C" fn scan_total40(data: *const u8, len: usize, expected: u64) -> i32 {
    if data.is_null() || len == 0 || len > isize::MAX as usize { return 0; }
    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    (total(bytes) == Some(expected)) as i32
}

#[test]
fn canonical_amounts40() {
    assert_eq!(total(b"9007199254740993\n0\n7"), Some(9007199254741000));
    for bad in ["", "00", "1.2", "+3", "1\n", "2\n-1", "1000000000000000000"] {
        assert_eq!(total(bad.as_bytes()), None);
    }
    assert_eq!(total(["999999999999999999"; 20].join("\n").as_bytes()), None);
}
