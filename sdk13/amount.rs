//! Fixed-point conversion for MSL wallets. One MSL equals 100,000,000 units.
pub fn parse_msl(text: &str) -> Option<u64> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty() || text.ends_with('.') || part.len() > 8 ||
        !whole.bytes().chain(part.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let amount = whole.parse::<u64>().ok()?.checked_mul(100_000_000)?;
    let fraction = if part.is_empty() {0} else {part.parse::<u64>().ok()? * 10u64.pow(8-part.len() as u32)};
    amount.checked_add(fraction)
}
#[test]
fn exact_amounts() {
    assert_eq!(parse_msl("1.00000001"), Some(100000001));
    assert_eq!(parse_msl("0.1"), Some(10000000));
    for input in ["1.000000001","-2","+4","3.","","184467440738"] {assert_eq!(parse_msl(input),None);}
}
