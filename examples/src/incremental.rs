//! Blood-lang equivalent of `incremental.blood.txt`:
//! Call-graph-scoped incremental pricing module (`carnage` isolates private body edits and runs only impacted tests).

#[inline(never)]
fn price(qty: u64) -> u64 {
    if qty >= 10 { 20 } else { 25 }
}

#[inline(never)]
fn subtotal(qty: u64) -> u64 {
    price(qty) * qty
}

pub fn price_tag(qty: u64) -> String {
    format!("{} USD each", price(qty))
}

#[inline(never)]
fn with_tax(qty: u64) -> u64 {
    subtotal(qty) * 108 / 100
}

pub fn shipping(qty: u64) -> u64 {
    if subtotal(qty) >= 50 { 0 } else { 8 }
}

pub fn receipt(qty: u64) -> String {
    format!("total: {} USD", with_tax(qty) + shipping(qty))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_receipt() {
        assert_eq!(receipt(1), "total: 35 USD");
        assert_eq!(receipt(4), "total: 108 USD");
    }

    #[test]
    fn test_shipping() {
        assert_eq!(shipping(1), 8);
        assert_eq!(shipping(2), 0);
    }

    #[test]
    fn test_price_tag() {
        assert_eq!(price_tag(1), "25 USD each");
        assert_eq!(price_tag(10), "20 USD each");
    }
}

#[cfg(test)]
mod ci_probe_fail { #[test] fn must_fail() { assert_eq!(1, 2); } }
