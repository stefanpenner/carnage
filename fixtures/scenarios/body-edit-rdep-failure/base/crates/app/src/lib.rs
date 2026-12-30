pub fn total(x: i64) -> i64 {
    scen_core::score(x).wrapping_add(1)
}

#[cfg(test)]
mod tests {
    #[test]
    fn app_ok() {
        assert_eq!(super::total(3), 7);
    }
}
