pub fn score(x: i64) -> i64 {
    x.wrapping_mul(3)
}

#[cfg(test)]
mod tests {
    #[test]
    fn core_ok() {
        assert_eq!(super::score(3), 9);
    }
}
