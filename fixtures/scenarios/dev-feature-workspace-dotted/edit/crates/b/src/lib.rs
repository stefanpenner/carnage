pub fn two() -> i64 {
    scen_dep_a::one().wrapping_add(9)
}

#[cfg(test)]
mod tests {
    #[test]
    fn adds() {
        assert_eq!(super::two(), scen_dep_a::expected_two());
    }
}
