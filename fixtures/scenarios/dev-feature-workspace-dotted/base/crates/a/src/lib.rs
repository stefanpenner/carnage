pub fn one() -> i64 {
    1
}

#[cfg(feature = "test-support")]
pub fn expected_two() -> i64 {
    2
}
