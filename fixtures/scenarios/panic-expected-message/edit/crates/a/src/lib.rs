pub fn fail_msg(x: i64) -> i64 {
    if x == 0 {
        panic!("different message");
    }
    x
}

#[cfg(test)]
mod tests {
    #[test]
    #[should_panic(expected = "expected boom")]
    fn panics_with_expected_msg() {
        super::fail_msg(0);
    }
}
