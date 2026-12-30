pub fn score(x: &str) -> i64 {
    x.len() as i64
}

#[cfg(test)]
mod tests {
    #[test]
    fn core_ok() {
        assert_eq!(super::score("hi"), 2);
    }
}
