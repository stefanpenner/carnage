use dep::sub;

pub fn call() -> u64 {
    sub::ping()
}

#[cfg(test)]
mod tests {
    #[test]
    fn calls_ping() {
        assert_eq!(super::call(), 1);
    }
}
