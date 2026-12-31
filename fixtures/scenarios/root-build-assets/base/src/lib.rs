include!(concat!(env!("OUT_DIR"), "/greeting.rs"));

pub fn greet() -> &'static str {
    GREETING
}

#[cfg(test)]
mod tests {
    #[test]
    fn returns_greeting() {
        assert_eq!(super::greet(), "hello");
    }
}
