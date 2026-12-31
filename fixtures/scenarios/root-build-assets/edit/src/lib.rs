include!(concat!(env!("OUT_DIR"), "/greeting.rs"));

pub fn greet() -> &'static str {
    "wrong"
}

#[cfg(test)]
mod tests {
    #[test]
    fn returns_greeting() {
        assert_eq!(super::greet(), "hello");
    }
}
