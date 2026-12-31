pub fn greet(name: &str) -> String {
    let _ = name;
    panic!("boom from path b")
}

#[cfg(test)]
mod tests {
    #[test]
    fn greets() {
        assert_eq!(super::greet("rust"), "hi rust");
    }
}
