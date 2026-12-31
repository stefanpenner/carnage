pub fn greet(name: &str) -> String {
    format!("hi {name}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn greets() {
        assert_eq!(super::greet("rust"), "hi rust");
    }
}
