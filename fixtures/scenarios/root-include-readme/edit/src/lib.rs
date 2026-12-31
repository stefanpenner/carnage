const DOC: &str = include_str!("../README.md");

pub fn first_word() -> &'static str {
    "wrong-readme"
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_readme() {
        assert_eq!(super::first_word(), "hello-readme");
    }
}
