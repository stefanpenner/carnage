fn main() {
    println!("{}", helper::answer());
}

#[cfg(test)]
mod tests {
    #[test]
    fn uses_helper() {
        assert_eq!(helper::answer(), 42);
    }
}
