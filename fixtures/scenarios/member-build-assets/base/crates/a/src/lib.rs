include!(concat!(env!("OUT_DIR"), "/label.rs"));

pub fn label() -> &'static str {
    LABEL
}

#[cfg(test)]
mod tests {
    #[test]
    fn checks_label() {
        assert_eq!(super::label(), "shared_prefix:member_suffix");
    }
}
