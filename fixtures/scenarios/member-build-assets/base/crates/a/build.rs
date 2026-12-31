use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=assets/suffix.txt");
    println!("cargo:rerun-if-changed=../shared/prefix.txt");
    let pre = fs::read_to_string("../shared/prefix.txt").unwrap();
    let suf = fs::read_to_string("assets/suffix.txt").unwrap();
    let out_dir = env::var("OUT_DIR").unwrap();
    let code = format!(
        "pub const LABEL: &str = \"{}:{}\";\n",
        pre.trim(),
        suf.trim()
    );
    fs::write(Path::new(&out_dir).join("label.rs"), code).unwrap();
}
