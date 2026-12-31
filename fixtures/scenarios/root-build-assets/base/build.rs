use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=assets/greeting.txt");
    let raw = fs::read_to_string("assets/greeting.txt").unwrap();
    let out_dir = env::var("OUT_DIR").unwrap();
    let code = format!("pub const GREETING: &str = {:?};\n", raw.trim());
    fs::write(Path::new(&out_dir).join("greeting.rs"), code).unwrap();
}
