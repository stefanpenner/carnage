use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && (args[1] == "--version" || args[1] == "-V") {
        println!("carnage-header {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    carnage_core::header::run_header_wrapper(&args[1..])
}
