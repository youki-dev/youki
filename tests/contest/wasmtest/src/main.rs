//! WASI guest for the Wasm executor tests in contest.
use std::env;

fn main() {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("args_env") => {
            for arg in args {
                println!("arg={arg}");
            }
            if let Ok(value) = env::var("YOUKI_WASM_TEST") {
                println!("env={value}");
            }
        }
        #[cfg(target_arch = "wasm32")]
        Some("trap") => {
            use std::io::{self, Write};

            // A trap does not run destructors or flush buffered output.
            println!("before-trap");
            io::stdout().flush().unwrap();
            core::arch::wasm32::unreachable();
        }
        other => {
            eprintln!("unknown wasmtest command: {other:?}");
            std::process::exit(2);
        }
    }
}
