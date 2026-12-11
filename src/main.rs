//! Binary entry. All of the program lives in the library so tests can drive
//! the store and the HTTP API without spawning a process.

fn main() {
    if let Err(err) = pathweb::cli::run() {
        eprintln!("pathweb: {err}");
        std::process::exit(1);
    }
}
