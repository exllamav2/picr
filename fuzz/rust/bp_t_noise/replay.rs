#[path = "fuzz.rs"]
mod target;

use std::env;
use std::fs;

fn main() {
    let mut count = 0usize;
    for path in env::args().skip(1) {
        let input = fs::read(&path).unwrap_or_else(|err| panic!("read {path}: {err}"));
        target::fuzz_input(&input);
        count += 1;
    }
    println!("replayed {count} inputs");
}
