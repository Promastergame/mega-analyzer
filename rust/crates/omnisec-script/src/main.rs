use omnisec_json::ToJson;
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let mut input = None;
    while let Some(arg) = args.next() {
        if arg == "--input" {
            input = args.next().map(PathBuf::from);
        } else if arg == "--output" {
            // Accepted for callers sharing the analysis adapter interface.
            // Source-only analysis never creates output files or directories.
            args.next().ok_or("missing --output value")?;
        } else if arg == "--source-only" {
            // This is the only available mode, including when flag is omitted.
        } else {
            return Err(
                "usage: omnisec-script --input <script> [--source-only] [--output <ignored>]"
                    .into(),
            );
        }
    }
    let input = input.ok_or("missing --input")?;
    let limits = omnisec_script::Limits::default();
    let mut file = fs::File::open(input)?;
    let mut data = Vec::new();
    (&mut file)
        .take((limits.max_input_bytes + 1) as u64)
        .read_to_end(&mut data)?;
    // Refuse oversize instead of hashing/reporting a prefix as the whole input.
    if data.len() > limits.max_input_bytes {
        return Err("script exceeds 64 MiB input limit".into());
    }
    let report = omnisec_script::analyze(&data, &limits);
    let json = omnisec_json::to_string(&report.to_json());
    if json.len() > 16 * 1024 * 1024 {
        return Err("JSON export exceeds 16 MiB limit".into());
    }
    io::stdout().lock().write_all(json.as_bytes())?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("omnisec-script: {error}");
        std::process::exit(1);
    }
}
