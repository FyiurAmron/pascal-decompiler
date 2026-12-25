use std::{env, fs, os::unix::fs::MetadataExt, path::PathBuf, process::ExitCode};

fn run() -> Result<(), String> {
    let mut args = env::args_os().skip(1).map(PathBuf::from);
    let (Some(input), Some(output), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: tpc-aot TPC.EXE OUTPUT.inc".into());
    };
    if let Ok(dst) = output.metadata() {
        let src = input.metadata().map_err(|e| format!("{}: {e}", input.display()))?;
        if (src.dev(), src.ino()) == (dst.dev(), dst.ino()) {
            return Err("input and output refer to the same file".into());
        }
    }
    let data = fs::read(&input).map_err(|e| format!("{}: {e}", input.display()))?;
    let source = tpc_aot::translate(&data).map_err(|e| format!("{}: {e}", input.display()))?;
    fs::write(&output, source).map_err(|e| format!("{}: {e}", output.display()))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("tpc-aot: {message}");
            ExitCode::FAILURE
        }
    }
}
