use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(exe), Some(out), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: tpc-static TPC.EXE OUTDIR");
        return ExitCode::from(2);
    };
    match tpc_static::generate(Path::new(&exe), Path::new(&out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tpc-static: {error}");
            ExitCode::FAILURE
        }
    }
}
