//! Short-lived synchronous CLI binary for `warpin-os-permissions`.
//!
//! Zero daemon, zero listening sockets, exits immediately so macOS TCC inherits
//! the parent process as the Responsible Process.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let outcome = warpin_os_permissions::cli::run_os_args(std::env::args_os());
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "{}", outcome.stdout);
    let _ = stdout.flush();
    ExitCode::from(outcome.exit_code)
}
