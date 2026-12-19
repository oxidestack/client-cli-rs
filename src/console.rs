//! The JVM surroundings the tools read: `System.console()` (`IoUtils.readFromConsole`) and `user.home`.

use std::io::{BufRead, IsTerminal, Write};

use crate::error::{CliError, Result};

/// `System.console() != null` on JDK 21: stdin and stdout are both terminals.
pub fn has_console() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// `IoUtils.readPasswordFromConsole(kind)`: `Console.readPassword("Enter <kind>:")`, which prints the prompt to the
/// terminal, reads a line with echo off and ends the line; without a console it fails as upstream does.
pub fn read_password(kind: &str) -> Result<String> {
    if !has_console() {
        return Err(CliError::runtime(format!("Console is not active, but {kind} is required")));
    }
    let mut stdout = std::io::stdout();
    let _ = write!(stdout, "Enter {kind}:");
    let _ = stdout.flush();
    let line = without_echo(|| {
        let mut line = String::new();
        let read = std::io::stdin().lock().read_line(&mut line)?;
        Ok((read > 0).then_some(line))
    });
    let _ = writeln!(stdout);
    match line {
        Ok(Some(mut line)) => {
            if line.ends_with('\n') {
                line.pop();
                if line.ends_with('\r') {
                    line.pop();
                }
            }
            Ok(line)
        }
        Ok(None) => Err(CliError::runtime(format!("No {kind} provided"))),
        Err(e) => Err(CliError::runtime(format!("No {kind} provided")).caused_by(e)),
    }
}

#[cfg(unix)]
fn without_echo<T>(read: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    let Ok(original) = tcgetattr(&stdin) else { return read() };
    let mut quiet = original.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    let _ = tcsetattr(&stdin, SetArg::TCSANOW, &quiet);
    let result = read();
    let _ = tcsetattr(&stdin, SetArg::TCSANOW, &original);
    result
}

#[cfg(not(unix))]
fn without_echo<T>(read: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
    read()
}

/// The JVM's `user.home` on Unix: the password database's home directory of the current user, or `$HOME` when that
/// is missing or shorter than two characters.
pub fn user_home(env: &dyn Fn(&str) -> Option<String>) -> String {
    #[cfg(unix)]
    let from_passwd = nix::unistd::User::from_uid(nix::unistd::Uid::current())
        .ok()
        .flatten()
        .map(|user| user.dir.to_string_lossy().into_owned());
    #[cfg(not(unix))]
    let from_passwd: Option<String> = None;
    match from_passwd {
        Some(home) if home.chars().count() >= 2 => home,
        other => env("HOME").filter(|h| !h.is_empty()).or(other).unwrap_or_else(|| "?".to_owned()),
    }
}
