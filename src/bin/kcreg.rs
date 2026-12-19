//! `kcreg.sh`: upstream's `KcRegMain`.

use client_cli::{console, kcreg};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |name: &str| std::env::var(name).ok();
    let mut prompt = console::read_password;
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    let mut stdin = std::io::stdin().lock();
    let mut ctx = kcreg::Context {
        out: &mut out,
        err: &mut err,
        stdin: &mut stdin,
        env: &env,
        prompt: &mut prompt,
        default_config_file: kcreg::default_config_file(&console::user_home(&env)),
        console: console::has_console(),
    };
    let execution = kcreg::execute(&args, &mut ctx);
    std::process::exit(execution.exit_code);
}
