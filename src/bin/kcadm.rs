//! `kcadm.sh`: upstream's `KcAdmMain`.

use client_cli::{console, kcadm};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |name: &str| std::env::var(name).ok();
    let mut prompt = console::read_password;
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    let mut stdin = std::io::stdin().lock();
    let mut ctx = kcadm::Context {
        out: &mut out,
        err: &mut err,
        stdin: &mut stdin,
        env: &env,
        prompt: &mut prompt,
        default_config_file: kcadm::default_config_file(&console::user_home(&env)),
        console: console::has_console(),
    };
    let execution = kcadm::execute(&args, &mut ctx);
    std::process::exit(execution.exit_code);
}
