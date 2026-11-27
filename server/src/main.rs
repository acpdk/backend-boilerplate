use std::process::ExitCode;

use std::io::Write;

use audit::Audit;
use billing::Billing;
use identity::Identity;
use kernel::{Config, Env, Kernel, Module, StartupError, telemetry};
use mail::Mail;
use privacy::Privacy;
use push::Push;
use tenancy::Tenancy;

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "fatal");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), StartupError> {
    match std::env::args().nth(1).as_deref() {
        Some("ropa") => return Ok(std::io::stdout().write_all(kernel::privacy::ropa(&modules()).as_bytes())?),
        Some("openapi") => {
            let document =
                kernel::http::openapi(&modules()).to_pretty_json().map_err(std::io::Error::other)?;
            return Ok(std::io::stdout().write_all(format!("{document}\n").as_bytes())?);
        }
        _ => {}
    }
    let env = Env::process();
    let config = Config::from_env(&env);
    telemetry::init_tracing(config.as_ref().map_or(true, |config| config.log_json));
    let config = config?;
    let modules = modules();
    match std::env::args().nth(1).as_deref() {
        None | Some("serve") => kernel::serve(config, &env, &modules).await,
        Some("migrate") => kernel::migrate(config, &modules).await,
        Some(other) => Err(StartupError::UnknownCommand(other.to_owned())),
    }
}

fn modules() -> Vec<Box<dyn Module>> {
    let mut modules: Vec<Box<dyn Module>> = vec![
        Box::new(Kernel),
        Box::new(Mail),
        Box::new(Identity),
        Box::new(Tenancy),
        Box::new(Billing),
        Box::new(Privacy),
        Box::new(Push),
        Box::new(Audit),
    ];
    modules.extend(app::modules());
    modules
}
