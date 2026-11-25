use std::process::ExitCode;

use billing::Billing;
use identity::Identity;
use kernel::{Config, Env, Kernel, Module, StartupError, telemetry};
use mail::Mail;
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
    let mut modules: Vec<Box<dyn Module>> =
        vec![Box::new(Kernel), Box::new(Mail), Box::new(Identity), Box::new(Tenancy), Box::new(Billing)];
    modules.extend(app::modules());
    modules
}
