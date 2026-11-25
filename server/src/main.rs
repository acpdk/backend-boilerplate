use std::process::ExitCode;

use kernel::{Config, Kernel, Module, StartupError, telemetry};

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
    let config = Config::from_env();
    telemetry::init_tracing(config.as_ref().map_or(true, |config| config.log_json));
    let config = config?;
    let modules = modules();
    match std::env::args().nth(1).as_deref() {
        None | Some("serve") => kernel::serve(config, &modules).await,
        Some("migrate") => kernel::migrate(config, &modules).await,
        Some(other) => Err(StartupError::UnknownCommand(other.to_owned())),
    }
}

fn modules() -> Vec<Box<dyn Module>> {
    let mut modules: Vec<Box<dyn Module>> = vec![Box::new(Kernel)];
    modules.extend(app::modules());
    modules
}
