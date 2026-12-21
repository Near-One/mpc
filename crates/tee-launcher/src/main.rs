use rustls::crypto::aws_lc_rs;
use tee_launcher::compose;
use tokio::signal::unix::{self, SignalKind};

#[tokio::main]
async fn main() {
    // Install the default rustls crypto provider. Currently not needed
    // (dstack SDK communicates via unix socket, not TLS), but kept as a
    // safety net: if a dependency adds a TLS code path in the future,
    // missing this call would cause a runtime panic.
    aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install default rustls CryptoProvider");

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    // As PID 1 of its container the launcher receives SIGTERM only if it handles it
    if let Ok(mut sigterm) = unix::signal(SignalKind::terminate()) {
        tokio::spawn(async move {
            sigterm.recv().await;
            tracing::info!("received SIGTERM, stopping the MPC node");
            if let Err(error) = compose::stop_mpc_container() {
                tracing::warn!(%error, "failed to stop the MPC node");
            }
            std::process::exit(0);
        });
    }

    if let Err(e) = tee_launcher::run().await {
        tracing::error!("Error: {e}");
        std::process::exit(1);
    }
}
