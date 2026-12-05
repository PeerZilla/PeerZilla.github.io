//! `peerzilla-broker` binary. Configure with PEERZILLA_BIND, PEERZILLA_ALLOWED_ORIGINS,
//! PEERZILLA_ALLOW_LOCALHOST, PEERZILLA_MAX_LIVE_SHARES. Terminate TLS at the operator's proxy.

#[tokio::main]
async fn main() {
    let config = match peerzilla_broker::Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("peerzilla-broker: configuration error: {e}");
            std::process::exit(2);
        }
    };
    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("peerzilla-broker: cannot bind {}: {e}", config.bind);
            std::process::exit(1);
        }
    };
    eprintln!(
        "peerzilla-broker listening on {} (memory-only; no payload logging)",
        config.bind
    );
    tokio::select! {
        r = peerzilla_broker::serve(listener, config) => {
            if let Err(e) = r {
                eprintln!("peerzilla-broker: server error: {e}");
                std::process::exit(1);
            }
        }
        _ = tokio::signal::ctrl_c() => {}
    }
}
