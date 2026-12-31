//! Loopback MCP bridge startup checks, exit codes, stdio tool forwarding, and
//! cancellation propagation (plan2:MT-05, plan2:MT-06, plan2:MT-07,
//! plan2:MT-08, plan2:MT-09, plan2:MT-15, plan2:MT-16, plan2:RV-88).

mod server;
mod startup;

pub use server::{
    BridgeRunError, BridgeServer, MCP_MAX_FRAME_BYTES, StderrSink, run_bridge_stdio,
    serve_bridge_strict,
};
pub(crate) use startup::reject_duplicate_json_keys;
pub use startup::{
    BearerToken, BridgeConfig, BridgeError, EXIT_AUTH_OR_CALLER_REJECTED, EXIT_BANK_UNAVAILABLE,
    EXIT_INVALID_ARGUMENT_OR_TOKEN, EXIT_NON_LOOPBACK_ENDPOINT, EXIT_OK, EXIT_SERVE_UNREACHABLE,
    EXIT_VERSION_OR_DIGEST_MISMATCH, ExpectedHealthIdentity, HEALTH_CHECK_TIMEOUT, HealthCaller,
    SelectedBank, VerifiedStartup, classify_endpoint, read_token_file, read_token_file_with_hooks,
    run_startup_and_wait_eof, startup_check, startup_check_with_env, startup_check_with_timeout,
};
