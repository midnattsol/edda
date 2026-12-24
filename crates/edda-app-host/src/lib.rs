//! Security runtime and plugin bridge shared by all windows of the Edda host.
pub mod llm;
pub mod plugin_host;
pub mod security_runtime;

pub use edda_exec_runtime::{audit, credential_broker, fs_mediation, process_supervision, sandbox};
pub use edda_security_core::{identity, policy, protection};

pub mod execution {
    pub use edda_security_core::{execution::*, scopes::*};
}
