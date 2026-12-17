//! Shared core library modules for Edda (`protection`, `policy`, `llm`, `execution`,
//! `identity`, `plugin_host`, `audit`, `process_supervision`, `sandbox`, `fs_mediation`,
//! and `credential_broker`).

pub mod audit;
pub mod credential_broker {
    //! Thin re-export facade for [`edda_exec_runtime::credential_broker`].
    pub use edda_exec_runtime::credential_broker::*;
}
pub mod execution;
pub mod fs_mediation;
pub mod identity;
pub mod llm;
pub mod plugin_host;
pub mod policy;
pub mod process_supervision;
pub mod protection;
pub mod sandbox;
pub mod security_runtime;
