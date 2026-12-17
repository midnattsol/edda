//! Shared modal and floating bar overlays (extracted from `app.rs`).

pub mod close_confirm;
pub mod diff_modal;
pub mod proposal_bar;
pub mod protection_confirm;

pub use close_confirm::render_close_confirm;
pub use diff_modal::render_diff_modal;
pub use proposal_bar::render_proposal_bar;
pub use protection_confirm::render_protection_confirm;
