//! Preparation of ingested events before memory is extracted from them.
pub mod admit;
pub mod candidates;
pub mod echo;
pub mod gate;
pub mod lines;
pub mod prepare;
pub use evo_core::tripwire;
