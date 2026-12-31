//! Deterministic Simulation Testing (DST) specification model and generic driver
//! support for the `a1` memory profile (plan2:A2-01, plan2:AM-07, plan2:AM-16,
//! plan2:AM-50, plan2:D-36, plan2:D-64, plan2:D-84, plan2:D-104, plan2:D-116,
//! plan2:A1-05, plan2:A1-10, plan2:A1-13, plan2:A1-17).
//!
//! Scope boundary: both lockstep sides in this crate test slice currently run
//! the same pure in-memory specification model (`SpecModel` and
//! `ReferenceStoreAdapter`). Consequently, `plan2:A2-01` (`a1` tier) is NOT
//! verified against real SQLite storage here, and this module proves nothing
//! about real storage behavior until a real `Store` backend adapter is wired.

pub mod model;
