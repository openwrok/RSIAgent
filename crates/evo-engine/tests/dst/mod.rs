//! Deterministic Simulation Testing (DST) specification model, generic driver,
//! and real SQLite storage adapter for the `a1` memory profile (plan2:A2-01,
//! plan2:AM-07, plan2:AM-16, plan2:AM-50, plan2:D-36, plan2:D-64, plan2:D-84,
//! plan2:D-104, plan2:D-116, plan2:A1-05, plan2:A1-10, plan2:A1-13,
//! plan2:A1-17, plan2:A1-19, plan2:P1-3).
//!
//! Scope boundary:
//! - `sqlite_backend::RealSqliteBackend` runs `SpecModel` in lockstep against
//!   real SQLite storage (`Store::open_with_seams`, `Clock::injected`,
//!   `CapacityLimits`, `HostService`, `Session`, and `LifecycleStore`) across
//!   all nine `a1` operations wired on trunk (`DstProfile::A1Trunk`).
//! - Three `a1` operations are not yet wired on trunk (`memory.records.archive`,
//!   `memory.cleanup.run`, and `memory_record` revocation cleanup), so full
//!   `plan2:A2-01` `a1` sign-off against real SQLite awaits those operations;
//!   `DstProfile::A1` exercises full `a1` invariants and permanent bad-backend
//!   faults against `ReferenceStoreAdapter`.

pub mod model;
pub mod sqlite_backend;
