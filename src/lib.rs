//! Assign and reuse local TCP ports across projects.
//!
//! [`detector`] resolves project names. [`allocator`] chooses ports in
//! 4000–4999 and persists assignments through [`registry`]. An assignment
//! records a number without holding a listening socket open.
//!
//! [`runner`] sets `PORT` for child processes. [`probe`] checks readiness
//! and inspects listeners. [`killer`] verifies ownership before signaling
//! a process. [`doctor`] checks local state and [`tunnel`] manages optional
//! Cloudflare ingress rules.

pub mod allocator;
pub mod constants;
pub mod detector;
pub mod doctor;
pub mod killer;
pub mod probe;
pub mod registry;
pub mod runner;
pub mod tunnel;
