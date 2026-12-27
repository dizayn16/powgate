//! Fuzz targets for powgate: one module per target, named like the target.
//!
//! Every module has a function `check(data, reached)`. It reads `data` as a small
//! text format (described in the module), calls the code under test, and panics if a
//! property that `docs/PROTOCOL.md` or `docs/CONFIG.md` promises does not hold. The
//! expected results come from a second, deliberately plain implementation of the
//! documented rules, or from a relation between two calls. A change of the protocol
//! therefore changes the matching module here too.
//!
//! A target that knows a secret must not give answers away. libFuzzer sees both sides of
//! a comparison and tries them in other inputs: after a wrong token was compared with the
//! right one, it brings the right one, and nobody has forged anything. So `token` has
//! keys of its own for every input, and `verify` never computes the seed of a challenge
//! that was not issued.
//!
//! `reached` is told the name of every interesting branch an input gets to, so that
//! the tests can check that inputs do get there: a property of accepted tokens says
//! nothing if no input ever contains one.
//!
//! The binaries in `fuzz_targets/` hand libFuzzer's inputs to these functions. The
//! tests in `driver` run them without libFuzzer and on any toolchain, over the seeds
//! in `seeds/` and over pseudo-random changes of them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod answer_header;
pub mod client_ip;
pub mod config;
#[cfg(test)]
mod driver;
mod input;
pub mod network_list;
pub mod path;
pub mod token;
pub mod verify;

/// Receives the names of the branches that an input reaches.
pub type Reached<'a> = &'a mut dyn FnMut(&'static str);
