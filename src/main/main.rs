//! ProxyAuth main entry point.
//!
//! This file is the crate root for the `proxyauth` binary.
//! All library modules are declared here; the `main()` function
//! and its helpers live in `main_impl`.

// Library modules
mod acme;
mod adm;
mod build;
mod cli;
mod config;
mod databases;
#[allow(dead_code, unused_imports)]
mod hyper_web;
mod keystore;
mod logs;
mod network;
mod proto;
mod reset;
mod revoke;
mod smtp;
mod stats;
mod tls;
mod token;

// Main submodules
mod allocator;
mod launcher;
mod listener;
mod main_impl;

// Re-export everything so `crate::` paths work
#[allow(unused_imports)]
pub use allocator::*;
#[allow(unused_imports)]
pub use launcher::*;
#[allow(unused_imports)]
pub use listener::*;
#[allow(unused_imports)]
pub use main_impl::*;
