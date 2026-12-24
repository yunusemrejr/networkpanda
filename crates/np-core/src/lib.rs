//! networkpanda core: C/C++ FFI, capture, flow tracking, scanning, risk analysis.

pub mod analyzer;
pub mod ffi;
pub mod model;
pub mod patterns;
pub mod scanner;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
