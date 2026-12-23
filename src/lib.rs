#![cfg(any(target_os = "macos", target_os = "linux"))]
#![allow(
    dead_code,
    reason = "the CLI connects these components in a later commit"
)]

mod audit;
mod broker;
mod executor;
mod model;
mod platform;
mod protocol;
mod vault;

#[cfg(test)]
mod tests;
