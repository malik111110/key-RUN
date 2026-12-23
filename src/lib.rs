#![cfg(any(target_os = "macos", target_os = "linux"))]
#![allow(
    dead_code,
    reason = "the CLI connects these components in a later commit"
)]

mod audit;
mod model;
mod platform;
mod vault;

#[cfg(test)]
mod tests;
