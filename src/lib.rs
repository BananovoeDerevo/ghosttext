#![doc = include_str!("../README.md")]

pub mod json;
pub mod scanner;

pub use scanner::{Finding, Severity};
