#![deny(unsafe_code)]
//! AntiLiRus tarama motoru.

pub mod elf;
pub mod guard;
pub mod matcher;
pub mod md5;
pub mod packages;
pub mod quarantine;
pub mod rules;
pub mod scan;
pub mod script;
pub mod sha256;
mod sys;
pub mod system;
pub mod walk;
