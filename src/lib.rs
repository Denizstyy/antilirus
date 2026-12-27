#![deny(unsafe_code)]
//! AntiLiRus tarama motoru.

pub mod archive;
pub mod elf;
pub mod guard;
pub mod log;
pub mod matcher;
pub mod md5;
pub mod packages;
pub mod quarantine;
pub mod rules;
pub mod scan;
pub mod script;
pub mod sha256;
mod sqlite;
mod sys;
pub mod system;
pub mod update;
pub mod walk;
