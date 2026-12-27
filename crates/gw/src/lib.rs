//! Reads Xcode projects and signs, notarizes, staples and verifies Mac code without Apple's tools.

mod blob;
mod bundle;
mod cert;
mod cms;
mod der;
mod entitlements;
pub mod error;
mod http;
mod identity;
mod macho;
pub mod notarize;
pub mod project;
pub mod report;
mod requirement;
mod seal;
pub mod sign;
pub mod staple;
mod ticket;
pub mod verify;
