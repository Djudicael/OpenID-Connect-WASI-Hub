//! Core traits abstracting over I/O and time.

pub mod clock;
pub mod email;
pub mod hasher;
pub mod noop_email;
pub mod repository;
pub mod token_service;

#[cfg(test)]
pub mod mocks;

pub use clock::Clock;
pub use email::{EmailMessage, EmailSender};
pub use hasher::{Hasher, hash_client_secret, hash_client_secret_or_argon2, verify_client_secret};
pub use noop_email::NoOpEmailSender;
pub use token_service::TokenService;
pub use token_service::VerifiedAccessToken;
