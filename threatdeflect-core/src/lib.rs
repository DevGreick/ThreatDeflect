//! # threatdeflect-core
//!
//! High-performance secret detection, confidence scoring, and IOC extraction engine.
//!
//! ## Overview
//!
//! This crate provides a configurable analyzer that scans source code for:
//! - Leaked credentials (AWS keys, GitHub tokens, API keys, etc.)
//! - Suspicious commands (reverse shells, crypto miners, encoded payloads)
//! - Indicators of Compromise (http and https URLs, including encoded ones)
//!
//! Each finding includes a **confidence score** (0.0–1.0) based on the rule, format validation
//! (checksums and structure), Shannon entropy, placeholder detection, and file context (test/production/example).
//!
//! ## Quick start
//!
//! ```rust
//! use threatdeflect_core::SecretAnalyzer;
//!
//! let rules = vec![
//!     ("AWS Key".to_string(), r"AKIA[0-9A-Z]{16}".to_string()),
//! ];
//! let analyzer = SecretAnalyzer::new(rules, Vec::<(String, String)>::new())?;
//! let result = analyzer.analyze_content(concat!("key = 'AKIA", "Z7QM4KXV2HJD5NPR'"), "config.py", "config.py");
//! assert!(!result.findings.is_empty());
//! # Ok::<(), threatdeflect_core::AnalyzerError>(())
//! ```

pub mod analyzer;
pub mod commands;
pub mod confidence;
pub mod context;
pub mod error;
pub mod heuristics;
pub mod types;
pub mod validators;
pub mod walker;

pub use analyzer::SecretAnalyzer;
pub use error::AnalyzerError;
pub use types::{AnalysisResult, FileContext, Finding, Ioc};
pub use walker::{list_scannable_files, list_scannable_files_with, walk_repository, WalkOptions, WalkReport};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
