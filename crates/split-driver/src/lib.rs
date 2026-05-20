//! Split driver crate skeleton for nsp.
//!
//! Runtime configuration, policy application, and process wiring are
//! intentionally left to later SPLIT phases.

#![deny(unsafe_code)]

pub mod driver;
pub mod error;
pub mod ipset;
pub mod mangle;
pub mod marker;
pub mod policy;
pub mod source;

pub use driver::{
    load_settings_from_db, load_settings_record_from_db, restore_settings_record_to_db,
    save_settings_to_db, SplitDriver, SplitDriverHandle, SplitStatus, SplitTunnelSettingsRecord,
};
pub use error::{Result, SplitError};
pub use marker::{
    apply_so_mark, IpSetBackedMarker, IpSetBackedMarkerInner, NoopMarker, SplitMarker,
};
pub use source::{DefaultSourceFetcher, Source, SourceError, SourceFetcher, SourceSnapshot};
