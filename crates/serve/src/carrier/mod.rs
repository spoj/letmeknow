//! Plane 2 blind Store-and-Forward (S&F) carrier: SQLite [`store::MailboxStore`],
//! sharded zero-polling [`watch::WatchHub`], and isolated HTTP [`service::CarrierService`].

pub mod service;
pub mod store;
pub mod watch;

pub use service::{
    CarrierPolicy, CarrierService, SF_MAX_PULL_REQ_BYTES, SF_MAX_PUT_BYTES,
    SF_MAX_WATCH_REQ_BYTES, SF_NEW_TAGS_PER_DAY, SF_PULL_MIB_PER_MIN, SF_PULLS_PER_MIN,
    SF_PUT_MIB_PER_HOUR, SF_PUTS_PER_MIN, SF_SOURCE_DISK_DIVISOR, SF_TAG_BYTES, SF_TAG_ITEMS,
    SF_WATCHES_PER_MIN, SF_WATCHES_PER_SOURCE,
};
pub use store::{
    FullScope, MailboxStore, MaintainReport, POWER_LOSS_SEQ_BUMP, PullPage, PutError, PutResult,
    SF_DISK_DEFAULT, SF_RAM_DISK_DEFAULT, SourceKeys, SpaceProbe, StoreConfig, fs_space,
};
pub use watch::{WatchGuard, WatchHub};
