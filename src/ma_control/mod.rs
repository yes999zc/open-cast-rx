//! Lightweight Music Assistant (`2.11.1+`) WebSocket & HTTP control plane (`feature = "ma-control"`).

pub mod types;
pub mod ws_client;

pub use types::{
    MaBearerToken, MaControlConfig, MaMediaItem, MaMediaType, MaPlayer, MaPushEvent,
    MaQueueCommand, MaQueueOption, MaSearchResults, MaServerInfo,
};
pub use ws_client::{MaControlClient, MaPlayerControl};
