//! Pure-Rust mDNS discovery (`_sendspin-server._tcp.local.`) and advertisement
//! (`_sendspin._tcp.local.`) using `mdns-sd`.
//!
//! Strictly enforces `Sendspin/spec/connection.md` address & path rules:
//! - Rejects loopback or unspecified addresses (including IPv4-mapped IPv6 forms),
//! - Rejects advertised `path` values that fail RFC 3986 `path-absolute`,
//! - Validates `server_id` as a 43-character base64url Curve25519 public key.

use std::collections::HashMap;
use std::net::IpAddr;

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::mpsc;

use crate::sendspin::noise::decode_b64url_32;
use crate::url_guard::{is_rfc3986_path_absolute, UrlGuard, UrlPolicy};
use crate::CastError;

/// Normative mDNS service type advertised by Sendspin servers (`connection.md`).
pub const SERVICE_TYPE_SERVER: &str = "_sendspin-server._tcp.local.";

/// Normative mDNS service type advertised by Sendspin clients in server-initiated mode (`connection.md`).
pub const SERVICE_TYPE_CLIENT: &str = "_sendspin._tcp.local.";

/// Recommended default port for server-initiated Sendspin clients (`connection.md`).
pub const DEFAULT_CLIENT_PORT: u16 = 8928;

/// Recommended default WebSocket endpoint path (`connection.md`).
pub const DEFAULT_ENDPOINT_PATH: &str = "/sendspin";

/// Validated Sendspin server discovered over mDNS (`_sendspin-server._tcp.local.`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSendspinServer {
    /// 43-char base64url Curve25519 `server_id` parsed from the mDNS instance name.
    pub server_id: String,
    /// Optional discovery-time friendly name hint from TXT `name`.
    pub name: Option<String>,
    /// Filtered non-loopback, non-unspecified IP addresses (IPv4 sorted before IPv6).
    pub addresses: Vec<IpAddr>,
    /// WebSocket server port (typically `8927`).
    pub port: u16,
    /// Validated RFC 3986 `path-absolute` WebSocket path (typically `"/sendspin"`).
    pub path: String,
    /// Full mDNS service instance name.
    pub fullname: String,
}

impl DiscoveredSendspinServer {
    /// Construct a plain `ws://` URL for the first valid address (`connection.md`).
    #[must_use]
    pub fn ws_url(&self) -> Option<String> {
        let addr = self.addresses.first()?;
        Some(match addr {
            IpAddr::V4(v4) => format!("ws://{v4}:{}{}", self.port, self.path),
            IpAddr::V6(v6) => format!("ws://[{v6}]:{}{}", self.port, self.path),
        })
    }
}

/// Parse and validate raw mDNS discovery fields against `connection.md` rules.
pub fn parse_discovered_server(
    fullname: &str,
    addresses: &[IpAddr],
    port: u16,
    txt_path: Option<&str>,
    txt_name: Option<&str>,
) -> Result<DiscoveredSendspinServer, CastError> {
    let instance = fullname
        .strip_suffix(&format!(".{SERVICE_TYPE_SERVER}"))
        .or_else(|| fullname.split('.').next())
        .unwrap_or(fullname);

    // Normative: server_id is 43-char base64url-encoded 32 B Curve25519 static pubkey.
    let _ = decode_b64url_32(instance)?;

    let path = txt_path.ok_or_else(|| {
        CastError::Mdns("sendspin mDNS record missing required TXT 'path'".to_owned())
    })?;
    if !is_rfc3986_path_absolute(path) {
        return Err(CastError::Mdns(format!(
            "sendspin mDNS TXT 'path' is not RFC 3986 path-absolute: '{path}'"
        )));
    }
    if port == 0 {
        return Err(CastError::Mdns(
            "sendspin mDNS port must be non-zero".to_owned(),
        ));
    }

    // Normative connection.md: MUST NOT connect to loopback or unspecified addresses (incl. IPv4-mapped).
    let guard = UrlGuard::new(UrlPolicy::LanOnly).with_block_loopback(true);
    let mut valid_ips: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|ip| guard.validate_ip(*ip, Some(port)).is_ok())
        .collect();
    // Prefer IPv4 first for deterministic URL selection.
    valid_ips.sort_by_key(|ip| match ip {
        IpAddr::V4(_) => 0u8,
        IpAddr::V6(_) => 1u8,
    });
    valid_ips.dedup();

    if valid_ips.is_empty() {
        return Err(CastError::Mdns(
            "sendspin mDNS record contains no valid non-loopback LAN addresses".to_owned(),
        ));
    }

    Ok(DiscoveredSendspinServer {
        server_id: instance.to_owned(),
        name: txt_name.map(ToOwned::to_owned),
        addresses: valid_ips,
        port,
        path: path.to_owned(),
        fullname: fullname.to_owned(),
    })
}

/// High-level mDNS discovery events for Sendspin servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendspinMdnsEvent {
    /// A valid Sendspin server was discovered or updated.
    Discovered(DiscoveredSendspinServer),
    /// A previously seen Sendspin server mDNS service was removed.
    Removed {
        /// Full mDNS service name.
        fullname: String,
    },
}

/// Pure-Rust mDNS browser for `_sendspin-server._tcp.local.`.
pub struct SendspinMdnsBrowser {
    daemon: ServiceDaemon,
}

impl SendspinMdnsBrowser {
    /// Start browsing `_sendspin-server._tcp.local.` and emit validated events over a bounded channel.
    pub fn start(
        channel_capacity: usize,
    ) -> Result<(Self, mpsc::Receiver<SendspinMdnsEvent>), CastError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| CastError::Mdns(format!("mdns daemon start failed: {e}")))?;
        let browse_rx = daemon
            .browse(SERVICE_TYPE_SERVER)
            .map_err(|e| CastError::Mdns(format!("mdns browse failed: {e}")))?;
        let (tx, rx) = mpsc::channel(channel_capacity.max(8));

        tokio::spawn(async move {
            while let Ok(event) = browse_rx.recv_async().await {
                match event {
                    ServiceEvent::ServiceResolved(info) => {
                        let ips: Vec<IpAddr> = info
                            .get_addresses()
                            .iter()
                            .map(|scoped| scoped.to_ip_addr())
                            .collect();
                        let props = info.get_properties();
                        let txt_path = props.get_property_val_str("path");
                        let txt_name = props.get_property_val_str("name");
                        match parse_discovered_server(
                            info.get_fullname(),
                            &ips,
                            info.get_port(),
                            txt_path,
                            txt_name,
                        ) {
                            Ok(server) => {
                                if tx
                                    .send(SendspinMdnsEvent::Discovered(server))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    fullname = info.get_fullname(),
                                    error = %err,
                                    "ignoring invalid sendspin mDNS server record"
                                );
                            }
                        }
                    }
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        if tx
                            .send(SendspinMdnsEvent::Removed { fullname })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        });

        Ok((Self { daemon }, rx))
    }

    /// Shut down the underlying mDNS daemon cleanly.
    pub fn shutdown(self) -> Result<(), CastError> {
        let _ = self.daemon.stop_browse(SERVICE_TYPE_SERVER);
        self.daemon
            .shutdown()
            .map_err(|e| CastError::Mdns(format!("mdns daemon shutdown failed: {e}")))?;
        Ok(())
    }
}

/// Pure-Rust mDNS advertiser for `_sendspin._tcp.local.` (server-initiated mode).
pub struct SendspinMdnsAdvertiser {
    daemon: ServiceDaemon,
    fullname: String,
}

impl SendspinMdnsAdvertiser {
    /// Advertise a Sendspin client on `_sendspin._tcp.local.` with required TXT `path` and optional `name`.
    pub fn start(
        client_id: &str,
        host_name: &str,
        port: u16,
        path: &str,
        friendly_name: Option<&str>,
    ) -> Result<Self, CastError> {
        let _ = decode_b64url_32(client_id)?;
        if !is_rfc3986_path_absolute(path) {
            return Err(CastError::Mdns(format!(
                "advertised path '{path}' must match RFC 3986 path-absolute"
            )));
        }
        let daemon = ServiceDaemon::new()
            .map_err(|e| CastError::Mdns(format!("mdns daemon start failed: {e}")))?;

        let mut props: HashMap<String, String> = HashMap::new();
        props.insert("path".to_owned(), path.to_owned());
        if let Some(name) = friendly_name {
            props.insert("name".to_owned(), name.to_owned());
        }

        let host_fqdn = if host_name.ends_with(".local.") {
            host_name.to_owned()
        } else {
            format!("{host_name}.local.")
        };

        let info = ServiceInfo::new(SERVICE_TYPE_CLIENT, client_id, &host_fqdn, (), port, props)
            .map_err(|e| CastError::Mdns(format!("mdns service info build failed: {e}")))?
            .enable_addr_auto();

        let fullname = info.get_fullname().to_owned();
        daemon
            .register(info)
            .map_err(|e| CastError::Mdns(format!("mdns register failed: {e}")))?;

        Ok(Self { daemon, fullname })
    }

    /// Full registered mDNS service name.
    #[must_use]
    pub fn fullname(&self) -> &str {
        &self.fullname
    }

    /// Unregister the service and stop the mDNS daemon cleanly.
    pub fn shutdown(self) -> Result<(), CastError> {
        let _ = self.daemon.unregister(&self.fullname);
        self.daemon
            .shutdown()
            .map_err(|e| CastError::Mdns(format!("mdns shutdown failed: {e}")))?;
        Ok(())
    }
}
