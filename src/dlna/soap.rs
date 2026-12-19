//! UPnP SOAP action dispatch for `AVTransport:1`, `RenderingControl:1`, and `ConnectionManager:1`.

use crate::dlna::transport::DlnaTransport;
use crate::dlna::xml::{
    build_soap_response, format_upnp_time, SoapFault, SoapRequest, SERVICE_AV_TRANSPORT,
    SERVICE_CONNECTION_MANAGER, SERVICE_RENDERING_CONTROL,
};

/// Supported sink protocol info advertised by `ConnectionManager:GetProtocolInfo`.
pub const SINK_PROTOCOL_INFO: &str = concat!(
    "http-get:*:audio/mpeg:*,",
    "http-get:*:audio/flac:*,",
    "http-get:*:audio/x-flac:*,",
    "http-get:*:audio/wav:*,",
    "http-get:*:audio/x-wav:*,",
    "http-get:*:audio/L16;rate=44100;channels=2:*,",
    "http-get:*:audio/L16;rate=48000;channels=2:*,",
    "http-get:*:audio/mp4:*,",
    "http-get:*:audio/aac:*,",
    "http-get:*:audio/ogg:*,",
    "http-get:*:application/ogg:*"
);

/// Dispatch an `AVTransport:1` SOAP action against `transport`.
pub async fn handle_avtransport(
    transport: &DlnaTransport,
    req: &SoapRequest,
) -> Result<String, SoapFault> {
    validate_instance_id(req.arg("InstanceID"))?;
    match req.action.as_str() {
        "SetAVTransportURI" => {
            let uri = req.arg("CurrentURI").unwrap_or("").trim().to_owned();
            let meta = req.arg("CurrentURIMetaData").unwrap_or("").to_owned();
            transport.set_av_transport_uri(uri, meta).await?;
            Ok(build_soap_response(
                SERVICE_AV_TRANSPORT,
                "SetAVTransportURI",
                &[],
            ))
        }
        "SetNextAVTransportURI" => {
            let uri = req.arg("NextURI").unwrap_or("").trim().to_owned();
            let meta = req.arg("NextURIMetaData").unwrap_or("").to_owned();
            transport.set_next_av_transport_uri(uri, meta).await?;
            Ok(build_soap_response(
                SERVICE_AV_TRANSPORT,
                "SetNextAVTransportURI",
                &[],
            ))
        }
        "Play" => {
            let speed = req.arg("Speed").unwrap_or("1").trim();
            if !speed.is_empty() && speed != "1" {
                return Err(SoapFault::new(717, "Play speed not supported"));
            }
            transport.play().await?;
            Ok(build_soap_response(SERVICE_AV_TRANSPORT, "Play", &[]))
        }
        "Pause" => {
            transport.pause().await?;
            Ok(build_soap_response(SERVICE_AV_TRANSPORT, "Pause", &[]))
        }
        "Stop" => {
            transport.stop("stopped").await;
            Ok(build_soap_response(SERVICE_AV_TRANSPORT, "Stop", &[]))
        }
        "Seek" => {
            let unit = req.arg("Unit").unwrap_or("").trim();
            let target = req.arg("Target").unwrap_or("").trim();
            transport.seek(unit, target).await?;
            Ok(build_soap_response(SERVICE_AV_TRANSPORT, "Seek", &[]))
        }
        "GetTransportInfo" => {
            let (state, status) = transport.transport_info().await;
            Ok(build_soap_response(
                SERVICE_AV_TRANSPORT,
                "GetTransportInfo",
                &[
                    ("CurrentTransportState", state.as_upnp_str()),
                    ("CurrentTransportStatus", status),
                    ("CurrentSpeed", "1"),
                ],
            ))
        }
        "GetPositionInfo" => {
            let pos = transport.position_info().await;
            let track = if pos.has_media { "1" } else { "0" };
            let dur_str = format_upnp_time(pos.duration_ms);
            let pos_str = format_upnp_time(pos.position_ms);
            Ok(build_soap_response(
                SERVICE_AV_TRANSPORT,
                "GetPositionInfo",
                &[
                    ("Track", track),
                    ("TrackDuration", &dur_str),
                    ("TrackMetaData", &pos.metadata),
                    ("TrackURI", &pos.uri),
                    ("RelTime", &pos_str),
                    ("AbsTime", &pos_str),
                    ("RelCount", "2147483647"),
                    ("AbsCount", "2147483647"),
                ],
            ))
        }
        "GetMediaInfo" => {
            let info = transport.media_info().await;
            let nr_tracks = if info.has_media { "1" } else { "0" };
            let dur_str = format_upnp_time(info.duration_ms);
            Ok(build_soap_response(
                SERVICE_AV_TRANSPORT,
                "GetMediaInfo",
                &[
                    ("NrTracks", nr_tracks),
                    ("MediaDuration", &dur_str),
                    ("CurrentURI", &info.current_uri),
                    ("CurrentURIMetaData", &info.current_metadata),
                    ("NextURI", &info.next_uri),
                    ("NextURIMetaData", &info.next_metadata),
                    ("PlayMedium", "NETWORK"),
                    ("RecordMedium", "NOT_IMPLEMENTED"),
                    ("WriteStatus", "NOT_IMPLEMENTED"),
                ],
            ))
        }
        "GetDeviceCapabilities" => Ok(build_soap_response(
            SERVICE_AV_TRANSPORT,
            "GetDeviceCapabilities",
            &[
                ("PlayMedia", "NETWORK"),
                ("RecMedia", "NOT_IMPLEMENTED"),
                ("RecQualityModes", "NOT_IMPLEMENTED"),
            ],
        )),
        "GetTransportSettings" => Ok(build_soap_response(
            SERVICE_AV_TRANSPORT,
            "GetTransportSettings",
            &[
                ("PlayMode", "NORMAL"),
                ("RecQualityMode", "NOT_IMPLEMENTED"),
            ],
        )),
        other => Err(SoapFault::invalid_action(other)),
    }
}

/// Dispatch a `RenderingControl:1` SOAP action against `transport`.
pub async fn handle_renderingcontrol(
    transport: &DlnaTransport,
    req: &SoapRequest,
) -> Result<String, SoapFault> {
    validate_instance_id(req.arg("InstanceID"))?;
    if let Some(ch) = req.arg("Channel") {
        let trimmed = ch.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("Master") {
            return Err(SoapFault::invalid_args("unsupported audio channel"));
        }
    }
    match req.action.as_str() {
        "GetVolume" => {
            let vol = transport.volume().await.to_string();
            Ok(build_soap_response(
                SERVICE_RENDERING_CONTROL,
                "GetVolume",
                &[("CurrentVolume", &vol)],
            ))
        }
        "SetVolume" => {
            let raw = req
                .arg("DesiredVolume")
                .ok_or_else(|| SoapFault::invalid_args("missing DesiredVolume"))?;
            let desired: u8 = raw
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&v| v <= 100)
                .map(|v| v as u8)
                .ok_or_else(|| SoapFault::invalid_args("DesiredVolume must be 0..=100"))?;
            transport.set_remote_volume(desired).await?;
            Ok(build_soap_response(
                SERVICE_RENDERING_CONTROL,
                "SetVolume",
                &[],
            ))
        }
        "GetMute" => {
            let mute = if transport.muted().await { "1" } else { "0" };
            Ok(build_soap_response(
                SERVICE_RENDERING_CONTROL,
                "GetMute",
                &[("CurrentMute", mute)],
            ))
        }
        "SetMute" => {
            let raw = req
                .arg("DesiredMute")
                .ok_or_else(|| SoapFault::invalid_args("missing DesiredMute"))?;
            let desired = parse_upnp_bool(raw)
                .ok_or_else(|| SoapFault::invalid_args("DesiredMute must be 0/1/true/false"))?;
            transport.set_remote_mute(desired).await?;
            Ok(build_soap_response(
                SERVICE_RENDERING_CONTROL,
                "SetMute",
                &[],
            ))
        }
        other => Err(SoapFault::invalid_action(other)),
    }
}

/// Dispatch a `ConnectionManager:1` SOAP action.
pub fn handle_connectionmanager(req: &SoapRequest) -> Result<String, SoapFault> {
    match req.action.as_str() {
        "GetProtocolInfo" => Ok(build_soap_response(
            SERVICE_CONNECTION_MANAGER,
            "GetProtocolInfo",
            &[("Source", ""), ("Sink", SINK_PROTOCOL_INFO)],
        )),
        "GetCurrentConnectionIDs" => Ok(build_soap_response(
            SERVICE_CONNECTION_MANAGER,
            "GetCurrentConnectionIDs",
            &[("ConnectionIDs", "0")],
        )),
        "GetCurrentConnectionInfo" => {
            if let Some(cid) = req.arg("ConnectionID") {
                if !cid.trim().is_empty() && cid.trim() != "0" {
                    return Err(SoapFault::new(706, "Invalid connection reference"));
                }
            }
            Ok(build_soap_response(
                SERVICE_CONNECTION_MANAGER,
                "GetCurrentConnectionInfo",
                &[
                    ("RcsID", "0"),
                    ("AVTransportID", "0"),
                    ("ProtocolInfo", ""),
                    ("PeerConnectionManager", ""),
                    ("PeerConnectionID", "-1"),
                    ("Direction", "Input"),
                    ("Status", "OK"),
                ],
            ))
        }
        other => Err(SoapFault::invalid_action(other)),
    }
}

fn validate_instance_id(raw: Option<&str>) -> Result<(), SoapFault> {
    match raw.map(str::trim) {
        None | Some("") | Some("0") => Ok(()),
        _ => Err(SoapFault::invalid_instance_id()),
    }
}

fn parse_upnp_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}
