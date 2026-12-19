//! Clean-room UPnP/DLNA SOAP & DIDL-Lite XML serializers and hardened bounded parsers.
//!
//! Security invariants:
//! - Strict byte caps (`MAX_SOAP_BODY_BYTES = 64 KiB`, `MAX_DIDL_BYTES = 32 KiB`).
//! - Unconditional rejection of DTD / entity declarations (`<!DOCTYPE`, `<!ENTITY`,
//!   `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`) to eliminate XXE and billion-laughs attacks.
//! - Single-pass decoding of the 5 XML 1.0 predefined entities and bounded numeric character
//!   references (never recursive).

use std::fmt::Write as _;

use crate::CastError;

pub use crate::dlna::scpd::{
    build_device_description_xml, scpd_avtransport_xml, scpd_connectionmanager_xml,
    scpd_renderingcontrol_xml, DlnaDeviceInfo, DEVICE_MEDIA_RENDERER, SERVICE_AV_TRANSPORT,
    SERVICE_CONNECTION_MANAGER, SERVICE_RENDERING_CONTROL,
};

/// Maximum accepted SOAP HTTP request body size (`64 KiB`).
pub const MAX_SOAP_BODY_BYTES: usize = 64 * 1024;

/// Maximum accepted DIDL-Lite metadata XML size (`32 KiB`).
pub const MAX_DIDL_BYTES: usize = 32 * 1024;

/// Maximum XML nesting depth accepted by the bounded parser.
const MAX_XML_DEPTH: usize = 32;

/// Parsed SOAP action invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapRequest {
    /// Local action name (namespace prefix stripped, e.g., `"SetAVTransportURI"`).
    pub action: String,
    /// Ordered argument `(local_name, decoded_value)` pairs.
    pub args: Vec<(String, String)>,
}

impl SoapRequest {
    /// Lookup an argument value by local tag name (case-sensitive per UPnP SOAP).
    #[must_use]
    pub fn arg(&self, name: &str) -> Option<&str> {
        self.args
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// UPnP SOAP fault returned with HTTP `500 Internal Server Error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapFault {
    /// Standard UPnP error code (`401`, `402`, `501`, `701`, `710`, `711`, `714`, `716`, `718`).
    pub code: u16,
    /// Short human-readable UPnP error description.
    pub description: String,
}

impl SoapFault {
    /// Create a UPnP SOAP fault.
    #[must_use]
    pub fn new(code: u16, description: impl Into<String>) -> Self {
        Self {
            code,
            description: description.into(),
        }
    }

    /// `401 Invalid Action`.
    #[must_use]
    pub fn invalid_action(action: &str) -> Self {
        Self::new(401, format!("Invalid Action: {action}"))
    }

    /// `402 Invalid Args`.
    #[must_use]
    pub fn invalid_args(msg: impl Into<String>) -> Self {
        Self::new(402, msg)
    }

    /// `501 Action Failed`.
    #[must_use]
    pub fn action_failed(msg: impl Into<String>) -> Self {
        Self::new(501, msg)
    }

    /// `701 Transition not available`.
    #[must_use]
    pub fn transition_not_available(msg: impl Into<String>) -> Self {
        Self::new(701, msg)
    }

    /// `710 Seek mode not supported`.
    #[must_use]
    pub fn seek_mode_not_supported() -> Self {
        Self::new(710, "Seek mode not supported")
    }

    /// `711 Illegal seek target`.
    #[must_use]
    pub fn illegal_seek_target() -> Self {
        Self::new(711, "Illegal seek target")
    }

    /// `714 Illegal MIME-type`.
    #[must_use]
    pub fn illegal_mime_type(msg: impl Into<String>) -> Self {
        Self::new(714, msg)
    }

    /// `716 Resource not found`.
    #[must_use]
    pub fn resource_not_found(msg: impl Into<String>) -> Self {
        Self::new(716, msg)
    }

    /// `718 Invalid InstanceID`.
    #[must_use]
    pub fn invalid_instance_id() -> Self {
        Self::new(718, "Invalid InstanceID")
    }
}

/// Metadata extracted safely from UPnP DIDL-Lite `CurrentURIMetaData`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DidlMetadata {
    /// Track title (`dc:title`).
    pub title: Option<String>,
    /// Artist (`upnp:artist` or fallback `dc:creator`).
    pub artist: Option<String>,
    /// Album (`upnp:album`).
    pub album: Option<String>,
    /// Album artwork URI (`upnp:albumArtURI`, must be validated with [`crate::UrlGuard`] before use).
    pub album_art_uri: Option<String>,
    /// Parsed track duration in milliseconds from `<res duration="...">`.
    pub duration_ms: Option<u64>,
    /// Raw `protocolInfo` attribute from `<res protocolInfo="...">`.
    pub protocol_info: Option<String>,
}

/// Snapshot of AVTransport fields serialized into GENA `LastChange` XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvTransportLastChange<'a> {
    /// Current UPnP transport state (`NO_MEDIA_PRESENT`, `STOPPED`, `PLAYING`, `PAUSED_PLAYBACK`,
    /// `TRANSITIONING`).
    pub transport_state: &'a str,
    /// Current UPnP transport status (`OK` or `ERROR_OCCURRED`).
    pub transport_status: &'a str,
    /// Active media URI (empty string when unloaded).
    pub current_uri: &'a str,
    /// Active raw DIDL-Lite metadata string.
    pub current_uri_metadata: &'a str,
    /// Formatted duration string (`H:MM:SS`).
    pub track_duration: &'a str,
}

/// Escape arbitrary text or attribute values safely for XML 1.0 (`&`, `<`, `>`, `"`, `'`).
///
/// Illegal XML 1.0 control characters (except `\t`, `\n`, `\r`) are stripped.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Single-pass XML entity decoder supporting only the 5 predefined XML 1.0 entities and bounded
/// numeric character references (`&#ddd;` / `&#xhhh;`). Never expands custom entities.
pub fn xml_unescape(input: &str) -> Result<String, CastError> {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &input[i + 1..];
            let Some(semi) = rest.find(';') else {
                return Err(CastError::Protocol(
                    "unterminated XML entity reference".to_owned(),
                ));
            };
            if semi == 0 || semi > 16 {
                return Err(CastError::Protocol(
                    "invalid or oversized XML entity reference".to_owned(),
                ));
            }
            let ent = &rest[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with('#') => {
                    let code = if let Some(hex) =
                        ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                    {
                        u32::from_str_radix(hex, 16)
                    } else {
                        ent[1..].parse::<u32>()
                    }
                    .map_err(|_| {
                        CastError::Protocol(format!("invalid numeric XML entity '&{ent};'"))
                    })?;
                    let valid_ch = char::from_u32(code)
                        .filter(|&c| c == '\t' || c == '\n' || c == '\r' || (c as u32) >= 0x20)
                        .ok_or_else(|| {
                            CastError::Protocol(format!(
                                "disallowed XML character reference '&#{code};'"
                            ))
                        })?;
                    out.push(valid_ch);
                }
                _ => {
                    return Err(CastError::Protocol(format!(
                        "forbidden custom XML entity '&{ent};'"
                    )));
                }
            }
            i += semi + 2;
        } else {
            let ch = input[i..]
                .chars()
                .next()
                .ok_or_else(|| CastError::Protocol("invalid UTF-8 boundary in XML".to_owned()))?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Reject DTD declarations, external/internal entity declarations, and NUL bytes to neutralize
/// XXE and entity-expansion (billion-laughs) payloads.
pub fn reject_unsafe_xml_constructs(raw: &str) -> Result<(), CastError> {
    if raw.as_bytes().contains(&0) {
        return Err(CastError::Protocol("NUL byte in XML payload".to_owned()));
    }
    let upper = raw.to_ascii_uppercase();
    for forbidden in [
        "<!DOCTYPE",
        "<!ENTITY",
        "<!ELEMENT",
        "<!ATTLIST",
        "<!NOTATION",
    ] {
        if upper.contains(forbidden) {
            return Err(CastError::Protocol(format!(
                "forbidden XML construct '{forbidden}' rejected"
            )));
        }
    }
    Ok(())
}

/// Format milliseconds as UPnP `H:MM:SS` (`"0:00:00"` for zero).
#[must_use]
pub fn format_upnp_time(ms: u64) -> String {
    let total_secs = ms / 1_000;
    let hours = total_secs / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    format!("{hours}:{mins:02}:{secs:02}")
}

/// Parse UPnP `REL_TIME` (`H:MM:SS`, `HH:MM:SS.fff`, or `MM:SS`) into milliseconds.
#[must_use]
pub fn parse_upnp_time(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("NOT_IMPLEMENTED") {
        return None;
    }
    let trimmed = trimmed.strip_prefix('+').unwrap_or(trimmed);
    let parts: Vec<&str> = trimmed.split(':').collect();
    let (h_str, m_str, s_part) = match parts.as_slice() {
        [h, m, s] => (*h, *m, *s),
        [m, s] => ("0", *m, *s),
        _ => return None,
    };
    let hours: u64 = h_str.parse().ok()?;
    let mins: u64 = m_str.parse().ok()?;
    if mins >= 60 {
        return None;
    }
    let (secs_str, frac_str) = match s_part.split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (s_part, None),
    };
    let secs: u64 = secs_str.parse().ok()?;
    if secs >= 60 {
        return None;
    }
    let millis: u64 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let digits: String = f.chars().take(3).collect();
            let mut val: u64 = digits.parse().ok()?;
            for _ in digits.len()..3 {
                val *= 10;
            }
            val
        }
    };
    hours
        .checked_mul(3_600_000)?
        .checked_add(mins.checked_mul(60_000)?)?
        .checked_add(secs.checked_mul(1_000)?)?
        .checked_add(millis)
}

/// Build a compliant SOAP 1.1 action response XML envelope.
#[must_use]
pub fn build_soap_response(service_type: &str, action: &str, fields: &[(&str, &str)]) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:{action}Response xmlns:u=\"{service}\">",
        action = xml_escape(action),
        service = xml_escape(service_type),
    );
    for (k, v) in fields {
        let _ = write!(out, "<{k}>{}</{k}>", xml_escape(v));
    }
    let _ = write!(
        out,
        "</u:{action}Response></s:Body></s:Envelope>",
        action = xml_escape(action)
    );
    out
}

/// Build a compliant UPnP SOAP 1.1 fault XML envelope.
#[must_use]
pub fn build_soap_fault(fault: &SoapFault) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>\
<detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\">\
<errorCode>{code}</errorCode><errorDescription>{desc}</errorDescription>\
</UPnPError></detail></s:Fault></s:Body></s:Envelope>",
        code = fault.code,
        desc = xml_escape(&fault.description),
    )
}

/// Build a GENA `e:propertyset` carrying an escaped UPnP `AVTransport:1` `LastChange` event.
#[must_use]
pub fn build_avtransport_last_change(snap: &AvTransportLastChange<'_>) -> String {
    let inner = format!(
        "<Event xmlns=\"urn:schemas-upnp-org:metadata-1-0/AVT/\">\
<InstanceID val=\"0\">\
<TransportState val=\"{state}\"/>\
<TransportStatus val=\"{status}\"/>\
<AVTransportURI val=\"{uri}\"/>\
<AVTransportURIMetaData val=\"{meta}\"/>\
<CurrentTrackDuration val=\"{dur}\"/>\
</InstanceID></Event>",
        state = xml_escape(snap.transport_state),
        status = xml_escape(snap.transport_status),
        uri = xml_escape(snap.current_uri),
        meta = xml_escape(snap.current_uri_metadata),
        dur = xml_escape(snap.track_duration),
    );
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<e:propertyset xmlns:e=\"urn:schemas-upnp-org:event-1-0\">\
<e:property><LastChange>{}</LastChange></e:property></e:propertyset>",
        xml_escape(&inner)
    )
}

/// Build a GENA `e:propertyset` carrying an escaped UPnP `RenderingControl:1` `LastChange` event.
#[must_use]
pub fn build_renderingcontrol_last_change(volume: u8, muted: bool) -> String {
    let mute_val = if muted { "1" } else { "0" };
    let inner = format!(
        "<Event xmlns=\"urn:schemas-upnp-org:metadata-1-0/RCS/\">\
<InstanceID val=\"0\">\
<Volume channel=\"Master\" val=\"{vol}\"/>\
<Mute channel=\"Master\" val=\"{mute}\"/>\
</InstanceID></Event>",
        vol = volume.min(100),
        mute = mute_val,
    );
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<e:propertyset xmlns:e=\"urn:schemas-upnp-org:event-1-0\">\
<e:property><LastChange>{}</LastChange></e:property></e:propertyset>",
        xml_escape(&inner)
    )
}

/// Build a GENA `e:propertyset` for `ConnectionManager:1`.
#[must_use]
pub fn build_connectionmanager_event(sink_protocol_info: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<e:propertyset xmlns:e=\"urn:schemas-upnp-org:event-1-0\">\
<e:property><SourceProtocolInfo></SourceProtocolInfo></e:property>\
<e:property><SinkProtocolInfo>{}</SinkProtocolInfo></e:property>\
<e:property><CurrentConnectionIDs>0</CurrentConnectionIDs></e:property>\
</e:propertyset>",
        xml_escape(sink_protocol_info)
    )
}

/// Parse a bounded SOAP 1.1 request body (and optional `SOAPACTION` header).
pub fn parse_soap_request(
    soap_action_header: Option<&str>,
    body: &[u8],
) -> Result<SoapRequest, SoapFault> {
    if body.len() > MAX_SOAP_BODY_BYTES {
        return Err(SoapFault::invalid_args(format!(
            "SOAP body exceeds {MAX_SOAP_BODY_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| SoapFault::invalid_args("SOAP body is not valid UTF-8"))?;
    reject_unsafe_xml_constructs(text).map_err(|e| SoapFault::invalid_args(e.to_string()))?;

    let root = parse_xml_element(text)
        .map_err(|e| SoapFault::invalid_args(format!("malformed SOAP XML: {e}")))?;

    if !root.local_name().eq_ignore_ascii_case("Envelope") {
        return Err(SoapFault::invalid_args("SOAP root must be Envelope"));
    }
    let body_el = root
        .children
        .iter()
        .find(|c| c.local_name().eq_ignore_ascii_case("Body"))
        .ok_or_else(|| SoapFault::invalid_args("SOAP Envelope missing Body"))?;
    let action_el = body_el
        .children
        .first()
        .ok_or_else(|| SoapFault::invalid_args("SOAP Body missing action element"))?;

    let action = action_el.local_name().to_owned();
    if let Some(header_action) = soap_action_header.and_then(extract_soap_action_name) {
        if header_action != action {
            return Err(SoapFault::invalid_action(&header_action));
        }
    }

    let args = action_el
        .children
        .iter()
        .map(|c| (c.local_name().to_owned(), c.text.clone()))
        .collect();

    Ok(SoapRequest { action, args })
}

/// Safely parse bounded UPnP DIDL-Lite XML into [`DidlMetadata`].
pub fn parse_didl_lite(raw: &str) -> Result<DidlMetadata, CastError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DidlMetadata::default());
    }
    if trimmed.len() > MAX_DIDL_BYTES {
        return Err(CastError::Protocol(format!(
            "DIDL-Lite metadata exceeds {MAX_DIDL_BYTES} bytes"
        )));
    }
    reject_unsafe_xml_constructs(trimmed)?;
    let root = parse_xml_element(trimmed)?;

    let mut meta = DidlMetadata::default();
    collect_didl_fields(&root, &mut meta);
    Ok(meta)
}

fn collect_didl_fields(node: &XmlNode, meta: &mut DidlMetadata) {
    let local = node.local_name();
    let trimmed = node.text.trim();
    match local {
        "title" if meta.title.is_none() && !trimmed.is_empty() => {
            meta.title = Some(trimmed.to_owned());
        }
        "artist" if !trimmed.is_empty() => meta.artist = Some(trimmed.to_owned()),
        "creator" if meta.artist.is_none() && !trimmed.is_empty() => {
            meta.artist = Some(trimmed.to_owned());
        }
        "album" if meta.album.is_none() && !trimmed.is_empty() => {
            meta.album = Some(trimmed.to_owned());
        }
        "albumArtURI" if meta.album_art_uri.is_none() && !trimmed.is_empty() => {
            meta.album_art_uri = Some(trimmed.to_owned());
        }
        "res" => {
            if meta.duration_ms.is_none() {
                meta.duration_ms = node.attr("duration").and_then(parse_upnp_time);
            }
            if meta.protocol_info.is_none() {
                meta.protocol_info = node
                    .attr("protocolInfo")
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
            }
        }
        _ => {}
    }
    for child in &node.children {
        collect_didl_fields(child, meta);
    }
}

fn extract_soap_action_name(header: &str) -> Option<String> {
    let unquoted = header.trim().trim_matches('"');
    let (_, action) = unquoted.rsplit_once('#')?;
    let cleaned = action.trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

#[derive(Debug)]
struct XmlNode {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<XmlNode>,
}

impl XmlNode {
    fn local_name(&self) -> &str {
        self.name
            .rsplit_once(':')
            .map_or(self.name.as_str(), |(_, local)| local)
    }

    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.rsplit_once(':').map_or(k.as_str(), |(_, l)| l) == name)
            .map(|(_, v)| v.as_str())
    }
}

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.rest().as_bytes().first() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_misc(&mut self) -> Result<(), CastError> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<?") {
                let end = self.rest().find("?>").ok_or_else(|| {
                    CastError::Protocol("unterminated XML processing instruction".to_owned())
                })?;
                self.pos += end + 2;
            } else if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or_else(|| CastError::Protocol("unterminated XML comment".to_owned()))?;
                self.pos += end + 3;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_name(&mut self) -> Result<String, CastError> {
        let start = self.pos;
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(CastError::Protocol("expected XML name".to_owned()));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_attr_value(&mut self) -> Result<String, CastError> {
        let quote = self
            .rest()
            .as_bytes()
            .first()
            .copied()
            .filter(|&b| b == b'"' || b == b'\'')
            .ok_or_else(|| CastError::Protocol("expected quoted XML attribute".to_owned()))?;
        self.pos += 1;
        let start = self.pos;
        let end = self
            .rest()
            .find(quote as char)
            .ok_or_else(|| CastError::Protocol("unterminated XML attribute value".to_owned()))?;
        let raw = &self.src[start..start + end];
        self.pos += end + 1;
        xml_unescape(raw)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlNode, CastError> {
        if depth > MAX_XML_DEPTH {
            return Err(CastError::Protocol("XML nesting depth exceeded".to_owned()));
        }
        self.skip_misc()?;
        if !self.rest().starts_with('<') || self.rest().starts_with("</") {
            return Err(CastError::Protocol("expected XML start tag".to_owned()));
        }
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs = Vec::new();
        loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Ok(XmlNode {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break;
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(CastError::Protocol(
                    "expected '=' in XML attribute".to_owned(),
                ));
            }
            self.pos += 1;
            self.skip_ws();
            attrs.push((attr_name, self.parse_attr_value()?));
        }

        let mut text = String::new();
        let mut children = Vec::new();
        loop {
            if self.rest().is_empty() {
                return Err(CastError::Protocol(format!(
                    "unclosed XML element <{name}>"
                )));
            }
            if self.rest().starts_with("</") {
                self.pos += 2;
                let close_name = self.parse_name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return Err(CastError::Protocol("expected '>' in end tag".to_owned()));
                }
                self.pos += 1;
                if close_name != name {
                    return Err(CastError::Protocol(format!(
                        "mismatched XML closing tag </{close_name}> for <{name}>"
                    )));
                }
                break;
            }
            if self.rest().starts_with("<![CDATA[") {
                self.pos += 9;
                let end = self
                    .rest()
                    .find("]]>")
                    .ok_or_else(|| CastError::Protocol("unterminated CDATA section".to_owned()))?;
                text.push_str(&self.rest()[..end]);
                self.pos += end + 3;
            } else if self.rest().starts_with("<!--") {
                let end = self
                    .rest()
                    .find("-->")
                    .ok_or_else(|| CastError::Protocol("unterminated XML comment".to_owned()))?;
                self.pos += end + 3;
            } else if self.rest().starts_with("<?") {
                let end = self.rest().find("?>").ok_or_else(|| {
                    CastError::Protocol("unterminated XML processing instruction".to_owned())
                })?;
                self.pos += end + 2;
            } else if self.rest().starts_with('<') {
                children.push(self.parse_element(depth + 1)?);
            } else {
                let end = self.rest().find('<').unwrap_or(self.rest().len());
                text.push_str(&xml_unescape(&self.rest()[..end])?);
                self.pos += end;
            }
        }

        Ok(XmlNode {
            name,
            attrs,
            text,
            children,
        })
    }
}

fn parse_xml_element(raw: &str) -> Result<XmlNode, CastError> {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut cursor = XmlCursor::new(stripped);
    let root = cursor.parse_element(0)?;
    cursor.skip_misc()?;
    if !cursor.rest().is_empty() {
        return Err(CastError::Protocol(
            "unexpected trailing content after XML root element".to_owned(),
        ));
    }
    Ok(root)
}
