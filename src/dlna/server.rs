//! Minimal, hardened async HTTP/1.1 server for UPnP device description, SCPD, SOAP, and GENA.
//!
//! Security bounds:
//! - Header section capped at `16 KiB` and `64` headers.
//! - Request body capped at `64 KiB` (`MAX_SOAP_BODY_BYTES`) for both `Content-Length` and
//!   `Transfer-Encoding: chunked` requests (`413 Payload Too Large` on overflow).
//! - Rejects ambiguous simultaneous `Content-Length` + `Transfer-Encoding` (`400 Bad Request`).
//! - Per-connection I/O timeout (`5 s`) and concurrency cap (`64` active connections).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::dlna::gena::{GenaHub, GenaService};
use crate::dlna::soap::{handle_avtransport, handle_connectionmanager, handle_renderingcontrol};
use crate::dlna::ssdp::SSDP_SERVER_HEADER;
use crate::dlna::transport::DlnaTransport;
use crate::dlna::xml::{
    build_device_description_xml, build_soap_fault, parse_soap_request, scpd_avtransport_xml,
    scpd_connectionmanager_xml, scpd_renderingcontrol_xml, DlnaDeviceInfo, MAX_SOAP_BODY_BYTES,
};
use crate::CastCancelToken;

/// Maximum raw HTTP request header bytes accepted.
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum number of HTTP headers accepted per request.
const MAX_HTTP_HEADERS: usize = 64;

/// Maximum concurrent HTTP connections served simultaneously.
const MAX_CONCURRENT_HTTP_CONNS: usize = 64;

/// Per-connection read/write timeout to prevent slowloris exhaustion.
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared HTTP routing context.
#[derive(Clone)]
pub(crate) struct HttpServerState {
    pub(crate) description_xml: Arc<String>,
    pub(crate) transport: DlnaTransport,
    pub(crate) gena: GenaHub,
}

impl HttpServerState {
    pub(crate) fn new(info: &DlnaDeviceInfo, transport: DlnaTransport, gena: GenaHub) -> Self {
        Self {
            description_xml: Arc::new(build_device_description_xml(info)),
            transport,
            gena,
        }
    }
}

/// Run the HTTP/1.1 accept loop until `cancel` triggers.
pub(crate) async fn run_http_server(
    listener: TcpListener,
    state: HttpServerState,
    cancel: CastCancelToken,
) {
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = state.clone();
                let conn_cancel = cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        () = conn_cancel.cancelled() => {}
                        () = handle_connection(stream, st) => {}
                    }
                });
            }
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: Option<&'static str>,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn xml(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            content_type: Some("text/xml; charset=\"utf-8\""),
            extra_headers: Vec::new(),
            body: body.into(),
        }
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            content_type: None,
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn text(status: u16, reason: &'static str, msg: &str) -> Self {
        Self {
            status,
            reason,
            content_type: Some("text/plain; charset=utf-8"),
            extra_headers: Vec::new(),
            body: msg.as_bytes().to_vec(),
        }
    }

    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.extra_headers.push((k.into(), v.into()));
        self
    }
}

async fn handle_connection(mut stream: TcpStream, state: HttpServerState) {
    let req = match timeout(HTTP_IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        Ok(Err(resp)) => {
            let _ = timeout(
                HTTP_IO_TIMEOUT,
                write_http_response(&mut stream, &resp, false),
            )
            .await;
            return;
        }
        Err(_) => return,
    };

    let head_only = req.method.eq_ignore_ascii_case("HEAD");
    let resp = dispatch_request(&req, &state).await;
    let _ = timeout(
        HTTP_IO_TIMEOUT,
        write_http_response(&mut stream, &resp, head_only),
    )
    .await;
}

async fn dispatch_request(req: &HttpRequest, state: &HttpServerState) -> HttpResponse {
    let method = req.method.to_ascii_uppercase();
    let path = req.path.as_str();

    match (method.as_str(), path) {
        ("GET" | "HEAD", "/description.xml") => {
            HttpResponse::xml(200, "OK", state.description_xml.as_bytes().to_vec())
        }
        ("GET" | "HEAD", "/scpd/avtransport.xml") => {
            HttpResponse::xml(200, "OK", scpd_avtransport_xml().as_bytes().to_vec())
        }
        ("GET" | "HEAD", "/scpd/renderingcontrol.xml") => {
            HttpResponse::xml(200, "OK", scpd_renderingcontrol_xml().as_bytes().to_vec())
        }
        ("GET" | "HEAD", "/scpd/connectionmanager.xml") => {
            HttpResponse::xml(200, "OK", scpd_connectionmanager_xml().as_bytes().to_vec())
        }
        ("POST", "/ctl/avtransport") => {
            handle_soap(req, |soap| async move {
                handle_avtransport(&state.transport, &soap).await
            })
            .await
        }
        ("POST", "/ctl/renderingcontrol") => {
            handle_soap(req, |soap| async move {
                handle_renderingcontrol(&state.transport, &soap).await
            })
            .await
        }
        ("POST", "/ctl/connectionmanager") => {
            handle_soap(req, |soap| async move { handle_connectionmanager(&soap) }).await
        }
        ("SUBSCRIBE", "/evt/avtransport") => {
            handle_subscribe(req, &state.gena, GenaService::AvTransport).await
        }
        ("SUBSCRIBE", "/evt/renderingcontrol") => {
            handle_subscribe(req, &state.gena, GenaService::RenderingControl).await
        }
        ("SUBSCRIBE", "/evt/connectionmanager") => {
            handle_subscribe(req, &state.gena, GenaService::ConnectionManager).await
        }
        ("UNSUBSCRIBE", "/evt/avtransport") => {
            handle_unsubscribe(req, &state.gena, GenaService::AvTransport).await
        }
        ("UNSUBSCRIBE", "/evt/renderingcontrol") => {
            handle_unsubscribe(req, &state.gena, GenaService::RenderingControl).await
        }
        ("UNSUBSCRIBE", "/evt/connectionmanager") => {
            handle_unsubscribe(req, &state.gena, GenaService::ConnectionManager).await
        }
        (
            _,
            "/description.xml"
            | "/scpd/avtransport.xml"
            | "/scpd/renderingcontrol.xml"
            | "/scpd/connectionmanager.xml"
            | "/ctl/avtransport"
            | "/ctl/renderingcontrol"
            | "/ctl/connectionmanager"
            | "/evt/avtransport"
            | "/evt/renderingcontrol"
            | "/evt/connectionmanager",
        ) => HttpResponse::text(405, "Method Not Allowed", "method not allowed"),
        _ => HttpResponse::text(404, "Not Found", "not found"),
    }
}

async fn handle_soap<F, Fut>(req: &HttpRequest, handler: F) -> HttpResponse
where
    F: FnOnce(crate::dlna::xml::SoapRequest) -> Fut,
    Fut: std::future::Future<Output = Result<String, crate::dlna::xml::SoapFault>>,
{
    let parsed = match parse_soap_request(req.header("soapaction"), &req.body) {
        Ok(p) => p,
        Err(fault) => {
            return HttpResponse::xml(500, "Internal Server Error", build_soap_fault(&fault))
                .with_header("EXT", "");
        }
    };
    match handler(parsed).await {
        Ok(xml) => HttpResponse::xml(200, "OK", xml).with_header("EXT", ""),
        Err(fault) => HttpResponse::xml(500, "Internal Server Error", build_soap_fault(&fault))
            .with_header("EXT", ""),
    }
}

async fn handle_subscribe(req: &HttpRequest, gena: &GenaHub, service: GenaService) -> HttpResponse {
    let sid = req.header("sid");
    let callback = req.header("callback");
    let nt = req.header("nt");
    let timeout_hdr = req.header("timeout");

    // Per UPnP GENA: renewal has SID without CALLBACK/NT; fresh subscribe has CALLBACK + NT.
    let res = if let Some(existing_sid) = sid {
        if callback.is_some() || nt.is_some() {
            return HttpResponse::text(
                400,
                "Bad Request",
                "SUBSCRIBE cannot mix SID with CALLBACK/NT",
            );
        }
        gena.renew(service, existing_sid, timeout_hdr).await
    } else {
        gena.subscribe(service, nt, callback, timeout_hdr).await
    };

    match res {
        Ok(lease) => HttpResponse::empty(200, "OK")
            .with_header("SID", lease.sid)
            .with_header("TIMEOUT", format!("Second-{}", lease.timeout_secs)),
        Err(e) => HttpResponse::text(e.status, status_reason(e.status), &e.reason),
    }
}

async fn handle_unsubscribe(
    req: &HttpRequest,
    gena: &GenaHub,
    service: GenaService,
) -> HttpResponse {
    let Some(sid) = req.header("sid") else {
        return HttpResponse::text(412, "Precondition Failed", "missing SID");
    };
    if req.header("callback").is_some() || req.header("nt").is_some() {
        return HttpResponse::text(400, "Bad Request", "UNSUBSCRIBE forbids CALLBACK/NT");
    }
    match gena.unsubscribe(service, sid).await {
        Ok(()) => HttpResponse::empty(200, "OK"),
        Err(e) => HttpResponse::text(e.status, status_reason(e.status), &e.reason),
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpResponse> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpResponse::text(
                431,
                "Request Header Fields Too Large",
                "headers exceed limit",
            ));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
        if n == 0 {
            return Err(HttpResponse::empty(400, "Bad Request"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| HttpResponse::text(400, "Bad Request", "invalid header UTF-8"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| HttpResponse::text(400, "Bad Request", "empty request"))?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| HttpResponse::text(400, "Bad Request", "missing method"))?
        .to_owned();
    let raw_target = req_parts
        .next()
        .ok_or_else(|| HttpResponse::text(400, "Bad Request", "missing path"))?;
    let version = req_parts
        .next()
        .ok_or_else(|| HttpResponse::text(400, "Bad Request", "missing version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(HttpResponse::text(
            400,
            "Bad Request",
            "unsupported HTTP version",
        ));
    }
    let path = raw_target
        .split_once('?')
        .map_or(raw_target, |(p, _)| p)
        .to_owned();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(HttpResponse::text(
                431,
                "Request Header Fields Too Large",
                "too many headers",
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(HttpResponse::text(
                400,
                "Bad Request",
                "malformed header line",
            ));
        };
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
    }

    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let mut content_len: Option<usize> = None;
    for (k, v) in &headers {
        if k == "content-length" {
            for part in v.split(',') {
                let parsed = part.trim().parse::<usize>().map_err(|_| {
                    HttpResponse::text(400, "Bad Request", "invalid Content-Length")
                })?;
                if let Some(prev) = content_len {
                    if prev != parsed {
                        return Err(HttpResponse::text(
                            400,
                            "Bad Request",
                            "conflicting duplicate Content-Length",
                        ));
                    }
                } else {
                    content_len = Some(parsed);
                }
            }
        }
    }

    if is_chunked && content_len.is_some() {
        return Err(HttpResponse::text(
            400,
            "Bad Request",
            "conflicting Content-Length and Transfer-Encoding",
        ));
    }

    let mut leftover = buf.split_off(header_end + 4);
    let body = if is_chunked {
        read_chunked_body(stream, &mut leftover).await?
    } else if let Some(len) = content_len {
        if len > MAX_SOAP_BODY_BYTES {
            return Err(HttpResponse::text(
                413,
                "Payload Too Large",
                "request body exceeds 64 KiB limit",
            ));
        }
        while leftover.len() < len {
            let need = len - leftover.len();
            let to_read = need.min(tmp.len());
            let n = stream
                .read(&mut tmp[..to_read])
                .await
                .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
            if n == 0 {
                return Err(HttpResponse::text(
                    400,
                    "Bad Request",
                    "truncated request body",
                ));
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        leftover.truncate(len);
        leftover
    } else {
        Vec::new()
    };

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, HttpResponse> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(buf) {
                break pos;
            }
            if buf.len() > 256 {
                return Err(HttpResponse::text(
                    400,
                    "Bad Request",
                    "oversized chunk size line",
                ));
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
            if n == 0 {
                return Err(HttpResponse::text(
                    400,
                    "Bad Request",
                    "truncated chunked body",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| HttpResponse::text(400, "Bad Request", "invalid chunk header"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_line, 16)
            .map_err(|_| HttpResponse::text(400, "Bad Request", "invalid hex chunk size"))?;
        buf.drain(..line_end + 2);

        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_SOAP_BODY_BYTES {
            return Err(HttpResponse::text(
                413,
                "Payload Too Large",
                "chunked request body exceeds 64 KiB limit",
            ));
        }
        let need_total = chunk_len + 2;
        while buf.len() < need_total {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|_| HttpResponse::empty(400, "Bad Request"))?;
            if n == 0 {
                return Err(HttpResponse::text(
                    400,
                    "Bad Request",
                    "truncated chunk data",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(HttpResponse::text(
                400,
                "Bad Request",
                "missing CRLF after chunk",
            ));
        }
        out.extend_from_slice(&buf[..chunk_len]);
        buf.drain(..need_total);
    }
    Ok(out)
}

async fn write_http_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    head_only: bool,
) -> std::io::Result<()> {
    let mut raw = format!(
        "HTTP/1.1 {} {}\r\nSERVER: {}\r\nCONTENT-LENGTH: {}\r\nCONNECTION: close\r\n",
        resp.status,
        resp.reason,
        SSDP_SERVER_HEADER,
        resp.body.len()
    );
    if let Some(ct) = resp.content_type {
        raw.push_str("CONTENT-TYPE: ");
        raw.push_str(ct);
        raw.push_str("\r\n");
    }
    for (k, v) in &resp.extra_headers {
        raw.push_str(k);
        raw.push_str(": ");
        raw.push_str(v);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");

    stream.write_all(raw.as_bytes()).await?;
    if !head_only && !resp.body.is_empty() {
        stream.write_all(&resp.body).await?;
    }
    stream.flush().await
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}
