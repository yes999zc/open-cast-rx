//! Pure-Rust `symphonia` / L16 audio streaming decoder and [`CastSink`] bridge for DLNA.

use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::{MediaSource, MediaSourceStream};
use symphonia::core::meta::MetadataOptions;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use url::Url;

pub use crate::dlna::fetch::{
    is_public_ip, open_validated_audio_stream, sniff_reject_non_audio, validate_audio_content_type,
    validate_redirect_hop, ValidatedAudioStream, MAX_REDIRECT_HOPS,
};
use crate::{AudioStreamPacket, CastCancelToken, CastError, CastProtocolKind, CastSink};

/// Per-chunk idle read timeout while streaming upstream audio.
const HTTP_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded HTTP chunk channel depth feeding the blocking `symphonia` decoder.
const BYTE_CHANNEL_CAPACITY: usize = 32;

/// Bounded decoded PCM packet channel depth bridging `spawn_blocking` to [`CastSink`].
const PCM_CHANNEL_CAPACITY: usize = 8;

/// Packet duration emitted to [`CastSink`] (`40 ms = LCM(20, 10, 8)`).
const PACKET_DURATION_MS: u32 = 40;

/// Shared progress telemetry updated by an active DLNA playback task.
#[derive(Debug)]
pub struct PlaybackProgress {
    /// Current playback position in milliseconds.
    pub position_ms: AtomicU64,
    /// Discovered or metadata-supplied duration in milliseconds (`0` when unknown/live).
    pub duration_ms: AtomicU64,
    /// Whether `Seek(REL_TIME)` is permitted on this stream.
    pub seekable: AtomicBool,
}

impl PlaybackProgress {
    /// Create a fresh progress tracker.
    #[must_use]
    pub fn new(initial_pos_ms: u64, initial_dur_ms: u64, seekable: bool) -> Self {
        Self {
            position_ms: AtomicU64::new(initial_pos_ms),
            duration_ms: AtomicU64::new(initial_dur_ms),
            seekable: AtomicBool::new(seekable),
        }
    }
}

/// Terminal outcome of a DLNA playback stream task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybackOutcome {
    /// Stream reached natural EOF cleanly.
    EndOfStream,
    /// Cancelled by `Stop`, `Seek`, `Retreat`, track switch, or renderer shutdown.
    Cancelled,
    /// Failed during streaming, decoding, or sink consumption.
    Failed(String),
}

/// Run the full HTTP-fetch -> `symphonia` decode -> [`CastSink`] streaming bridge.
pub async fn run_playback_stream(
    opened: ValidatedAudioStream,
    stream_id: u64,
    start_offset_ms: u64,
    sink: Arc<dyn CastSink>,
    mut pause_rx: watch::Receiver<bool>,
    progress: Arc<PlaybackProgress>,
    cancel: CastCancelToken,
) -> PlaybackOutcome {
    let (byte_tx, byte_rx) = mpsc::channel::<Result<Vec<u8>, String>>(BYTE_CHANNEL_CAPACITY);
    let (pcm_tx, mut pcm_rx) = mpsc::channel::<DecodedBlock>(PCM_CHANNEL_CAPACITY);

    let hint = build_probe_hint(&opened.final_url, opened.content_type.as_deref());
    let l16_params = opened
        .content_type
        .as_deref()
        .and_then(parse_l16_content_type);
    let byte_len = opened.content_length;
    let first_chunk = opened.first_chunk;
    let mut response = opened.response;

    let fetch_cancel = cancel.clone();
    let fetch_task = tokio::spawn(async move {
        if byte_tx.send(Ok(first_chunk)).await.is_err() {
            return;
        }
        loop {
            tokio::select! {
                () = fetch_cancel.cancelled() => break,
                chunk = timeout(HTTP_CHUNK_TIMEOUT, response.chunk()) => {
                    match chunk {
                        Ok(Ok(Some(bytes))) if !bytes.is_empty() => {
                            tokio::select! {
                                () = fetch_cancel.cancelled() => break,
                                res = byte_tx.send(Ok(bytes.to_vec())) => {
                                    if res.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Ok(Ok(Some(_))) => {}
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            let msg = format!("upstream HTTP stream read error: {e}");
                            tokio::select! {
                                () = fetch_cancel.cancelled() => {}
                                _ = byte_tx.send(Err(msg)) => {}
                            }
                            break;
                        }
                        Err(_) => {
                            let msg = "upstream HTTP stream chunk timed out".to_owned();
                            tokio::select! {
                                () = fetch_cancel.cancelled() => {}
                                _ = byte_tx.send(Err(msg)) => {}
                            }
                            break;
                        }
                    }
                }
            }
        }
    });

    let decode_cancel = cancel.clone();
    let decode_progress = Arc::clone(&progress);
    let decode_task = tokio::task::spawn_blocking(move || {
        let source = ChannelMediaSource::new(byte_rx, byte_len);
        if let Some((sr, ch)) = l16_params {
            decode_raw_l16(source, sr, ch, start_offset_ms, &pcm_tx, &decode_cancel)
        } else {
            decode_symphonia(
                source,
                hint,
                start_offset_ms,
                &pcm_tx,
                &decode_progress,
                &decode_cancel,
            )
        }
    });

    let mut started_fmt: Option<(u32, u8)> = None;
    let mut pending: Vec<i16> = Vec::new();
    let mut played_frames_at_rate: u64 = 0;
    let mut base_offset_ms = start_offset_ms;
    let mut sink_err: Option<String> = None;

    'consume: loop {
        while *pause_rx.borrow() {
            tokio::select! {
                () = cancel.cancelled() => break 'consume,
                changed = pause_rx.changed() => {
                    if changed.is_err() {
                        break 'consume;
                    }
                }
            }
        }

        let block = tokio::select! {
            () = cancel.cancelled() => break 'consume,
            maybe = pcm_rx.recv() => match maybe {
                Some(b) => b,
                None => break 'consume,
            }
        };

        if started_fmt != Some((block.sample_rate_hz, block.channels)) {
            if let Some((old_sr, old_ch)) = started_fmt {
                if !pending.is_empty() {
                    let tail = std::mem::take(&mut pending);
                    let push_res = tokio::select! {
                        () = cancel.cancelled() => break 'consume,
                        res = push_packet(&sink, stream_id, old_sr, old_ch, tail, false) => res,
                    };
                    if let Err(e) = push_res {
                        sink_err = Some(e.to_string());
                        break 'consume;
                    }
                }
                base_offset_ms = progress.position_ms.load(Ordering::Relaxed);
                played_frames_at_rate = 0;
            }
            if let Err(e) = sink
                .on_stream_start(
                    CastProtocolKind::Dlna,
                    stream_id,
                    block.sample_rate_hz,
                    block.channels,
                    None,
                )
                .await
            {
                sink_err = Some(e.to_string());
                break 'consume;
            }
            started_fmt = Some((block.sample_rate_hz, block.channels));
        }

        let (sr, ch) = (block.sample_rate_hz, block.channels.max(1));
        let frames_per_pkt =
            ((u64::from(sr) * u64::from(PACKET_DURATION_MS)) / 1_000).max(1) as usize;
        let samples_per_pkt = frames_per_pkt * usize::from(ch);
        pending.extend_from_slice(&block.samples);

        while pending.len() >= samples_per_pkt {
            while *pause_rx.borrow() {
                tokio::select! {
                    () = cancel.cancelled() => break 'consume,
                    changed = pause_rx.changed() => {
                        if changed.is_err() {
                            break 'consume;
                        }
                    }
                }
            }
            if cancel.is_cancelled() {
                break 'consume;
            }
            let rest = pending.split_off(samples_per_pkt);
            let chunk = std::mem::replace(&mut pending, rest);
            let push_res = tokio::select! {
                () = cancel.cancelled() => break 'consume,
                res = push_packet(&sink, stream_id, sr, ch, chunk, false) => res,
            };
            if let Err(e) = push_res {
                sink_err = Some(e.to_string());
                break 'consume;
            }
            played_frames_at_rate = played_frames_at_rate.saturating_add(frames_per_pkt as u64);
            let pos = base_offset_ms
                .saturating_add(played_frames_at_rate.saturating_mul(1_000) / u64::from(sr.max(1)));
            progress.position_ms.store(pos, Ordering::Relaxed);
        }
    }

    if !cancel.is_cancelled() && sink_err.is_none() {
        if let Some((sr, ch)) = started_fmt {
            if !pending.is_empty() {
                let tail = std::mem::take(&mut pending);
                let tail_frames = tail.len() / usize::from(ch.max(1));
                let push_res = tokio::select! {
                    () = cancel.cancelled() => Ok(()),
                    res = push_packet(&sink, stream_id, sr, ch, tail, true) => res,
                };
                if let Err(e) = push_res {
                    sink_err = Some(e.to_string());
                } else if !cancel.is_cancelled() {
                    played_frames_at_rate =
                        played_frames_at_rate.saturating_add(tail_frames as u64);
                    let pos = base_offset_ms.saturating_add(
                        played_frames_at_rate.saturating_mul(1_000) / u64::from(sr.max(1)),
                    );
                    progress.position_ms.store(pos, Ordering::Relaxed);
                }
            }
        }
    }

    drop(pcm_rx);
    fetch_task.abort();
    let decode_res = decode_task.await;

    if started_fmt.is_some() {
        if cancel.is_cancelled() {
            let _ = sink.on_stream_clear(stream_id, None).await;
        }
        let _ = sink.on_stream_end(stream_id).await;
    }

    if cancel.is_cancelled() {
        PlaybackOutcome::Cancelled
    } else if let Some(err) = sink_err {
        PlaybackOutcome::Failed(err)
    } else {
        match decode_res {
            Ok(Ok(())) => PlaybackOutcome::EndOfStream,
            Ok(Err(e)) => PlaybackOutcome::Failed(e.to_string()),
            Err(e) => PlaybackOutcome::Failed(format!("decoder task failed: {e}")),
        }
    }
}

async fn push_packet(
    sink: &Arc<dyn CastSink>,
    stream_id: u64,
    sample_rate_hz: u32,
    channels: u8,
    samples: Vec<i16>,
    end_of_stream: bool,
) -> Result<(), CastError> {
    sink.push_audio(AudioStreamPacket {
        stream_id,
        sample_rate_hz,
        channels,
        samples,
        clock_anchor: None,
        end_of_stream,
    })
    .await
}

struct DecodedBlock {
    sample_rate_hz: u32,
    channels: u8,
    samples: Vec<i16>,
}

fn decode_symphonia(
    source: ChannelMediaSource,
    hint: Hint,
    start_offset_ms: u64,
    pcm_tx: &mpsc::Sender<DecodedBlock>,
    progress: &PlaybackProgress,
    cancel: &CastCancelToken,
) -> Result<(), CastError> {
    let mss = MediaSourceStream::new(Box::new(source), Default::default());
    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|e| CastError::Codec(format!("unsupported or invalid audio stream: {e}")))?;

    let track = format
        .default_track(TrackType::Audio)
        .ok_or_else(|| CastError::Codec("media container has no audio track".to_owned()))?;
    let track_id = track.id;
    let audio_params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or_else(|| CastError::Codec("audio track missing codec parameters".to_owned()))?
        .clone();

    if let (Some(tb), Some(dur)) = (track.time_base, track.duration) {
        if let Some(t) = tb.calc_duration(dur) {
            if let Ok(ms) = u64::try_from(t.as_millis()) {
                if ms > 0 {
                    let _ = progress.duration_ms.compare_exchange(
                        0,
                        ms,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
            }
        }
    }

    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(&audio_params, &AudioDecoderOptions::default())
        .map_err(|e| CastError::Codec(format!("audio decoder init failed: {e}")))?;

    let mut skipped_frames: u64 = 0;

    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let packet = match format.next_packet() {
            Ok(Some(pkt)) => pkt,
            Ok(None) => return Ok(()),
            Err(SymphoniaError::IoError(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(());
            }
            Err(SymphoniaError::ResetRequired) => {
                decoder.reset();
                continue;
            }
            Err(e) => return Err(CastError::Codec(format!("demux error: {e}"))),
        };
        if packet.track_id != track_id {
            continue;
        }
        let audio_buf = match decoder.decode(&packet) {
            Ok(buf) => buf,
            Err(SymphoniaError::DecodeError(_)) => continue,
            Err(SymphoniaError::IoError(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(());
            }
            Err(e) => return Err(CastError::Codec(format!("decode error: {e}"))),
        };

        let spec = audio_buf.spec();
        let sample_rate_hz = spec.rate();
        let channels = u8::try_from(spec.channels().count()).unwrap_or(2).max(1);
        let total_samples = audio_buf.samples_interleaved();
        if total_samples == 0 {
            continue;
        }
        let mut samples = vec![0i16; total_samples];
        audio_buf.copy_to_slice_interleaved(&mut samples);

        if start_offset_ms > 0 {
            let target_frames = start_offset_ms.saturating_mul(u64::from(sample_rate_hz)) / 1_000;
            if skipped_frames < target_frames {
                let block_frames = (samples.len() / usize::from(channels)) as u64;
                let need = target_frames - skipped_frames;
                if block_frames <= need {
                    skipped_frames += block_frames;
                    continue;
                }
                let drop_samples = (need as usize) * usize::from(channels);
                samples.drain(..drop_samples);
                skipped_frames = target_frames;
            }
        }

        if pcm_tx
            .blocking_send(DecodedBlock {
                sample_rate_hz,
                channels,
                samples,
            })
            .is_err()
        {
            return Ok(());
        }
    }
}

fn decode_raw_l16(
    mut source: ChannelMediaSource,
    sample_rate_hz: u32,
    channels: u8,
    start_offset_ms: u64,
    pcm_tx: &mpsc::Sender<DecodedBlock>,
    cancel: &CastCancelToken,
) -> Result<(), CastError> {
    let mut buf = [0u8; 4096];
    let mut carry: Option<u8> = None;
    let target_skip_frames = start_offset_ms.saturating_mul(u64::from(sample_rate_hz)) / 1_000;
    let mut skipped_frames: u64 = 0;

    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let n = source.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let mut bytes = Vec::with_capacity(n + 1);
        if let Some(prev) = carry.take() {
            bytes.push(prev);
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() % 2 == 1 {
            carry = bytes.pop();
        }
        let mut samples: Vec<i16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| i16::from_be_bytes(*b))
            .collect();
        if skipped_frames < target_skip_frames {
            let block_frames = (samples.len() / usize::from(channels.max(1))) as u64;
            let need = target_skip_frames - skipped_frames;
            if block_frames <= need {
                skipped_frames += block_frames;
                continue;
            }
            samples.drain(..(need as usize) * usize::from(channels.max(1)));
            skipped_frames = target_skip_frames;
        }
        if !samples.is_empty()
            && pcm_tx
                .blocking_send(DecodedBlock {
                    sample_rate_hz,
                    channels,
                    samples,
                })
                .is_err()
        {
            return Ok(());
        }
    }
}

fn build_probe_hint(url: &Url, content_type: Option<&str>) -> Hint {
    let mut hint = Hint::new();
    if let Some(ct) = content_type {
        let mime = ct.split(';').next().unwrap_or("").trim();
        if !mime.is_empty() {
            hint.mime_type(mime);
        }
    }
    if let Some(seg) = url.path_segments().and_then(Iterator::last) {
        if let Some((_, ext)) = seg.rsplit_once('.') {
            if !ext.is_empty() && ext.len() <= 8 {
                hint.with_extension(&ext.to_ascii_lowercase());
            }
        }
    }
    hint
}

fn parse_l16_content_type(ct: &str) -> Option<(u32, u8)> {
    let lower = ct.to_ascii_lowercase();
    let mut parts = lower.split(';');
    let mime = parts.next()?.trim();
    if mime != "audio/l16" {
        return None;
    }
    let mut rate = 44_100u32;
    let mut channels = 2u8;
    for param in parts {
        if let Some((k, v)) = param.split_once('=') {
            match k.trim() {
                "rate" => {
                    if let Ok(r) = v.trim().parse::<u32>() {
                        if (8_000..=192_000).contains(&r) {
                            rate = r;
                        }
                    }
                }
                "channels" => {
                    if let Ok(c) = v.trim().parse::<u8>() {
                        if (1..=8).contains(&c) {
                            channels = c;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some((rate, channels))
}

struct ChannelReaderInner {
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    current: Vec<u8>,
    offset: usize,
    pos: u64,
}

struct ChannelMediaSource {
    inner: Mutex<ChannelReaderInner>,
    byte_len: Option<u64>,
}

impl ChannelMediaSource {
    fn new(rx: mpsc::Receiver<Result<Vec<u8>, String>>, byte_len: Option<u64>) -> Self {
        Self {
            inner: Mutex::new(ChannelReaderInner {
                rx,
                current: Vec::new(),
                offset: 0,
                pos: 0,
            }),
            byte_len,
        }
    }
}

impl Read for ChannelMediaSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("media source lock poisoned"))?;
        while guard.offset >= guard.current.len() {
            match guard.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    guard.current = chunk;
                    guard.offset = 0;
                }
                Some(Err(msg)) => return Err(io::Error::other(msg)),
                None => return Ok(0),
            }
        }
        let avail = &guard.current[guard.offset..];
        let take = avail.len().min(buf.len());
        buf[..take].copy_from_slice(&avail[..take]);
        guard.offset += take;
        guard.pos = guard.pos.saturating_add(take as u64);
        Ok(take)
    }
}

impl Seek for ChannelMediaSource {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("media source lock poisoned"))?;
        match pos {
            SeekFrom::Current(0) => Ok(guard.pos),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "streaming HTTP source is not random-seekable",
            )),
        }
    }
}

impl MediaSource for ChannelMediaSource {
    fn is_seekable(&self) -> bool {
        false
    }

    fn byte_len(&self) -> Option<u64> {
        self.byte_len
    }
}
