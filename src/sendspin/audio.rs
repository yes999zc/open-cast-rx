//! Sendspin `player@v1` audio decoding (PCM16/PCM24 + optional FLAC/Opus) and 40 ms packetizer.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;

use crate::sendspin::roles::{
    SendspinCodec, StreamStartPlayer, PACKET_DURATION_MS, PACKET_DURATION_US,
};
use crate::{AudioStreamPacket, CastClockAnchor, CastError};

/// Validated 42-byte Sendspin FLAC `codec_header` (`fLaC` + 34-byte STREAMINFO).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedFlacHeader {
    /// Raw 42-byte header with STREAMINFO last-metadata-block flag normalized to `1`.
    pub normalized_42_bytes: [u8; 42],
    /// Parsed sample rate from STREAMINFO.
    pub sample_rate: u32,
    /// Parsed channel count from STREAMINFO.
    pub channels: u8,
    /// Parsed bits-per-sample from STREAMINFO.
    pub bit_depth: u8,
}

impl ValidatedFlacHeader {
    /// Decode and strictly validate `codec_header` against `stream/start` (`roles/player/v1.md`).
    pub fn parse_and_validate(
        codec_header_b64: &str,
        expected_sr: u32,
        expected_ch: u8,
        expected_bd: u8,
    ) -> Result<Self, CastError> {
        let raw = BASE64_STANDARD
            .decode(codec_header_b64)
            .map_err(|e| CastError::Protocol(format!("invalid base64 flac codec_header: {e}")))?;
        if raw.len() != 42 {
            return Err(CastError::Protocol(format!(
                "flac codec_header must decode to exactly 42 bytes, got {}",
                raw.len()
            )));
        }
        if &raw[0..4] != b"fLaC" {
            return Err(CastError::Protocol(
                "flac codec_header missing 'fLaC' magic".to_owned(),
            ));
        }
        // Ignore bit 7 (last-metadata-block flag) per spec; block type bits 0..7 must be 0 (STREAMINFO).
        if (raw[4] & 0x7F) != 0 {
            return Err(CastError::Protocol(format!(
                "flac codec_header metadata block type {} != STREAMINFO (0)",
                raw[4] & 0x7F
            )));
        }
        let block_len = ((raw[5] as usize) << 16) | ((raw[6] as usize) << 8) | (raw[7] as usize);
        if block_len != 34 {
            return Err(CastError::Protocol(format!(
                "flac STREAMINFO length {block_len} != 34"
            )));
        }
        let si = &raw[8..42];
        let sample_rate =
            ((u32::from(si[10])) << 12) | ((u32::from(si[11])) << 4) | ((u32::from(si[12])) >> 4);
        let channels = ((si[12] >> 1) & 0x07) + 1;
        let bit_depth = (((si[12] & 0x01) << 4) | (si[13] >> 4)) + 1;

        if sample_rate != expected_sr || channels != expected_ch || bit_depth != expected_bd {
            return Err(CastError::Protocol(format!(
                "flac STREAMINFO ({sample_rate}Hz/{channels}ch/{bit_depth}b) mismatches stream/start ({expected_sr}Hz/{expected_ch}ch/{expected_bd}b)"
            )));
        }

        let mut normalized = [0u8; 42];
        normalized.copy_from_slice(&raw);
        normalized[4] |= 0x80;

        Ok(Self {
            normalized_42_bytes: normalized,
            sample_rate,
            channels,
            bit_depth,
        })
    }
}

/// Active audio decoder for a Sendspin `player@v1` stream.
pub enum ActiveAudioDecoder {
    /// Uncompressed little-endian PCM (`16`-bit or `24`-bit packed).
    Pcm {
        /// Configured sample rate in Hz.
        sample_rate: u32,
        /// Configured channel count.
        channels: u8,
        /// Configured bit depth (`16` or `24`).
        bit_depth: u8,
    },
    /// Optional pure-Rust FLAC decoder (`symphonia`).
    #[cfg(feature = "codec-flac")]
    Flac {
        /// Validated 42-byte FLAC header.
        header: ValidatedFlacHeader,
    },
    /// Optional pure-Rust Opus decoder (`opus-decoder`).
    #[cfg(feature = "codec-opus")]
    Opus {
        /// Stateful RFC 6716 decoder.
        decoder: Box<opus_decoder::OpusDecoder>,
        /// Configured sample rate in Hz.
        sample_rate: u32,
        /// Configured channel count.
        channels: u8,
    },
}

impl std::fmt::Debug for ActiveAudioDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pcm {
                sample_rate,
                channels,
                bit_depth,
            } => f
                .debug_struct("Pcm")
                .field("sample_rate", sample_rate)
                .field("channels", channels)
                .field("bit_depth", bit_depth)
                .finish(),
            #[cfg(feature = "codec-flac")]
            Self::Flac { header } => f.debug_struct("Flac").field("header", header).finish(),
            #[cfg(feature = "codec-opus")]
            Self::Opus {
                sample_rate,
                channels,
                ..
            } => f
                .debug_struct("Opus")
                .field("sample_rate", sample_rate)
                .field("channels", channels)
                .finish(),
        }
    }
}

/// Decoded chunk output carrying explicit decoded sample rate and channel count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPcmChunk {
    /// Actual decoded sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Actual decoded channel count.
    pub channels: u8,
    /// Interleaved `i16` samples.
    pub samples: Vec<i16>,
}

impl ActiveAudioDecoder {
    /// Instantiate a decoder from a validated `stream/start` player configuration.
    pub fn from_stream_start(cfg: &StreamStartPlayer) -> Result<Self, CastError> {
        match cfg.codec {
            SendspinCodec::Pcm => {
                if cfg.codec_header.is_some() {
                    return Err(CastError::Protocol(
                        "pcm stream/start must omit codec_header".to_owned(),
                    ));
                }
                if cfg.channels == 0 || cfg.channels > 8 || cfg.sample_rate == 0 {
                    return Err(CastError::Protocol(
                        "invalid pcm channels or sample_rate".to_owned(),
                    ));
                }
                if cfg.bit_depth != 16 && cfg.bit_depth != 24 {
                    return Err(CastError::Protocol(format!(
                        "unsupported pcm bit_depth {}",
                        cfg.bit_depth
                    )));
                }
                Ok(Self::Pcm {
                    sample_rate: cfg.sample_rate,
                    channels: cfg.channels,
                    bit_depth: cfg.bit_depth,
                })
            }
            SendspinCodec::Flac => {
                let header_b64 = cfg.codec_header.as_deref().ok_or_else(|| {
                    CastError::Protocol(
                        "flac stream/start missing required codec_header".to_owned(),
                    )
                })?;
                let header = ValidatedFlacHeader::parse_and_validate(
                    header_b64,
                    cfg.sample_rate,
                    cfg.channels,
                    cfg.bit_depth,
                )?;
                #[cfg(feature = "codec-flac")]
                {
                    Ok(Self::Flac { header })
                }
                #[cfg(not(feature = "codec-flac"))]
                {
                    let _ = header;
                    Err(CastError::Codec(
                        "flac codec requested but 'codec-flac' feature is disabled".to_owned(),
                    ))
                }
            }
            SendspinCodec::Opus => {
                if cfg.codec_header.is_some() {
                    return Err(CastError::Protocol(
                        "opus stream/start must omit codec_header".to_owned(),
                    ));
                }
                #[cfg(feature = "codec-opus")]
                {
                    let decoder =
                        opus_decoder::OpusDecoder::new(cfg.sample_rate, usize::from(cfg.channels))
                            .map_err(|e| CastError::Codec(format!("opus init failed: {e:?}")))?;
                    Ok(Self::Opus {
                        decoder: Box::new(decoder),
                        sample_rate: cfg.sample_rate,
                        channels: cfg.channels,
                    })
                }
                #[cfg(not(feature = "codec-opus"))]
                {
                    Err(CastError::Codec(
                        "opus codec requested but 'codec-opus' feature is disabled".to_owned(),
                    ))
                }
            }
        }
    }

    /// Decode one Sendspin binary audio chunk payload into interleaved `i16` PCM.
    pub fn decode_chunk(&mut self, encoded: &[u8]) -> Result<DecodedPcmChunk, CastError> {
        match self {
            Self::Pcm {
                sample_rate,
                channels,
                bit_depth,
            } => {
                let bytes_per_sample = usize::from(*bit_depth / 8);
                let frame_bytes = bytes_per_sample * usize::from(*channels);
                if frame_bytes == 0 || !encoded.len().is_multiple_of(frame_bytes) {
                    return Err(CastError::Codec(format!(
                        "pcm chunk len {} not divisible by frame size {}",
                        encoded.len(),
                        frame_bytes
                    )));
                }
                let sample_count = encoded.len() / bytes_per_sample;
                let mut samples = Vec::with_capacity(sample_count);
                if *bit_depth == 16 {
                    for chunk in encoded.as_chunks::<2>().0 {
                        samples.push(i16::from_le_bytes(*chunk));
                    }
                } else {
                    for chunk in encoded.as_chunks::<3>().0 {
                        samples.push(i16::from_le_bytes([chunk[1], chunk[2]]));
                    }
                }
                Ok(DecodedPcmChunk {
                    sample_rate_hz: *sample_rate,
                    channels: *channels,
                    samples,
                })
            }
            #[cfg(feature = "codec-flac")]
            Self::Flac { header } => decode_flac_chunk(header, encoded),
            #[cfg(feature = "codec-opus")]
            Self::Opus {
                decoder,
                sample_rate,
                channels,
            } => {
                let max_per_ch = decoder.max_frame_size_per_channel();
                let ch = usize::from(*channels);
                let mut pcm = vec![0i16; max_per_ch * ch];
                let frames = decoder
                    .decode(encoded, &mut pcm, false)
                    .map_err(|e| CastError::Codec(format!("opus decode failed: {e:?}")))?;
                pcm.truncate(frames * ch);
                Ok(DecodedPcmChunk {
                    sample_rate_hz: *sample_rate,
                    channels: *channels,
                    samples: pcm,
                })
            }
        }
    }
}

#[cfg(feature = "codec-flac")]
fn decode_flac_chunk(
    header: &ValidatedFlacHeader,
    encoded: &[u8],
) -> Result<DecodedPcmChunk, CastError> {
    use std::io::Cursor;
    use symphonia::core::audio::{Audio, GenericAudioBufferRef};
    use symphonia::core::codecs::audio::{AudioDecoder, AudioDecoderOptions};
    use symphonia::core::errors::Error as SymphoniaError;
    use symphonia::core::formats::{FormatOptions, FormatReader};
    use symphonia::core::io::MediaSourceStream;
    use symphonia::default::codecs::FlacDecoder;
    use symphonia::default::formats::FlacReader;

    let mut stream_bytes = Vec::with_capacity(42 + encoded.len());
    stream_bytes.extend_from_slice(&header.normalized_42_bytes);
    stream_bytes.extend_from_slice(encoded);

    let mss = MediaSourceStream::new(Box::new(Cursor::new(stream_bytes)), Default::default());
    let mut reader = FlacReader::try_new(mss, FormatOptions::default())
        .map_err(|e| CastError::Codec(format!("flac reader init failed: {e}")))?;
    let track = reader
        .default_track(symphonia::core::formats::TrackType::Audio)
        .ok_or_else(|| CastError::Codec("flac stream missing audio track".to_owned()))?;
    let audio_params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or_else(|| CastError::Codec("flac track missing audio codec params".to_owned()))?
        .clone();

    let mut decoder = FlacDecoder::try_new(&audio_params, &AudioDecoderOptions::default())
        .map_err(|e| CastError::Codec(format!("flac decoder init failed: {e}")))?;

    let mut decoded_rate = header.sample_rate;
    let mut decoded_channels = header.channels;
    let mut out_samples = Vec::new();

    loop {
        let packet = match reader.next_packet() {
            Ok(Some(pkt)) => pkt,
            Ok(None) => break,
            Err(SymphoniaError::IoError(err))
                if err.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(e) => return Err(CastError::Codec(format!("flac packet read failed: {e}"))),
        };
        let buf = decoder
            .decode(&packet)
            .map_err(|e| CastError::Codec(format!("flac frame decode failed: {e}")))?;

        match buf {
            GenericAudioBufferRef::S32(b) => {
                // symphonia-bundle-flac always left-shifts <32-bit samples by (32 - bps) so
                // every S32 sample is MSB-aligned in 32-bit signed space regardless of bit_depth.
                decoded_rate = b.spec().rate();
                decoded_channels =
                    u8::try_from(b.spec().channels().count()).unwrap_or(header.channels);
                let frames = b.frames();
                let ch = b.spec().channels().count();
                out_samples.reserve(frames * ch);
                for f in 0..frames {
                    for p in 0..ch {
                        let s = b.plane(p).map(|pl| pl[f]).unwrap_or(0);
                        out_samples.push((s >> 16) as i16);
                    }
                }
            }
            GenericAudioBufferRef::S24(b) => {
                decoded_rate = b.spec().rate();
                decoded_channels =
                    u8::try_from(b.spec().channels().count()).unwrap_or(header.channels);
                let frames = b.frames();
                let ch = b.spec().channels().count();
                out_samples.reserve(frames * ch);
                for f in 0..frames {
                    for p in 0..ch {
                        let s = b.plane(p).map(|pl| pl[f].inner()).unwrap_or(0);
                        out_samples.push((s >> 8) as i16);
                    }
                }
            }
            GenericAudioBufferRef::S16(b) => {
                decoded_rate = b.spec().rate();
                decoded_channels =
                    u8::try_from(b.spec().channels().count()).unwrap_or(header.channels);
                let frames = b.frames();
                let ch = b.spec().channels().count();
                out_samples.reserve(frames * ch);
                for f in 0..frames {
                    for p in 0..ch {
                        let s = b.plane(p).map(|pl| pl[f]).unwrap_or(0);
                        out_samples.push(s);
                    }
                }
            }
            GenericAudioBufferRef::F32(b) => {
                decoded_rate = b.spec().rate();
                decoded_channels =
                    u8::try_from(b.spec().channels().count()).unwrap_or(header.channels);
                let frames = b.frames();
                let ch = b.spec().channels().count();
                out_samples.reserve(frames * ch);
                for f in 0..frames {
                    for p in 0..ch {
                        let s = b.plane(p).map(|pl| pl[f]).unwrap_or(0.0);
                        let clamped = (s.clamp(-1.0, 1.0) * 32767.0).round() as i16;
                        out_samples.push(clamped);
                    }
                }
            }
            _ => {
                return Err(CastError::Codec(
                    "unexpected flac decoded sample format".to_owned(),
                ));
            }
        }
    }

    Ok(DecodedPcmChunk {
        sample_rate_hz: decoded_rate,
        channels: decoded_channels,
        samples: out_samples,
    })
}

/// Fixed-duration (`40 ms = LCM(20, 10, 8)`) PCM packetizer preserving exact decoded sample rate
/// and advancing [`CastClockAnchor`] cleanly across packet boundaries.
#[derive(Debug)]
pub struct PcmPacketizer {
    stream_id: u64,
    sample_rate_hz: u32,
    channels: u8,
    packet_duration_ms: u32,
    pending: Vec<i16>,
    head_anchor: Option<CastClockAnchor>,
}

impl PcmPacketizer {
    /// Create a packetizer targeting `PACKET_DURATION_MS` (`40 ms`).
    #[must_use]
    pub fn new(stream_id: u64, sample_rate_hz: u32, channels: u8) -> Self {
        Self {
            stream_id,
            sample_rate_hz,
            channels,
            packet_duration_ms: PACKET_DURATION_MS,
            pending: Vec::new(),
            head_anchor: None,
        }
    }

    /// Number of multi-channel frames emitted per full packet (`1920` @ 48 kHz, `1764` @ 44.1 kHz).
    #[must_use]
    pub fn frames_per_packet(&self) -> usize {
        ((u64::from(self.sample_rate_hz) * u64::from(self.packet_duration_ms)) / 1_000).max(1)
            as usize
    }

    /// Reset internal sample buffer on `stream/clear` or `stream/start` format change.
    pub fn clear(&mut self) {
        self.pending.clear();
        self.head_anchor = None;
    }

    /// Update format parameters cleanly (e.g., if a decoded chunk reveals a different actual rate
    /// such as HE-AAC/SBR or an in-place format switch). Flushes any partial packet of the old rate.
    pub fn reconfigure_if_changed(
        &mut self,
        sample_rate_hz: u32,
        channels: u8,
    ) -> Option<AudioStreamPacket> {
        if self.sample_rate_hz == sample_rate_hz && self.channels == channels {
            return None;
        }
        let flushed = self.flush(false);
        self.sample_rate_hz = sample_rate_hz;
        self.channels = channels;
        flushed
    }

    /// Push decoded interleaved `i16` samples and emit zero or more full 40 ms [`AudioStreamPacket`]s.
    pub fn push_decoded(
        &mut self,
        chunk: &DecodedPcmChunk,
        anchor: Option<CastClockAnchor>,
    ) -> Vec<AudioStreamPacket> {
        let mut out = Vec::new();
        if let Some(prev) = self.reconfigure_if_changed(chunk.sample_rate_hz, chunk.channels) {
            out.push(prev);
        }
        if self.pending.is_empty() || self.head_anchor.is_none() {
            self.head_anchor = anchor;
        }
        self.pending.extend_from_slice(&chunk.samples);

        let frames_per_pkt = self.frames_per_packet();
        let samples_per_pkt = frames_per_pkt * usize::from(self.channels.max(1));
        let pkt_dur_us = (frames_per_pkt as u64)
            .saturating_mul(1_000_000)
            .checked_div(u64::from(self.sample_rate_hz.max(1)))
            .unwrap_or(PACKET_DURATION_US);

        while self.pending.len() >= samples_per_pkt {
            let tail = self.pending.split_off(samples_per_pkt);
            let samples = std::mem::replace(&mut self.pending, tail);
            let pkt_anchor = self.head_anchor;

            if self.pending.is_empty() {
                self.head_anchor = None;
            } else if let Some(mut next_anchor) = self.head_anchor {
                next_anchor.local_play_at_us =
                    next_anchor.local_play_at_us.saturating_add(pkt_dur_us);
                next_anchor.source_timestamp_us = next_anchor
                    .source_timestamp_us
                    .saturating_add(pkt_dur_us as i64);
                next_anchor.hard_resync = false;
                self.head_anchor = Some(next_anchor);
            }

            out.push(AudioStreamPacket {
                stream_id: self.stream_id,
                sample_rate_hz: self.sample_rate_hz,
                channels: self.channels,
                samples,
                clock_anchor: pkt_anchor,
                end_of_stream: false,
            });
        }

        out
    }

    /// Flush any remaining buffered samples (e.g., on `stream/end` or format transition).
    pub fn flush(&mut self, end_of_stream: bool) -> Option<AudioStreamPacket> {
        if self.pending.is_empty() {
            self.head_anchor = None;
            return None;
        }
        let samples = std::mem::take(&mut self.pending);
        let clock_anchor = self.head_anchor.take();
        Some(AudioStreamPacket {
            stream_id: self.stream_id,
            sample_rate_hz: self.sample_rate_hz,
            channels: self.channels,
            samples,
            clock_anchor,
            end_of_stream,
        })
    }
}
