use std::io::Cursor;

use base64::Engine as _;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, imageops::FilterType};
use serde_json::json;
use warpin_harness_core::{
    AttachmentKind, ImageWindowOptions, MediaResolution, MultimodalPart, ProbeMetadata,
    ReadWindowOptions,
};

use crate::{ExtractError, ExtractInput, ExtractResult, ExtractStatus, FileExtractor, SniffResult};

pub const IMAGE_MAX_EDGE_LOW: u32 = 768;
pub const IMAGE_MAX_EDGE_MEDIUM: u32 = 1280;
pub const IMAGE_MAX_EDGE_HIGH: u32 = 2048;
pub const IMAGE_MAX_DECODE_DIMENSION: u32 = 16_384;
pub const IMAGE_MAX_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Clone, Copy, Debug, Default)]
pub struct ImageNormalizer;

impl ImageNormalizer {
    pub const fn new() -> Self {
        Self
    }

    pub fn max_edge_for(resolution: MediaResolution) -> u32 {
        match resolution {
            MediaResolution::Low => IMAGE_MAX_EDGE_LOW,
            MediaResolution::Medium => IMAGE_MAX_EDGE_MEDIUM,
            MediaResolution::High => IMAGE_MAX_EDGE_HIGH,
        }
    }
}

fn verify_and_decode(
    sniff: &SniffResult,
    bytes: &[u8],
) -> Result<(DynamicImage, ImageFormat), ExtractError> {
    let guessed = image::guess_format(bytes)
        .map_err(|e| ExtractError::MalformedContent(format!("invalid image magic: {e}")))?;
    let expected = match sniff.media_type.as_str() {
        "image/png" => ImageFormat::Png,
        "image/jpeg" => ImageFormat::Jpeg,
        "image/webp" => ImageFormat::WebP,
        "image/gif" => ImageFormat::Gif,
        other => {
            return Err(ExtractError::UnsupportedMediaType {
                media_type: other.to_owned(),
            });
        }
    };
    if guessed != expected {
        return Err(ExtractError::MalformedContent(format!(
            "decoded image format {guessed:?} does not match sniffed media type '{}'",
            sniff.media_type
        )));
    }

    let mut limits = image::Limits::default();
    limits.max_image_width = Some(IMAGE_MAX_DECODE_DIMENSION);
    limits.max_image_height = Some(IMAGE_MAX_DECODE_DIMENSION);
    limits.max_alloc = Some(IMAGE_MAX_DECODE_ALLOC_BYTES);

    let mut reader = ImageReader::with_format(Cursor::new(bytes), guessed);
    reader.limits(limits);
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| ExtractError::MalformedContent(format!("image decoder init failed: {e}")))?;
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder)
        .map_err(|e| ExtractError::MalformedContent(format!("image decode failed: {e}")))?;
    img.apply_orientation(orientation);
    Ok((img, guessed))
}

impl FileExtractor for ImageNormalizer {
    fn name(&self) -> &'static str {
        "image"
    }

    fn supports(&self, sniff: &SniffResult) -> bool {
        sniff.attachment_kind == AttachmentKind::Image
            && matches!(
                sniff.media_type.as_str(),
                "image/png" | "image/jpeg" | "image/webp" | "image/gif"
            )
    }

    fn probe(&self, sniff: &SniffResult, bytes: &[u8]) -> Result<ProbeMetadata, ExtractError> {
        let (img, _) = verify_and_decode(sniff, bytes)?;
        let mut probe =
            ProbeMetadata::new(AttachmentKind::Image, &sniff.media_type, bytes.len() as u64);
        probe.width = Some(img.width());
        probe.height = Some(img.height());
        Ok(probe)
    }

    fn extract(
        &self,
        sniff: &SniffResult,
        input: &ExtractInput<'_>,
    ) -> Result<ExtractResult, ExtractError> {
        let opts = match &input.window {
            Some(ReadWindowOptions::Image(i)) => i.clone(),
            Some(_) => {
                return Err(ExtractError::InvalidWindow(
                    "expected image ReadWindowOptions for image normalizer".into(),
                ));
            }
            None => ImageWindowOptions::default(),
        };

        let (img, format) = verify_and_decode(sniff, input.bytes)?;
        let orig_w = img.width();
        let orig_h = img.height();

        let max_edge = Self::max_edge_for(opts.media_resolution);
        let normalized = if orig_w.max(orig_h) > max_edge {
            img.resize(max_edge, max_edge, FilterType::Lanczos3)
        } else {
            img
        };
        let out_w = normalized.width();
        let out_h = normalized.height();

        // Encode normalized image in PNG (or JPEG for JPEG inputs)
        let (out_format, out_mime) = match format {
            ImageFormat::Jpeg => (ImageFormat::Jpeg, "image/jpeg"),
            _ => (ImageFormat::Png, "image/png"),
        };
        let mut encoded = Cursor::new(Vec::new());
        normalized
            .write_to(&mut encoded, out_format)
            .map_err(|e| ExtractError::MalformedContent(format!("image re-encode failed: {e}")))?;
        let encoded_bytes = encoded.into_inner();
        let data_base64 = base64::engine::general_purpose::STANDARD.encode(&encoded_bytes);

        let mut probe = ProbeMetadata::new(
            AttachmentKind::Image,
            &sniff.media_type,
            input.bytes.len() as u64,
        );
        probe.width = Some(orig_w);
        probe.height = Some(orig_h);

        Ok(ExtractResult {
            status: ExtractStatus::Ok,
            probe,
            content_text: Some(format!(
                "Image normalized from {orig_w}x{orig_h} to {out_w}x{out_h} ({out_mime})"
            )),
            structured: json!({
                "original_width": orig_w,
                "original_height": orig_h,
                "output_width": out_w,
                "output_height": out_h,
                "output_media_type": out_mime,
                "output_bytes": encoded_bytes.len(),
                "resolution": opts.media_resolution,
            }),
            multimodal_parts: vec![MultimodalPart::ImageBase64 {
                media_type: out_mime.to_owned(),
                data_base64,
                width: Some(out_w),
                height: Some(out_h),
            }],
            truncated: false,
            next_cursor: None,
        })
    }
}
