use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::AiPlatformError;
use crate::transport::validate_base_url;

/// Official Tencent Cloud Hunyuan 3D (`ai3d` v`2025-05-13`) asynchronous job families.
///
/// Covers all 9 asynchronous submit/query pairs alongside synchronous `Convert3DFormat`
/// (19 official actions in total).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hunyuan3DJobKind {
    /// Professional edition mesh generation (`SubmitHunyuanTo3DProJob` / `QueryHunyuanTo3DProJob`).
    Pro,
    /// Rapid edition mesh generation (`SubmitHunyuanTo3DRapidJob` / `QueryHunyuanTo3DRapidJob`).
    Rapid,
    /// Texture & PBR material generation (`SubmitTextureTo3DJob` / `DescribeTextureTo3DJob`).
    Texture,
    /// Smart polygon reduction / retopology (`SubmitReduceFaceJob` / `DescribeReduceFaceJob`).
    ReduceFace,
    /// Automated UV unfolding (`SubmitHunyuanTo3DUVJob` / `DescribeHunyuanTo3DUVJob`).
    UvUnwrap,
    /// 3D part segmentation / component generation (`SubmitHunyuan3DPartJob` / `QueryHunyuan3DPartJob`).
    Part,
    /// Portrait-to-3D character generation (`SubmitProfileTo3DJob` / `DescribeProfileTo3DJob`).
    Profile,
    /// Automatic skeletal rigging & skinning (`SubmitAutoRiggingJob` / `DescribeAutoRiggingJob`).
    AutoRigging,
    /// Text-to-3D motion generation (`SubmitHunyuanTo3DMotionJob` / `DescribeHunyuanTo3DMotionJob`).
    Motion,
}

impl Hunyuan3DJobKind {
    pub fn submit_action(self) -> &'static str {
        match self {
            Self::Pro => "SubmitHunyuanTo3DProJob",
            Self::Rapid => "SubmitHunyuanTo3DRapidJob",
            Self::Texture => "SubmitTextureTo3DJob",
            Self::ReduceFace => "SubmitReduceFaceJob",
            Self::UvUnwrap => "SubmitHunyuanTo3DUVJob",
            Self::Part => "SubmitHunyuan3DPartJob",
            Self::Profile => "SubmitProfileTo3DJob",
            Self::AutoRigging => "SubmitAutoRiggingJob",
            Self::Motion => "SubmitHunyuanTo3DMotionJob",
        }
    }

    pub fn query_action(self) -> &'static str {
        match self {
            Self::Pro => "QueryHunyuanTo3DProJob",
            Self::Rapid => "QueryHunyuanTo3DRapidJob",
            Self::Texture => "DescribeTextureTo3DJob",
            Self::ReduceFace => "DescribeReduceFaceJob",
            Self::UvUnwrap => "DescribeHunyuanTo3DUVJob",
            Self::Part => "QueryHunyuan3DPartJob",
            Self::Profile => "DescribeProfileTo3DJob",
            Self::AutoRigging => "DescribeAutoRiggingJob",
            Self::Motion => "DescribeHunyuanTo3DMotionJob",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pro => "pro",
            Self::Rapid => "rapid",
            Self::Texture => "texture",
            Self::ReduceFace => "reduce_face",
            Self::UvUnwrap => "uv_unwrap",
            Self::Part => "part",
            Self::Profile => "profile",
            Self::AutoRigging => "auto_rigging",
            Self::Motion => "motion",
        }
    }
}

/// Tencent Cloud Hunyuan 3D mesh generation edition (Pro vs Rapid).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hunyuan3DEdition {
    #[default]
    Pro,
    Rapid,
}

impl Hunyuan3DEdition {
    pub fn submit_action(self) -> &'static str {
        Hunyuan3DJobKind::from(self).submit_action()
    }

    pub fn query_action(self) -> &'static str {
        Hunyuan3DJobKind::from(self).query_action()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pro => "pro",
            Self::Rapid => "rapid",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pro" | "hunyuan-3d-pro" | "hunyuan_3d_pro" => Ok(Self::Pro),
            "rapid" | "fast" | "hunyuan-3d-rapid" | "hunyuan_3d_rapid" => Ok(Self::Rapid),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported Hunyuan 3D edition '{other}'; expected 'pro' or 'rapid'"
            ))),
        }
    }
}

impl From<Hunyuan3DEdition> for Hunyuan3DJobKind {
    fn from(edition: Hunyuan3DEdition) -> Self {
        match edition {
            Hunyuan3DEdition::Pro => Self::Pro,
            Hunyuan3DEdition::Rapid => Self::Rapid,
        }
    }
}

/// 3D model / preview output format supported across `ai3d` actions.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Hunyuan3DResultFormat {
    #[default]
    Glb,
    Obj,
    Fbx,
    Usdz,
    Stl,
    Mp4,
    Gif,
}

impl Hunyuan3DResultFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Glb => "GLB",
            Self::Obj => "OBJ",
            Self::Fbx => "FBX",
            Self::Usdz => "USDZ",
            Self::Stl => "STL",
            Self::Mp4 => "MP4",
            Self::Gif => "GIF",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GLB" => Ok(Self::Glb),
            "OBJ" => Ok(Self::Obj),
            "FBX" => Ok(Self::Fbx),
            "USDZ" => Ok(Self::Usdz),
            "STL" => Ok(Self::Stl),
            "MP4" => Ok(Self::Mp4),
            "GIF" => Ok(Self::Gif),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported 3D format '{other}'; expected GLB, OBJ, FBX, USDZ, STL, MP4, or GIF"
            ))),
        }
    }
}

/// Surface mesh polygon topology type (`triangle` vs `quadrilateral`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolygonType {
    #[default]
    Triangle,
    Quadrilateral,
}

impl PolygonType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Triangle => "triangle",
            Self::Quadrilateral => "quadrilateral",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "triangle" => Ok(Self::Triangle),
            "quadrilateral" | "quad" => Ok(Self::Quadrilateral),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported polygon_type '{other}'; expected 'triangle' or 'quadrilateral'"
            ))),
        }
    }
}

/// Target polygon budget tier for `SubmitReduceFaceJob`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FaceLevel {
    High,
    #[default]
    Medium,
    Low,
}

impl FaceLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported face_level '{other}'; expected 'high', 'medium', or 'low'"
            ))),
        }
    }
}

/// Generation mode for `SubmitHunyuanTo3DProJob`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hunyuan3DGenerateType {
    /// Textured geometry model (default).
    #[default]
    Normal,
    /// Smart low-poly topology model (`FaceCount` ignored; unavailable on model `3.1`).
    LowPoly,
    /// Untextured white mesh (`EnablePBR` ignored; defaults to GLB).
    Geometry,
    /// Sketch / line-art mode (only mode where `Prompt` and `ImageUrl`/`ImageBase64` may coexist).
    Sketch,
}

impl Hunyuan3DGenerateType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::LowPoly => "LowPoly",
            Self::Geometry => "Geometry",
            Self::Sketch => "Sketch",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AiPlatformError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "normal" => Ok(Self::Normal),
            "lowpoly" | "low_poly" => Ok(Self::LowPoly),
            "geometry" | "white_model" => Ok(Self::Geometry),
            "sketch" => Ok(Self::Sketch),
            other => Err(AiPlatformError::invalid_request(format!(
                "unsupported generate_type '{other}'; expected Normal, LowPoly, Geometry, or Sketch"
            ))),
        }
    }
}

/// Input 3D model reference (`{"Type": "GLB"|"OBJ"|"FBX", "Url": "https://..."}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFile3D {
    #[serde(rename = "Type")]
    pub file_type: String,
    #[serde(rename = "Url")]
    pub url: String,
}

impl InputFile3D {
    pub fn new(file_type: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            file_type: file_type.into().trim().to_ascii_uppercase(),
            url: url.into().trim().to_string(),
        }
    }

    pub(crate) fn validate(
        &self,
        allowed_types: &[&str],
        allow_plaintext: bool,
        field: &str,
    ) -> Result<(), AiPlatformError> {
        let normalized_type = self.file_type.trim().to_ascii_uppercase();
        if !allowed_types
            .iter()
            .any(|allowed| *allowed == normalized_type)
        {
            return Err(AiPlatformError::invalid_request(format!(
                "{field}.Type '{normalized_type}' is unsupported; expected one of {}",
                allowed_types.join(", ")
            )));
        }
        validate_base_url(&self.url, allow_plaintext).map_err(|err| {
            AiPlatformError::invalid_request(format!("invalid {field}.Url: {}", err.message()))
        })?;
        Ok(())
    }

    pub(crate) fn to_wire_value(&self) -> Value {
        json!({
            "Type": self.file_type.trim().to_ascii_uppercase(),
            "Url": self.url.trim(),
        })
    }
}

/// Image input (`{"Url": "...", "Base64": "..."}`) used by `SubmitTextureTo3DJob` and `SubmitProfileTo3DJob`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageInput {
    #[serde(rename = "Url", skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "Base64", skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

impl ImageInput {
    pub fn from_url(url: impl Into<String>) -> Self {
        Self {
            url: Some(url.into()),
            base64: None,
        }
    }

    pub fn from_base64(base64: impl Into<String>) -> Self {
        Self {
            url: None,
            base64: Some(base64.into()),
        }
    }

    pub(crate) fn validate(
        &self,
        allow_plaintext: bool,
        field: &str,
    ) -> Result<(), AiPlatformError> {
        let url = self.url.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let b64 = self
            .base64
            .as_deref()
            .map(strip_data_uri_prefix)
            .filter(|s| !s.is_empty());
        if url.is_none() && b64.is_none() {
            return Err(AiPlatformError::invalid_request(format!(
                "{field} requires either url or base64"
            )));
        }
        if let Some(u) = url {
            validate_base_url(u, allow_plaintext).map_err(|err| {
                AiPlatformError::invalid_request(format!("invalid {field}.Url: {}", err.message()))
            })?;
        }
        Ok(())
    }

    pub(crate) fn to_wire_value(&self) -> Value {
        let mut obj = Map::new();
        if let Some(u) = self.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert("Url".to_string(), Value::String(u.to_string()));
        }
        if let Some(b64) = self
            .base64
            .as_deref()
            .map(strip_data_uri_prefix)
            .filter(|s| !s.is_empty())
        {
            obj.insert("Base64".to_string(), Value::String(b64.to_string()));
        }
        Value::Object(obj)
    }
}

/// Additional multi-view reference image (`left`/`right`/`back`, plus `top`/`bottom`/`left_front`/`right_front` on `3.1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiViewImage {
    #[serde(rename = "ViewType")]
    pub view_type: String,
    #[serde(rename = "ViewImageUrl", skip_serializing_if = "Option::is_none")]
    pub view_image_url: Option<String>,
    #[serde(rename = "ViewImageBase64", skip_serializing_if = "Option::is_none")]
    pub view_image_base64: Option<String>,
}

fn validate_and_normalize_multi_view(
    views: &[MultiViewImage],
    allow_plaintext: bool,
) -> Result<Vec<MultiViewImage>, AiPlatformError> {
    let mut normalized = Vec::with_capacity(views.len());
    for mv in views {
        let view_type = mv.view_type.trim().to_string();
        if view_type.is_empty() {
            return Err(AiPlatformError::invalid_request(
                "multi_view_images[].view_type must not be empty",
            ));
        }
        let mv_url = mv
            .view_image_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mv_b64 = mv
            .view_image_base64
            .as_deref()
            .map(strip_data_uri_prefix)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if mv_url.is_none() && mv_b64.is_none() {
            return Err(AiPlatformError::invalid_request(
                "multi_view_images entry requires view_image_url or view_image_base64",
            ));
        }
        if mv_url.is_some() && mv_b64.is_some() {
            return Err(AiPlatformError::invalid_request(
                "multi_view_images entry cannot set both view_image_url and view_image_base64",
            ));
        }
        if let Some(u) = &mv_url {
            validate_base_url(u, allow_plaintext).map_err(|err| {
                AiPlatformError::invalid_request(format!(
                    "invalid multi_view_images view_image_url: {}",
                    err.message()
                ))
            })?;
        }
        normalized.push(MultiViewImage {
            view_type,
            view_image_url: mv_url,
            view_image_base64: mv_b64,
        });
    }
    Ok(normalized)
}

/// Request parameters for `SubmitHunyuanTo3DProJob` or `SubmitHunyuanTo3DRapidJob`.
#[derive(Clone, Debug, Default)]
pub struct Hunyuan3DSubmitRequest {
    pub edition: Hunyuan3DEdition,
    /// Model version for Pro edition (`"3.0"` default, `"3.1"` enables 7-view input and disables LowPoly).
    pub model: Option<String>,
    /// Positive text prompt (Pro: ≤ 1024 UTF-8 chars; Rapid: ≤ 200 UTF-8 chars).
    /// Mutually exclusive with `image_url`/`image_base64` except when Pro `generate_type == "Sketch"`.
    pub prompt: Option<String>,
    /// Public/presigned HTTPS image URL (≤ 8 MB, 128..5000px).
    pub image_url: Option<String>,
    /// Base64 image data (raw base64 or `data:image/...;base64,...`; mutually exclusive with `image_url`).
    pub image_base64: Option<String>,
    /// Multi-view reference images (Pro edition).
    pub multi_view_images: Vec<MultiViewImage>,
    /// Requested output format.
    ///
    /// - **Pro**: omits `ResultFormat` when `None`, `Glb`, or `Obj` because Pro returns OBJ+GLB by default
    ///   (or GLB when `Geometry`) and only accepts `STL`, `USDZ`, `FBX` in `ResultFormat`.
    /// - **Rapid**: sends `OBJ`, `GLB`, `STL`, `USDZ`, `FBX`, or `MP4` directly.
    pub result_format: Option<Hunyuan3DResultFormat>,
    /// Enable PBR material generation (default `false`).
    pub enable_pbr: Option<bool>,
    /// Rapid edition: white-mesh geometry-only mode (defaults output to GLB, incompatible with OBJ).
    pub enable_geometry: Option<bool>,
    /// Pro edition: target polygon face count (`3000..=1_500_000`; ignored for `LowPoly`).
    pub face_count: Option<u32>,
    /// Pro edition: `"Normal"`, `"LowPoly"`, `"Geometry"`, or `"Sketch"`.
    pub generate_type: Option<String>,
    /// Pro edition (`LowPoly` mode only): `"triangle"` or `"quadrilateral"`.
    pub polygon_type: Option<PolygonType>,
    /// Forward-compatible additional top-level fields.
    pub extra_params: Map<String, Value>,
}

impl Hunyuan3DSubmitRequest {
    pub fn from_prompt(edition: Hunyuan3DEdition, prompt: impl Into<String>) -> Self {
        Self {
            edition,
            prompt: Some(prompt.into()),
            ..Self::default()
        }
    }

    pub fn from_image_url(edition: Hunyuan3DEdition, image_url: impl Into<String>) -> Self {
        Self {
            edition,
            image_url: Some(image_url.into()),
            ..Self::default()
        }
    }

    pub fn from_image_base64(edition: Hunyuan3DEdition, image_base64: impl Into<String>) -> Self {
        Self {
            edition,
            image_base64: Some(image_base64.into()),
            ..Self::default()
        }
    }

    pub fn validate(&self, allow_plaintext: bool) -> Result<(), AiPlatformError> {
        let prompt = self
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let image_url = self
            .image_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let image_b64 = self
            .image_base64
            .as_deref()
            .map(strip_data_uri_prefix)
            .filter(|s| !s.is_empty());

        let has_image = image_url.is_some() || image_b64.is_some();
        if prompt.is_none() && !has_image {
            return Err(AiPlatformError::invalid_request(
                "Hunyuan 3D submit requires at least one of prompt, image_url, or image_base64",
            ));
        }
        if image_url.is_some() && image_b64.is_some() {
            return Err(AiPlatformError::invalid_request(
                "Hunyuan 3D image_url and image_base64 are mutually exclusive",
            ));
        }
        if let Some(u) = image_url {
            validate_base_url(u, allow_plaintext).map_err(|err| {
                AiPlatformError::invalid_request(format!("invalid image_url: {}", err.message()))
            })?;
        }

        match self.edition {
            Hunyuan3DEdition::Pro => {
                let parsed_gen_type = match self
                    .generate_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => Some(Hunyuan3DGenerateType::parse(raw)?),
                    None => None,
                };
                if prompt.is_some()
                    && has_image
                    && parsed_gen_type != Some(Hunyuan3DGenerateType::Sketch)
                {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Pro does not allow both prompt and image unless generate_type is 'Sketch'",
                    ));
                }
                if let Some(p) = prompt
                    && p.chars().count() > 1024
                {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Pro prompt exceeds 1024 characters",
                    ));
                }
                if let Some(fc) = self.face_count
                    && !(3_000..=1_500_000).contains(&fc)
                {
                    return Err(AiPlatformError::invalid_request(format!(
                        "Hunyuan 3D Pro face_count {fc} is out of allowed range 3000..=1500000"
                    )));
                }
                if self
                    .model
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|m| m == "3.1")
                    && parsed_gen_type == Some(Hunyuan3DGenerateType::LowPoly)
                {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Pro model 3.1 does not support generate_type 'LowPoly'",
                    ));
                }
                if let Some(fmt) = self.result_format
                    && matches!(fmt, Hunyuan3DResultFormat::Mp4 | Hunyuan3DResultFormat::Gif)
                {
                    return Err(AiPlatformError::invalid_request(format!(
                        "Hunyuan 3D Pro does not directly output {}; use Convert3DFormat or Rapid edition",
                        fmt.as_str()
                    )));
                }
                let _ =
                    validate_and_normalize_multi_view(&self.multi_view_images, allow_plaintext)?;
            }
            Hunyuan3DEdition::Rapid => {
                if prompt.is_some() && has_image {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Rapid does not allow both prompt and image in the same request",
                    ));
                }
                if let Some(p) = prompt
                    && p.chars().count() > 200
                {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Rapid prompt exceeds 200 characters",
                    ));
                }
                if !self.multi_view_images.is_empty() {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Rapid does not support multi_view_images; use Pro edition",
                    ));
                }
                if self.result_format == Some(Hunyuan3DResultFormat::Gif) {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Rapid does not directly output GIF; use Convert3DFormat",
                    ));
                }
                if self.enable_geometry == Some(true)
                    && self.result_format == Some(Hunyuan3DResultFormat::Obj)
                {
                    return Err(AiPlatformError::invalid_request(
                        "Hunyuan 3D Rapid with enable_geometry=true does not support OBJ format",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.validate(allow_plaintext)?;
        let mut obj = Map::new();
        if let Some(prompt) = self
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("Prompt".to_string(), Value::String(prompt.to_string()));
        }
        if let Some(url) = self
            .image_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("ImageUrl".to_string(), Value::String(url.to_string()));
        }
        if let Some(b64) = self
            .image_base64
            .as_deref()
            .map(strip_data_uri_prefix)
            .filter(|s| !s.is_empty())
        {
            obj.insert("ImageBase64".to_string(), Value::String(b64.to_string()));
        }
        if let Some(enable_pbr) = self.enable_pbr {
            obj.insert("EnablePBR".to_string(), Value::Bool(enable_pbr));
        }

        match self.edition {
            Hunyuan3DEdition::Pro => {
                if let Some(model) = self
                    .model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    obj.insert("Model".to_string(), Value::String(model.to_string()));
                }
                if !self.multi_view_images.is_empty() {
                    let normalized = validate_and_normalize_multi_view(
                        &self.multi_view_images,
                        allow_plaintext,
                    )?;
                    let val = serde_json::to_value(&normalized).map_err(|err| {
                        AiPlatformError::invalid_request(format!(
                            "failed serializing multi_view_images: {err}"
                        ))
                    })?;
                    obj.insert("MultiViewImages".to_string(), val);
                }
                if let Some(face_count) = self.face_count {
                    obj.insert("FaceCount".to_string(), json!(face_count));
                }
                if let Some(gen_type) = self
                    .generate_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let canonical = Hunyuan3DGenerateType::parse(gen_type)?;
                    obj.insert(
                        "GenerateType".to_string(),
                        Value::String(canonical.as_str().to_string()),
                    );
                }
                if let Some(poly) = self.polygon_type {
                    obj.insert(
                        "PolygonType".to_string(),
                        Value::String(poly.as_str().to_string()),
                    );
                }
                // Per official Tencent Cloud Pro spec, omit ResultFormat for default OBJ/GLB;
                // only send STL / USDZ / FBX when explicitly requested.
                if let Some(fmt) = self.result_format
                    && matches!(
                        fmt,
                        Hunyuan3DResultFormat::Stl
                            | Hunyuan3DResultFormat::Usdz
                            | Hunyuan3DResultFormat::Fbx
                    )
                {
                    obj.insert(
                        "ResultFormat".to_string(),
                        Value::String(fmt.as_str().to_string()),
                    );
                }
            }
            Hunyuan3DEdition::Rapid => {
                if let Some(fmt) = self.result_format {
                    obj.insert(
                        "ResultFormat".to_string(),
                        Value::String(fmt.as_str().to_string()),
                    );
                }
                if let Some(enable_geometry) = self.enable_geometry {
                    obj.insert("EnableGeometry".to_string(), Value::Bool(enable_geometry));
                }
            }
        }

        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Synchronous `Convert3DFormat` request (`FBX`/`OBJ`/`GLB` URL ≤ 60MB -> `STL`/`USDZ`/`FBX`/`MP4`/`GIF`).
#[derive(Clone, Debug)]
pub struct Convert3DFormatRequest {
    pub file_3d_url: String,
    pub format: Hunyuan3DResultFormat,
}

impl Convert3DFormatRequest {
    pub fn new(file_3d_url: impl Into<String>, format: Hunyuan3DResultFormat) -> Self {
        Self {
            file_3d_url: file_3d_url.into(),
            format,
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        validate_base_url(&self.file_3d_url, allow_plaintext).map_err(|err| {
            AiPlatformError::invalid_request(format!("invalid File3D URL: {}", err.message()))
        })?;
        if !matches!(
            self.format,
            Hunyuan3DResultFormat::Stl
                | Hunyuan3DResultFormat::Usdz
                | Hunyuan3DResultFormat::Fbx
                | Hunyuan3DResultFormat::Mp4
                | Hunyuan3DResultFormat::Gif
        ) {
            return Err(AiPlatformError::invalid_request(format!(
                "Convert3DFormat target '{}' is unsupported; expected STL, USDZ, FBX, MP4, or GIF",
                self.format.as_str()
            )));
        }
        Ok(json!({
            "File3D": self.file_3d_url.trim(),
            "Format": self.format.as_str(),
        }))
    }
}

/// Synchronous response from `Convert3DFormat`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Convert3DFormatResponse {
    pub result_file_3d: String,
    pub request_id: String,
}

/// Request for `SubmitReduceFaceJob` (smart retopology / polygon reduction).
#[derive(Clone, Debug)]
pub struct ReduceFaceRequest {
    /// Input 3D model (`OBJ`, `GLB`, or `FBX`).
    pub file_3d: InputFile3D,
    /// `triangle` (default) or `quadrilateral`.
    pub polygon_type: Option<PolygonType>,
    /// `high`, `medium`, or `low`.
    pub face_level: Option<FaceLevel>,
    pub extra_params: Map<String, Value>,
}

impl ReduceFaceRequest {
    pub fn new(file_3d: InputFile3D) -> Self {
        Self {
            file_3d,
            polygon_type: None,
            face_level: None,
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.file_3d
            .validate(&["OBJ", "GLB", "FBX"], allow_plaintext, "File3D")?;
        let mut obj = Map::new();
        obj.insert("File3D".to_string(), self.file_3d.to_wire_value());
        if let Some(poly) = self.polygon_type {
            obj.insert(
                "PolygonType".to_string(),
                Value::String(poly.as_str().to_string()),
            );
        }
        if let Some(level) = self.face_level {
            obj.insert(
                "FaceLevel".to_string(),
                Value::String(level.as_str().to_string()),
            );
        }
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Request for `SubmitHunyuanTo3DUVJob` (automated UV unfolding).
#[derive(Clone, Debug)]
pub struct UvUnwrapRequest {
    /// Input 3D model (`FBX`, `OBJ`, or `GLB`).
    pub file: InputFile3D,
    pub extra_params: Map<String, Value>,
}

impl UvUnwrapRequest {
    pub fn new(file: InputFile3D) -> Self {
        Self {
            file,
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.file
            .validate(&["FBX", "OBJ", "GLB"], allow_plaintext, "File")?;
        let mut obj = Map::new();
        obj.insert("File".to_string(), self.file.to_wire_value());
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Request for `SubmitTextureTo3DJob` (3D PBR texture & material generation).
#[derive(Clone, Debug)]
pub struct TextureTo3DRequest {
    /// Source 3D model (`OBJ` or `GLB`).
    pub file_3d: InputFile3D,
    /// Model version (`"3.0"` default or `"3.1"` for multi-view support).
    pub model: Option<String>,
    /// Positive text prompt (≤ 200 chars; mutually exclusive with `image`).
    pub prompt: Option<String>,
    /// Single reference image (`Url` or `Base64`; mutually exclusive with `prompt`).
    pub image: Option<ImageInput>,
    /// Multi-view texture reference images (only model `"3.1"`).
    pub multi_view_images: Vec<MultiViewImage>,
    /// Enable PBR maps (default `false`).
    pub enable_pbr: Option<bool>,
    /// Keep existing UV layout unchanged (default `false`).
    pub enable_keep_uv: Option<bool>,
    /// Square texture resolution in `720..=4096` (default `4096`).
    pub texture_size: Option<u32>,
    pub extra_params: Map<String, Value>,
}

impl TextureTo3DRequest {
    pub fn new(file_3d: InputFile3D) -> Self {
        Self {
            file_3d,
            model: None,
            prompt: None,
            image: None,
            multi_view_images: Vec::new(),
            enable_pbr: None,
            enable_keep_uv: None,
            texture_size: None,
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.file_3d
            .validate(&["OBJ", "GLB"], allow_plaintext, "File3D")?;
        let prompt = self
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_image = self.image.is_some();
        if prompt.is_none() && !has_image && self.multi_view_images.is_empty() {
            return Err(AiPlatformError::invalid_request(
                "SubmitTextureTo3DJob requires prompt, image, or multi_view_images",
            ));
        }
        if prompt.is_some() && has_image {
            return Err(AiPlatformError::invalid_request(
                "SubmitTextureTo3DJob does not allow both prompt and image simultaneously",
            ));
        }
        if let Some(p) = prompt
            && p.chars().count() > 200
        {
            return Err(AiPlatformError::invalid_request(
                "SubmitTextureTo3DJob prompt exceeds 200 characters",
            ));
        }
        if let Some(img) = &self.image {
            img.validate(allow_plaintext, "Image")?;
        }
        if let Some(size) = self.texture_size
            && !(720..=4096).contains(&size)
        {
            return Err(AiPlatformError::invalid_request(format!(
                "texture_size {size} is outside allowed range 720..=4096"
            )));
        }

        let mut obj = Map::new();
        obj.insert("File3D".to_string(), self.file_3d.to_wire_value());
        if let Some(m) = self
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("Model".to_string(), Value::String(m.to_string()));
        }
        if let Some(p) = prompt {
            obj.insert("Prompt".to_string(), Value::String(p.to_string()));
        }
        if let Some(img) = &self.image {
            obj.insert("Image".to_string(), img.to_wire_value());
        }
        if !self.multi_view_images.is_empty() {
            let normalized =
                validate_and_normalize_multi_view(&self.multi_view_images, allow_plaintext)?;
            let val = serde_json::to_value(&normalized).map_err(|err| {
                AiPlatformError::invalid_request(format!(
                    "failed serializing multi_view_images: {err}"
                ))
            })?;
            obj.insert("MultiViewImages".to_string(), val);
        }
        if let Some(pbr) = self.enable_pbr {
            obj.insert("EnablePBR".to_string(), Value::Bool(pbr));
        }
        if let Some(keep_uv) = self.enable_keep_uv {
            obj.insert("EnableKeepUV".to_string(), Value::Bool(keep_uv));
        }
        if let Some(size) = self.texture_size {
            obj.insert("TextureSize".to_string(), json!(size));
        }
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Request for `SubmitHunyuan3DPartJob` (3D component/part generation; input must be FBX).
#[derive(Clone, Debug)]
pub struct PartGenerationRequest {
    pub file: InputFile3D,
    pub model: Option<String>,
    pub part_segmentation_info: Option<String>,
    pub enable_staged_generation: Option<bool>,
    pub enable_post_process: Option<bool>,
    pub extra_params: Map<String, Value>,
}

impl PartGenerationRequest {
    pub fn new(fbx_url: impl Into<String>) -> Self {
        Self {
            file: InputFile3D::new("FBX", fbx_url),
            model: None,
            part_segmentation_info: None,
            enable_staged_generation: None,
            enable_post_process: None,
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.file.validate(&["FBX"], allow_plaintext, "File")?;
        let mut obj = Map::new();
        obj.insert("File".to_string(), self.file.to_wire_value());
        if let Some(m) = self
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("Model".to_string(), Value::String(m.to_string()));
        }
        if let Some(seg) = self
            .part_segmentation_info
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert(
                "PartSegmentationInfo".to_string(),
                Value::String(seg.to_string()),
            );
        }
        if let Some(staged) = self.enable_staged_generation {
            obj.insert("EnableStagedGeneration".to_string(), Value::Bool(staged));
        }
        if let Some(post) = self.enable_post_process {
            obj.insert("EnablePostProcess".to_string(), Value::Bool(post));
        }
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Request for `SubmitProfileTo3DJob` (portrait photo + preset template -> 3D figurine).
#[derive(Clone, Debug)]
pub struct ProfileTo3DRequest {
    pub profile: ImageInput,
    pub template: String,
    pub extra_params: Map<String, Value>,
}

impl ProfileTo3DRequest {
    pub fn new(profile: ImageInput, template: impl Into<String>) -> Self {
        Self {
            profile,
            template: template.into(),
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.profile.validate(allow_plaintext, "Profile")?;
        let tmpl = self.template.trim();
        if tmpl.is_empty() {
            return Err(AiPlatformError::invalid_request(
                "SubmitProfileTo3DJob template must not be empty",
            ));
        }
        let mut obj = Map::new();
        obj.insert("Profile".to_string(), self.profile.to_wire_value());
        obj.insert("Template".to_string(), Value::String(tmpl.to_string()));
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Request for `SubmitAutoRiggingJob` (automatic skeletal rigging & skinning on FBX/GLB ≤ 60MB).
#[derive(Clone, Debug)]
pub struct AutoRiggingRequest {
    pub file_3d: InputFile3D,
    pub motion_type: Option<i64>,
    pub extra_params: Map<String, Value>,
}

impl AutoRiggingRequest {
    pub fn new(file_3d: InputFile3D) -> Self {
        Self {
            file_3d,
            motion_type: None,
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        self.file_3d
            .validate(&["FBX", "GLB"], allow_plaintext, "File3D")?;
        let mut obj = Map::new();
        obj.insert("File3D".to_string(), self.file_3d.to_wire_value());
        if let Some(mt) = self.motion_type {
            obj.insert("MotionType".to_string(), json!(mt));
        }
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Request for `SubmitHunyuanTo3DMotionJob` (text-to-3D character motion generation).
#[derive(Clone, Debug)]
pub struct MotionGenerationRequest {
    pub prompt: String,
    pub model: Option<String>,
    pub retarget_file: Option<InputFile3D>,
    /// Animation duration in seconds (`1..=12`, default `5`).
    pub duration: Option<i64>,
    pub enable_mesh: Option<bool>,
    pub enable_rewrite: Option<bool>,
    pub enable_duration_est: Option<bool>,
    pub extra_params: Map<String, Value>,
}

impl MotionGenerationRequest {
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            model: None,
            retarget_file: None,
            duration: None,
            enable_mesh: None,
            enable_rewrite: None,
            enable_duration_est: None,
            extra_params: Map::new(),
        }
    }

    pub fn to_wire_body(&self, allow_plaintext: bool) -> Result<Value, AiPlatformError> {
        let prompt = self.prompt.trim();
        if prompt.is_empty() {
            return Err(AiPlatformError::invalid_request(
                "SubmitHunyuanTo3DMotionJob prompt must not be empty",
            ));
        }
        if prompt.chars().count() > 128 {
            return Err(AiPlatformError::invalid_request(
                "SubmitHunyuanTo3DMotionJob prompt exceeds 128 characters",
            ));
        }
        if let Some(dur) = self.duration
            && !(1..=12).contains(&dur)
        {
            return Err(AiPlatformError::invalid_request(format!(
                "SubmitHunyuanTo3DMotionJob duration {dur} must be in 1..=12 seconds"
            )));
        }
        if let Some(rf) = &self.retarget_file {
            rf.validate(&["FBX", "GLB"], allow_plaintext, "RetargetFile")?;
        }
        let mut obj = Map::new();
        obj.insert("Prompt".to_string(), Value::String(prompt.to_string()));
        if let Some(m) = self
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert("Model".to_string(), Value::String(m.to_string()));
        }
        if let Some(rf) = &self.retarget_file {
            obj.insert("RetargetFile".to_string(), rf.to_wire_value());
        }
        if let Some(dur) = self.duration {
            obj.insert("Duration".to_string(), json!(dur));
        }
        if let Some(mesh) = self.enable_mesh {
            obj.insert("EnableMesh".to_string(), Value::Bool(mesh));
        }
        if let Some(rewrite) = self.enable_rewrite {
            obj.insert("EnableRewrite".to_string(), Value::Bool(rewrite));
        }
        if let Some(est) = self.enable_duration_est {
            obj.insert("EnableDurationEst".to_string(), Value::Bool(est));
        }
        for (k, v) in &self.extra_params {
            obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Ok(Value::Object(obj))
    }
}

/// Immediate response returned by any asynchronous `Submit*Job` action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunyuan3DSubmitResponse {
    pub job_id: String,
    pub request_id: String,
}

/// Lifecycle state returned by `Query*Job` / `Describe*Job` actions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hunyuan3DJobStatus {
    Wait,
    Run,
    Fail,
    Done,
    Unknown(String),
}

impl Hunyuan3DJobStatus {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "WAIT" => Self::Wait,
            "RUN" => Self::Run,
            "FAIL" => Self::Fail,
            "DONE" => Self::Done,
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Fail)
    }
}

/// A single generated 3D deliverable file + optional preview image URL from `ResultFile3Ds`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hunyuan3DFile {
    pub file_type: String,
    pub url: String,
    pub preview_image_url: Option<String>,
}

/// Full query/describe result for any asynchronous Hunyuan 3D job.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hunyuan3DJobResult {
    pub job_id: String,
    pub job_kind: Hunyuan3DJobKind,
    pub status: Hunyuan3DJobStatus,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub result_files: Vec<Hunyuan3DFile>,
    /// Credit breakdown returned by `QueryHunyuanTo3DProJob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_credit_details: Option<String>,
    /// Consumed credit count returned by `QueryHunyuanTo3DProJob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_credit_consumed: Option<f64>,
    /// Inline part segmentation metadata returned by `QueryHunyuan3DPartJob` (when ≤ 9MB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_segmentation_info: Option<String>,
    /// Download URL for part segmentation metadata returned by `QueryHunyuan3DPartJob`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_segmentation_info_url: Option<String>,
    pub request_id: String,
}

pub(crate) fn strip_data_uri_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with("data:")
        && let Some((meta, rest)) = trimmed.split_once(',')
        && meta.to_ascii_lowercase().contains(";base64")
    {
        return rest.trim();
    }
    trimmed
}
