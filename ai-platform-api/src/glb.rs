//! Provider-agnostic glTF 2.0 binary (`.glb`) white-mesh extraction.
//!
//! Converts a textured `.glb` model (such as one produced by Tencent Hunyuan 3D)
//! into a standalone, lightweight untextured white-mesh `.glb` by stripping
//! embedded images, textures, samplers, material texture bindings, and optional
//! vertex colors while preserving 100% of the mesh geometry, topology, normals,
//! UV coordinates, skinning, morph targets, and geometry extensions (including
//! `KHR_draco_mesh_compression` and `EXT_meshopt_compression`).
//!
//! All geometry remains untouched from the upstream 3D generator — this module
//! performs pure container-level stripping and binary buffer compaction with
//! zero external 3D API calls.

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value, json};

use crate::error::AiPlatformError;

const GLB_MAGIC: &[u8; 4] = b"glTF";
const GLB_VERSION_2: u32 = 2;
const GLB_HEADER_BYTES: usize = 12;
const GLB_CHUNK_HEADER_BYTES: usize = 8;
const CHUNK_TYPE_JSON: u32 = 0x4E4F_534A; // "JSON"
const CHUNK_TYPE_BIN: u32 = 0x004E_4942; // "BIN\0"

/// Options controlling white-mesh derivation from a glTF 2.0 `.glb` binary.
#[derive(Clone, Debug, PartialEq)]
pub struct WhiteMeshOptions {
    /// Neutral PBR `baseColorFactor` RGBA applied to all materials.
    /// Defaults to studio matte light gray-white `[0.92, 0.92, 0.92, 1.0]`.
    pub base_color_factor: [f64; 4],
    /// PBR `metallicFactor` (`0.0..=1.0`). Defaults to `0.0`.
    pub metallic_factor: f64,
    /// PBR `roughnessFactor` (`0.0..=1.0`). Defaults to `0.78`.
    pub roughness_factor: f64,
    /// Whether generated white materials render both sides of each face. Defaults to `true`.
    pub double_sided: bool,
    /// Remove vertex color attributes (`COLOR_0`, `COLOR_1`, ...) so vertex-colored
    /// meshes also render as a clean white mesh. Defaults to `true`.
    pub strip_vertex_colors: bool,
    /// Remove UV texture coordinates (`TEXCOORD_0`, `TEXCOORD_1`, ...).
    /// Defaults to `false` to preserve full UV layout compatibility with the rendered model.
    pub strip_uvs: bool,
}

impl Default for WhiteMeshOptions {
    fn default() -> Self {
        Self {
            base_color_factor: [0.92, 0.92, 0.92, 1.0],
            metallic_factor: 0.0,
            roughness_factor: 0.78,
            double_sided: true,
            strip_vertex_colors: true,
            strip_uvs: false,
        }
    }
}

/// Output and compaction statistics from [`strip_glb_textures_to_white_mesh`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhiteMeshResult {
    /// Spec-compliant glTF 2.0 binary (`.glb`) containing geometry and matte white material only.
    pub bytes: Vec<u8>,
    /// Original input `.glb` size in bytes.
    pub original_bytes: usize,
    /// Compacted white-mesh `.glb` size in bytes.
    pub output_bytes: usize,
    /// Number of `images` entries removed from the glTF manifest.
    pub removed_images: usize,
    /// Number of `textures` entries removed from the glTF manifest.
    pub removed_textures: usize,
    /// Number of unreferenced `bufferViews` (such as embedded PNG/JPEG textures) dropped.
    pub removed_buffer_views: usize,
}

/// Convenience helper using [`WhiteMeshOptions::default`] to derive a white-mesh `.glb`.
pub fn extract_white_mesh_glb(glb_bytes: &[u8]) -> Result<Vec<u8>, AiPlatformError> {
    strip_glb_textures_to_white_mesh(glb_bytes, &WhiteMeshOptions::default()).map(|res| res.bytes)
}

/// Strip embedded images, textures, samplers, and textured materials from a glTF 2.0 `.glb`
/// and compact the binary buffer to produce a standalone white-mesh `.glb`.
pub fn strip_glb_textures_to_white_mesh(
    glb_bytes: &[u8],
    options: &WhiteMeshOptions,
) -> Result<WhiteMeshResult, AiPlatformError> {
    let original_bytes = glb_bytes.len();
    let (json_slice, bin_slice) = parse_glb_chunks(glb_bytes)?;

    let json_trimmed = trim_json_chunk_padding(json_slice);
    let mut root: Map<String, Value> = serde_json::from_slice(json_trimmed).map_err(|err| {
        AiPlatformError::invalid_request(format!("GLB JSON chunk is not a valid glTF object: {err}"))
    })?;

    let removed_images = count_array_field(&root, "images");
    let removed_textures = count_array_field(&root, "textures");

    root.remove("images");
    root.remove("textures");
    root.remove("samplers");

    prune_texture_extensions(&mut root, "extensionsUsed");
    prune_texture_extensions(&mut root, "extensionsRequired");

    replace_materials_with_white(&mut root, options);
    strip_mesh_primitive_attributes(&mut root, options);

    let (new_bin, removed_buffer_views) = compact_binary_buffer(&mut root, bin_slice)?;

    let out_bytes = encode_glb(&Value::Object(root), new_bin.as_deref())?;
    let output_bytes = out_bytes.len();

    Ok(WhiteMeshResult {
        bytes: out_bytes,
        original_bytes,
        output_bytes,
        removed_images,
        removed_textures,
        removed_buffer_views,
    })
}

fn parse_glb_chunks(glb_bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), AiPlatformError> {
    if glb_bytes.len() < GLB_HEADER_BYTES + GLB_CHUNK_HEADER_BYTES {
        return Err(AiPlatformError::invalid_request(
            "GLB payload is too short to contain header and JSON chunk",
        ));
    }
    if &glb_bytes[0..4] != GLB_MAGIC {
        return Err(AiPlatformError::invalid_request(
            "invalid GLB magic header (expected 'glTF')",
        ));
    }

    let version = read_u32_le(glb_bytes, 4)?;
    if version != GLB_VERSION_2 {
        return Err(AiPlatformError::invalid_request(format!(
            "unsupported GLB version {version} (only glTF 2.0 is supported)"
        )));
    }

    let declared_len = read_u32_le(glb_bytes, 8)? as usize;
    if declared_len < GLB_HEADER_BYTES + GLB_CHUNK_HEADER_BYTES || declared_len > glb_bytes.len() {
        return Err(AiPlatformError::invalid_request(format!(
            "invalid GLB declared length {declared_len} for input size {}",
            glb_bytes.len()
        )));
    }

    let json_len = read_u32_le(glb_bytes, 12)? as usize;
    let json_type = read_u32_le(glb_bytes, 16)?;
    if json_type != CHUNK_TYPE_JSON {
        return Err(AiPlatformError::invalid_request(format!(
            "first GLB chunk must be JSON (0x{CHUNK_TYPE_JSON:08X}), found 0x{json_type:08X}"
        )));
    }
    let json_start = GLB_HEADER_BYTES + GLB_CHUNK_HEADER_BYTES;
    let json_end = json_start.checked_add(json_len).ok_or_else(|| {
        AiPlatformError::invalid_request("GLB JSON chunk length overflow")
    })?;
    if json_end > declared_len {
        return Err(AiPlatformError::invalid_request(
            "GLB JSON chunk extends beyond declared GLB length",
        ));
    }
    let json_slice = &glb_bytes[json_start..json_end];

    let mut cursor = json_end;
    let mut bin_slice: Option<&[u8]> = None;
    while cursor < declared_len {
        let header_end = cursor.checked_add(GLB_CHUNK_HEADER_BYTES).ok_or_else(|| {
            AiPlatformError::invalid_request("GLB chunk offset overflow")
        })?;
        if header_end > declared_len {
            return Err(AiPlatformError::invalid_request(
                "truncated GLB chunk header",
            ));
        }
        let chunk_len = read_u32_le(glb_bytes, cursor)? as usize;
        let chunk_type = read_u32_le(glb_bytes, cursor + 4)?;
        let chunk_end = header_end.checked_add(chunk_len).ok_or_else(|| {
            AiPlatformError::invalid_request("GLB chunk length overflow")
        })?;
        if chunk_end > declared_len {
            return Err(AiPlatformError::invalid_request(
                "GLB chunk extends beyond declared GLB length",
            ));
        }
        if chunk_type == CHUNK_TYPE_BIN && bin_slice.is_none() {
            bin_slice = Some(&glb_bytes[header_end..chunk_end]);
        }
        cursor = chunk_end;
    }

    Ok((json_slice, bin_slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, AiPlatformError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| AiPlatformError::invalid_request("unexpected EOF reading GLB u32"))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| AiPlatformError::invalid_request("failed decoding GLB u32"))?;
    Ok(u32::from_le_bytes(arr))
}

fn trim_json_chunk_padding(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == 0 {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn count_array_field(root: &Map<String, Value>, key: &str) -> usize {
    root.get(key)
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn is_texture_or_material_extension(ext: &str) -> bool {
    ext.starts_with("KHR_texture_")
        || ext.starts_with("EXT_texture_")
        || ext.starts_with("MSFT_texture_")
        || ext.starts_with("KHR_materials_")
}

fn prune_texture_extensions(root: &mut Map<String, Value>, key: &str) {
    let Some(Value::Array(items)) = root.get_mut(key) else {
        return;
    };
    items.retain(|item| {
        item.as_str()
            .is_none_or(|ext| !is_texture_or_material_extension(ext))
    });
    if items.is_empty() {
        root.remove(key);
    }
}

fn build_white_material(name: Option<&str>, options: &WhiteMeshOptions) -> Value {
    let mut mat = Map::new();
    if let Some(n) = name.map(str::trim).filter(|s| !s.is_empty()) {
        mat.insert("name".to_string(), Value::String(n.to_string()));
    }
    mat.insert("doubleSided".to_string(), Value::Bool(options.double_sided));
    mat.insert(
        "pbrMetallicRoughness".to_string(),
        json!({
            "baseColorFactor": options.base_color_factor,
            "metallicFactor": options.metallic_factor,
            "roughnessFactor": options.roughness_factor,
        }),
    );
    Value::Object(mat)
}

fn replace_materials_with_white(root: &mut Map<String, Value>, options: &WhiteMeshOptions) {
    let existing_names: Vec<Option<String>> = root
        .get("materials")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|m| m.get("name").and_then(Value::as_str).map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    if existing_names.is_empty() {
        let default_mat = build_white_material(Some("white_mesh"), options);
        root.insert("materials".to_string(), Value::Array(vec![default_mat]));
        if let Some(Value::Array(meshes)) = root.get_mut("meshes") {
            for mesh in meshes {
                if let Some(Value::Array(primitives)) = mesh.get_mut("primitives") {
                    for prim in primitives {
                        if let Some(prim_obj) = prim.as_object_mut()
                            && !prim_obj.contains_key("material")
                        {
                            prim_obj.insert("material".to_string(), json!(0));
                        }
                    }
                }
            }
        }
    } else {
        let replaced = existing_names
            .iter()
            .map(|name| build_white_material(name.as_deref(), options))
            .collect();
        root.insert("materials".to_string(), Value::Array(replaced));
    }
}

fn strip_mesh_primitive_attributes(root: &mut Map<String, Value>, options: &WhiteMeshOptions) {
    if !options.strip_vertex_colors && !options.strip_uvs {
        return;
    }
    let Some(Value::Array(meshes)) = root.get_mut("meshes") else {
        return;
    };
    for mesh in meshes {
        let Some(Value::Array(primitives)) = mesh.get_mut("primitives") else {
            continue;
        };
        for prim in primitives {
            if let Some(attrs) = prim.get_mut("attributes").and_then(Value::as_object_mut) {
                attrs.retain(|k, _| should_keep_attribute(k, options));
            }
            if let Some(targets) = prim.get_mut("targets").and_then(Value::as_array_mut) {
                for target in targets {
                    if let Some(target_obj) = target.as_object_mut() {
                        target_obj.retain(|k, _| should_keep_attribute(k, options));
                    }
                }
            }
        }
    }
}

fn should_keep_attribute(attr_name: &str, options: &WhiteMeshOptions) -> bool {
    if options.strip_vertex_colors && attr_name.starts_with("COLOR_") {
        return false;
    }
    if options.strip_uvs && attr_name.starts_with("TEXCOORD_") {
        return false;
    }
    true
}

fn collect_referenced_buffer_views(value: &Value, out: &mut BTreeSet<usize>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "bufferView" {
                    if let Some(idx) = v.as_u64().and_then(|n| usize::try_from(n).ok()) {
                        out.insert(idx);
                    }
                } else {
                    collect_referenced_buffer_views(v, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_referenced_buffer_views(item, out);
            }
        }
        _ => {}
    }
}

fn remap_buffer_view_indices(value: &mut Value, remap: &HashMap<usize, usize>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if k == "bufferView" {
                    if let Some(old_idx) = v.as_u64().and_then(|n| usize::try_from(n).ok())
                        && let Some(&new_idx) = remap.get(&old_idx)
                    {
                        *v = json!(new_idx);
                    }
                } else {
                    remap_buffer_view_indices(v, remap);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                remap_buffer_view_indices(item, remap);
            }
        }
        _ => {}
    }
}

fn compact_binary_buffer(
    root: &mut Map<String, Value>,
    bin_slice: Option<&[u8]>,
) -> Result<(Option<Vec<u8>>, usize), AiPlatformError> {
    let Some(old_buffer_views) = root
        .get("bufferViews")
        .and_then(Value::as_array)
        .cloned()
    else {
        return Ok((bin_slice.map(|b| b.to_vec()), 0));
    };

    let Some(bin_bytes) = bin_slice else {
        return Ok((None, 0));
    };

    // Collect every bufferView index still referenced anywhere outside "bufferViews".
    let mut referenced = BTreeSet::new();
    for (k, v) in root.iter() {
        if k != "bufferViews" {
            collect_referenced_buffer_views(v, &mut referenced);
        }
    }

    let original_bv_count = old_buffer_views.len();
    let mut new_bin: Vec<u8> = Vec::with_capacity(bin_bytes.len().min(4 * 1024 * 1024));
    let mut new_buffer_views: Vec<Value> = Vec::with_capacity(referenced.len());
    let mut remap: HashMap<usize, usize> = HashMap::with_capacity(referenced.len());

    for old_idx in referenced {
        let Some(mut bv_val) = old_buffer_views.get(old_idx).cloned() else {
            return Err(AiPlatformError::invalid_request(format!(
                "GLB references out-of-range bufferView index {old_idx} (total {original_bv_count})"
            )));
        };

        let Some(bv_obj) = bv_val.as_object_mut() else {
            return Err(AiPlatformError::invalid_request(format!(
                "GLB bufferView[{old_idx}] is not a JSON object"
            )));
        };

        // Handle standard embedded GLB buffer 0 as well as EXT_meshopt_compression on buffer 0.
        let uses_meshopt_ext = bv_obj
            .get("extensions")
            .and_then(|e| e.get("EXT_meshopt_compression"))
            .is_some();

        if uses_meshopt_ext {
            if let Some(ext_obj) = bv_obj
                .get_mut("extensions")
                .and_then(Value::as_object_mut)
                .and_then(|e| e.get_mut("EXT_meshopt_compression"))
                .and_then(Value::as_object_mut)
            {
                let ext_buffer = ext_obj.get("buffer").and_then(Value::as_u64).unwrap_or(0);
                if ext_buffer == 0 {
                    let byte_offset = ext_obj
                        .get("byteOffset")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let byte_length = ext_obj
                        .get("byteLength")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| {
                            AiPlatformError::invalid_request(format!(
                                "GLB bufferView[{old_idx}] EXT_meshopt_compression missing byteLength"
                            ))
                        })? as usize;
                    let slice = slice_bin_checked(bin_bytes, byte_offset, byte_length, old_idx)?;
                    pad_to_4_bytes(&mut new_bin, 0);
                    let new_offset = new_bin.len();
                    new_bin.extend_from_slice(slice);
                    ext_obj.insert("byteOffset".to_string(), json!(new_offset));
                }
            }
        } else {
            let buffer_index = bv_obj.get("buffer").and_then(Value::as_u64).unwrap_or(0);
            if buffer_index == 0 {
                let byte_offset = bv_obj
                    .get("byteOffset")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as usize;
                let byte_length = bv_obj
                    .get("byteLength")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| {
                        AiPlatformError::invalid_request(format!(
                            "GLB bufferView[{old_idx}] missing byteLength"
                        ))
                    })? as usize;
                let slice = slice_bin_checked(bin_bytes, byte_offset, byte_length, old_idx)?;
                pad_to_4_bytes(&mut new_bin, 0);
                let new_offset = new_bin.len();
                new_bin.extend_from_slice(slice);
                bv_obj.insert("byteOffset".to_string(), json!(new_offset));
            }
        }

        let new_idx = new_buffer_views.len();
        remap.insert(old_idx, new_idx);
        new_buffer_views.push(bv_val);
    }

    pad_to_4_bytes(&mut new_bin, 0);
    let removed_buffer_views = original_bv_count.saturating_sub(new_buffer_views.len());

    // Rewrite every "bufferView" index reference outside "bufferViews".
    for (k, v) in root.iter_mut() {
        if k != "bufferViews" {
            remap_buffer_view_indices(v, &remap);
        }
    }

    if new_buffer_views.is_empty() {
        root.remove("bufferViews");
    } else {
        root.insert("bufferViews".to_string(), Value::Array(new_buffer_views));
    }

    if let Some(Value::Array(buffers)) = root.get_mut("buffers")
        && let Some(first_buf) = buffers.first_mut().and_then(Value::as_object_mut)
        && first_buf.get("uri").is_none()
    {
        first_buf.insert("byteLength".to_string(), json!(new_bin.len()));
    }

    if new_bin.is_empty() {
        Ok((None, removed_buffer_views))
    } else {
        Ok((Some(new_bin), removed_buffer_views))
    }
}

fn slice_bin_checked(
    bin_bytes: &[u8],
    byte_offset: usize,
    byte_length: usize,
    bv_index: usize,
) -> Result<&[u8], AiPlatformError> {
    let end = byte_offset.checked_add(byte_length).ok_or_else(|| {
        AiPlatformError::invalid_request(format!(
            "GLB bufferView[{bv_index}] byte range overflow"
        ))
    })?;
    bin_bytes.get(byte_offset..end).ok_or_else(|| {
        AiPlatformError::invalid_request(format!(
            "GLB bufferView[{bv_index}] range {byte_offset}..{end} exceeds BIN chunk size {}",
            bin_bytes.len()
        ))
    })
}

fn pad_to_4_bytes(buf: &mut Vec<u8>, pad_byte: u8) {
    let rem = buf.len() % 4;
    if rem != 0 {
        buf.resize(buf.len() + (4 - rem), pad_byte);
    }
}

fn encode_glb(json_root: &Value, bin_bytes: Option<&[u8]>) -> Result<Vec<u8>, AiPlatformError> {
    let mut json_buf = serde_json::to_vec(json_root).map_err(|err| {
        AiPlatformError::invalid_request(format!("failed serializing white-mesh glTF JSON: {err}"))
    })?;
    pad_to_4_bytes(&mut json_buf, b' ');

    let bin_padded_len = bin_bytes.map_or(0, |b| {
        let rem = b.len() % 4;
        if rem == 0 { b.len() } else { b.len() + (4 - rem) }
    });

    let total_len = GLB_HEADER_BYTES
        .checked_add(GLB_CHUNK_HEADER_BYTES)
        .and_then(|n| n.checked_add(json_buf.len()))
        .and_then(|n| {
            if bin_padded_len > 0 {
                n.checked_add(GLB_CHUNK_HEADER_BYTES)
                    .and_then(|m| m.checked_add(bin_padded_len))
            } else {
                Some(n)
            }
        })
        .ok_or_else(|| AiPlatformError::invalid_request("output GLB size overflow"))?;

    let total_len_u32 = u32::try_from(total_len).map_err(|_| {
        AiPlatformError::invalid_request("output GLB exceeds 4 GiB glTF binary container limit")
    })?;
    let json_len_u32 = u32::try_from(json_buf.len()).map_err(|_| {
        AiPlatformError::invalid_request("output GLB JSON chunk exceeds u32 limit")
    })?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(GLB_MAGIC);
    out.extend_from_slice(&GLB_VERSION_2.to_le_bytes());
    out.extend_from_slice(&total_len_u32.to_le_bytes());

    out.extend_from_slice(&json_len_u32.to_le_bytes());
    out.extend_from_slice(&CHUNK_TYPE_JSON.to_le_bytes());
    out.extend_from_slice(&json_buf);

    if let Some(bin) = bin_bytes
        && !bin.is_empty()
    {
        let bin_len_u32 = u32::try_from(bin_padded_len).map_err(|_| {
            AiPlatformError::invalid_request("output GLB BIN chunk exceeds u32 limit")
        })?;
        out.extend_from_slice(&bin_len_u32.to_le_bytes());
        out.extend_from_slice(&CHUNK_TYPE_BIN.to_le_bytes());
        out.extend_from_slice(bin);
        pad_to_4_bytes(&mut out, 0);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_textured_glb() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        // Minimal triangle geometry:
        // BV 0: 3 vertex positions (3 * 3 * f32 = 36 bytes)
        let mut pos_bytes = Vec::new();
        for f in [0.0f32, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
            pos_bytes.extend_from_slice(&f.to_le_bytes());
        }
        // BV 1: fake embedded 4 KiB PNG texture (must be completely stripped!)
        let mut img_bytes = vec![0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        img_bytes.resize(4096, 0xAB);
        // BV 2: UV coords (3 * 2 * f32 = 24 bytes, preserved by default!)
        let mut uv_bytes = Vec::new();
        for f in [0.0f32, 0.0, 1.0, 0.0, 0.0, 1.0] {
            uv_bytes.extend_from_slice(&f.to_le_bytes());
        }
        // BV 3: triangle indices (3 * u16 = 6 bytes -> padded to 8)
        let mut idx_bytes = Vec::new();
        for i in [0u16, 1, 2] {
            idx_bytes.extend_from_slice(&i.to_le_bytes());
        }

        let mut bin = Vec::new();
        let pos_off = bin.len();
        bin.extend_from_slice(&pos_bytes);
        pad_to_4_bytes(&mut bin, 0);

        let img_off = bin.len();
        bin.extend_from_slice(&img_bytes);
        pad_to_4_bytes(&mut bin, 0);

        let uv_off = bin.len();
        bin.extend_from_slice(&uv_bytes);
        pad_to_4_bytes(&mut bin, 0);

        let idx_off = bin.len();
        bin.extend_from_slice(&idx_bytes);
        pad_to_4_bytes(&mut bin, 0);

        let manifest = json!({
            "asset": { "version": "2.0", "generator": "hunyuan-3d-test" },
            "extensionsUsed": ["KHR_texture_transform", "KHR_materials_specular", "KHR_draco_mesh_compression"],
            "extensionsRequired": ["KHR_texture_basisu"],
            "scene": 0,
            "scenes": [{ "nodes": [0] }],
            "nodes": [{ "mesh": 0 }],
            "meshes": [{
                "name": "fox",
                "primitives": [{
                    "attributes": {
                        "POSITION": 0,
                        "TEXCOORD_0": 1,
                        "COLOR_0": 0
                    },
                    "indices": 2,
                    "material": 0
                }]
            }],
            "materials": [{
                "name": "fox_painted",
                "pbrMetallicRoughness": {
                    "baseColorTexture": { "index": 0 },
                    "metallicRoughnessTexture": { "index": 0 }
                },
                "normalTexture": { "index": 0 },
                "extensions": { "KHR_materials_specular": {} }
            }],
            "textures": [{ "sampler": 0, "source": 0 }],
            "samplers": [{ "magFilter": 9729, "minFilter": 9987 }],
            "images": [{ "bufferView": 1, "mimeType": "image/png" }],
            "accessors": [
                { "bufferView": 0, "componentType": 5126, "count": 3, "type": "VEC3" },
                { "bufferView": 2, "componentType": 5126, "count": 3, "type": "VEC2" },
                { "bufferView": 3, "componentType": 5123, "count": 3, "type": "SCALAR" }
            ],
            "bufferViews": [
                { "buffer": 0, "byteOffset": pos_off, "byteLength": pos_bytes.len(), "target": 34962 },
                { "buffer": 0, "byteOffset": img_off, "byteLength": img_bytes.len() },
                { "buffer": 0, "byteOffset": uv_off, "byteLength": uv_bytes.len(), "target": 34962 },
                { "buffer": 0, "byteOffset": idx_off, "byteLength": idx_bytes.len(), "target": 34963 }
            ],
            "buffers": [{ "byteLength": bin.len() }]
        });

        let glb = encode_glb(&manifest, Some(&bin)).expect("sample glb encodes");
        (glb, pos_bytes, uv_bytes, idx_bytes)
    }

    #[test]
    fn strip_glb_removes_textures_compacts_bin_and_preserves_geometry_bit_for_bit() {
        let (glb, pos_bytes, uv_bytes, idx_bytes) = build_sample_textured_glb();
        let res = strip_glb_textures_to_white_mesh(&glb, &WhiteMeshOptions::default())
            .expect("white mesh extraction should succeed");

        assert_eq!(res.removed_images, 1);
        assert_eq!(res.removed_textures, 1);
        assert_eq!(res.removed_buffer_views, 1);
        assert!(
            res.output_bytes + 3500 < res.original_bytes,
            "4 KiB embedded PNG texture must be stripped (orig={}, out={})",
            res.original_bytes,
            res.output_bytes
        );

        let (out_json_raw, out_bin_opt) =
            parse_glb_chunks(&res.bytes).expect("output white-mesh GLB must parse cleanly");
        let out_json: Value = serde_json::from_slice(trim_json_chunk_padding(out_json_raw))
            .expect("output JSON chunk valid");
        let out_bin = out_bin_opt.expect("output BIN chunk present");

        // No images / textures / samplers left.
        assert!(out_json.get("images").is_none());
        assert!(out_json.get("textures").is_none());
        assert!(out_json.get("samplers").is_none());

        // Texture/material extensions stripped; geometry extension preserved.
        assert_eq!(
            out_json["extensionsUsed"],
            json!(["KHR_draco_mesh_compression"])
        );
        assert!(out_json.get("extensionsRequired").is_none());

        // Material replaced with neutral matte white preserving name.
        assert_eq!(out_json["materials"][0]["name"], "fox_painted");
        assert_eq!(out_json["materials"][0]["doubleSided"], true);
        assert_eq!(
            out_json["materials"][0]["pbrMetallicRoughness"]["baseColorFactor"],
            json!([0.92, 0.92, 0.92, 1.0])
        );
        assert!(
            out_json["materials"][0]["pbrMetallicRoughness"]
                .get("baseColorTexture")
                .is_none()
        );

        // COLOR_0 stripped, POSITION + TEXCOORD_0 preserved.
        let attrs = out_json["meshes"][0]["primitives"][0]["attributes"]
            .as_object()
            .expect("attributes object");
        assert!(attrs.contains_key("POSITION"));
        assert!(attrs.contains_key("TEXCOORD_0"));
        assert!(!attrs.contains_key("COLOR_0"));

        // Verify remapped bufferViews still point to bit-for-bit identical geometry!
        let bvs = out_json["bufferViews"].as_array().expect("bufferViews");
        assert_eq!(bvs.len(), 3);
        let accessors = out_json["accessors"].as_array().expect("accessors");
        let pos_bv = &bvs[accessors[0]["bufferView"].as_u64().unwrap() as usize];
        let uv_bv = &bvs[accessors[1]["bufferView"].as_u64().unwrap() as usize];
        let idx_bv = &bvs[accessors[2]["bufferView"].as_u64().unwrap() as usize];

        let read_bv = |bv: &Value| {
            let off = bv["byteOffset"].as_u64().unwrap() as usize;
            let len = bv["byteLength"].as_u64().unwrap() as usize;
            &out_bin[off..off + len]
        };
        assert_eq!(read_bv(pos_bv), pos_bytes.as_slice());
        assert_eq!(read_bv(uv_bv), uv_bytes.as_slice());
        assert_eq!(read_bv(idx_bv), idx_bytes.as_slice());
        assert_eq!(out_json["buffers"][0]["byteLength"].as_u64().unwrap() as usize, out_bin.len());
    }

    #[test]
    fn strip_glb_preserves_draco_buffer_view_and_creates_default_material_when_absent() {
        let draco_payload = vec![0x44u8, 0x52, 0x41, 0x43, 0x4F, 1, 2, 3];
        let img_payload = vec![0xFFu8; 2048];
        let mut bin = Vec::new();
        bin.extend_from_slice(&img_payload);
        let draco_off = bin.len();
        bin.extend_from_slice(&draco_payload);
        pad_to_4_bytes(&mut bin, 0);

        let manifest = json!({
            "asset": { "version": "2.0" },
            "extensionsUsed": ["KHR_draco_mesh_compression"],
            "extensionsRequired": ["KHR_draco_mesh_compression"],
            "meshes": [{
                "primitives": [{
                    "attributes": { "POSITION": 0 },
                    "extensions": {
                        "KHR_draco_mesh_compression": {
                            "bufferView": 1,
                            "attributes": { "POSITION": 0 }
                        }
                    }
                }]
            }],
            "images": [{ "bufferView": 0, "mimeType": "image/jpeg" }],
            "accessors": [{ "componentType": 5126, "count": 3, "type": "VEC3" }],
            "bufferViews": [
                { "buffer": 0, "byteOffset": 0, "byteLength": img_payload.len() },
                { "buffer": 0, "byteOffset": draco_off, "byteLength": draco_payload.len() }
            ],
            "buffers": [{ "byteLength": bin.len() }]
        });
        let glb = encode_glb(&manifest, Some(&bin)).unwrap();
        let res = strip_glb_textures_to_white_mesh(&glb, &WhiteMeshOptions::default()).unwrap();
        let (out_json_raw, out_bin_opt) = parse_glb_chunks(&res.bytes).unwrap();
        let out_json: Value = serde_json::from_slice(trim_json_chunk_padding(out_json_raw)).unwrap();
        let out_bin = out_bin_opt.unwrap();

        assert_eq!(res.removed_buffer_views, 1);
        assert_eq!(
            out_json["meshes"][0]["primitives"][0]["extensions"]["KHR_draco_mesh_compression"]["bufferView"],
            json!(0)
        );
        assert_eq!(out_json["meshes"][0]["primitives"][0]["material"], json!(0));
        assert_eq!(out_json["materials"][0]["name"], "white_mesh");
        assert_eq!(&out_bin[..draco_payload.len()], draco_payload.as_slice());
    }

    #[test]
    fn strip_glb_rejects_invalid_magic_or_truncated_input() {
        assert!(extract_white_mesh_glb(b"not a glb").is_err());
        assert!(extract_white_mesh_glb(b"glTF\x02\x00\x00\x00\xFF\x00\x00\x00").is_err());
    }
}
