//! Unified stateless AI platform API clients for Warpin applications.
//!
//! All credentials are injected by the caller at runtime; this crate never reads
//! secrets from environment variables and never logs plaintext credentials or
//! signed download query strings.

pub mod auth;
#[cfg(feature = "bailian")]
pub mod bailian_image;
pub mod error;
pub mod glb;
#[cfg(feature = "openai-compat")]
pub mod openai_compatible;
pub mod probe;
#[cfg(feature = "tencent-ai3d")]
pub mod tencent_hunyuan_3d;
pub mod transport;

pub use auth::{ProviderAuth, SecretString, TencentTc3Credentials};
pub use error::{AiPlatformError, FailureKind};
pub use glb::{WhiteMeshOptions, WhiteMeshResult, extract_white_mesh_glb, strip_glb_textures_to_white_mesh};
pub use transport::{DownloadedAsset, TlsOptions};
