//! WebRecon Core - Web Reconnaissance Library
//!
//! This crate provides comprehensive web reconnaissance capabilities including:
//! - DNS enumeration
//! - HTTP analysis
//! - Port scanning
//! - SSL/TLS certificate analysis
//! - Subdomain discovery
//! - Technology detection

mod models;
mod recon;

pub use models::*;
pub use recon::*;

// Include UniFFI scaffolding generated from macros
uniffi::include_scaffolding!("webrecon_core");

#[no_mangle]
pub unsafe extern "C" fn JNI_OnLoad(
    _vm: jni::JavaVM,
    _reserved: *mut std::os::raw::c_void,
) -> jni::sys::jint {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log::LevelFilter::Debug)
            .with_tag("WebReconCore")
    );
    log::info!("WebRecon Core loaded");
    jni::sys::JNI_VERSION_1_6
}