//! Versioned caller-buffer C ABI. See include/clyntis.h for the host contract.
mod host;
mod logs;
use anyhow::{Context, Result, ensure};
use host::{Handle, HostHooks, MetaHooksV1};
use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::mpsc;
#[cfg(test)]
mod tests;
pub use host::MetaHooksV1 as MetaPlatformV1;

pub const OK: i32 = 0;
pub const ERROR: i32 = 1;
pub const WOULD_BLOCK: i32 = 2;
pub const BUFFER_TOO_SMALL: i32 = 3;
const LIMIT: usize = 16 * 1024 * 1024;
const CONFIG_LIMIT: usize = 24 * 1024 * 1024;
const SNAPSHOT_CACHE_LIMIT: usize = 1024 * 1024;
const REQUEST_CACHE_LIMIT: usize = 4 * 1024 * 1024;
struct PendingOutput {
    key: (u8, u64, u64, u64),
    bytes: Vec<u8>,
}
thread_local! {
    static ERROR_TEXT: RefCell<String> = const { RefCell::new(String::new()) };
    static PENDING_OUTPUT: RefCell<Option<PendingOutput>> = const { RefCell::new(None) };
    static CURRENT_PENDING: RefCell<Option<PendingOutput>> = const { RefCell::new(None) };
}
static HANDLES: OnceLock<Mutex<std::collections::HashMap<u64, Arc<Handle>>>> = OnceLock::new();
static NEXT: AtomicU64 = AtomicU64::new(1);
fn handles() -> &'static Mutex<std::collections::HashMap<u64, Arc<Handle>>> {
    HANDLES.get_or_init(Mutex::default)
}
fn handle(id: u64) -> Result<Arc<Handle>> {
    handles()
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .context("invalid or destroyed core handle")
}
fn boundary(operation: impl FnOnce() -> Result<i32>) -> i32 {
    struct PendingGuard;
    impl Drop for PendingGuard {
        fn drop(&mut self) {
            CURRENT_PENDING.with(|slot| *slot.borrow_mut() = None);
        }
    }
    PENDING_OUTPUT.with(|pending| {
        let taken = pending.borrow_mut().take();
        CURRENT_PENDING.with(|current| *current.borrow_mut() = taken);
    });
    let _guard = PendingGuard;
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => {
            PENDING_OUTPUT.with(|slot| *slot.borrow_mut() = None);
            ERROR_TEXT.with(|text| *text.borrow_mut() = format!("{error:#}"));
            ERROR
        }
        Err(_) => {
            PENDING_OUTPUT.with(|slot| *slot.borrow_mut() = None);
            ERROR_TEXT.with(|text| *text.borrow_mut() = "panic contained at C ABI boundary".into());
            ERROR
        }
    }
}
/// Lightweight C ABI boundary for high-frequency packet I/O.
/// Avoids touching `PENDING_OUTPUT` / `CURRENT_PENDING` thread-locals on every
/// packet while still containing panics and recording thread-local error text.
fn packet_boundary(operation: impl FnOnce() -> Result<i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => {
            ERROR_TEXT.with(|text| *text.borrow_mut() = format!("{error:#}"));
            ERROR
        }
        Err(_) => {
            ERROR_TEXT.with(|text| *text.borrow_mut() = "panic contained at C ABI boundary".into());
            ERROR
        }
    }
}
unsafe fn input<'a>(data: *const u8, len: usize) -> Result<&'a [u8]> {
    unsafe { input_with_limit(data, len, LIMIT) }
}
unsafe fn input_with_limit<'a>(data: *const u8, len: usize, limit: usize) -> Result<&'a [u8]> {
    ensure!(
        len <= limit && (len == 0 || !data.is_null()),
        "invalid input buffer"
    );
    if len == 0 {
        Ok(&[])
    } else {
        Ok(unsafe { std::slice::from_raw_parts(data, len) })
    }
}
unsafe fn output(
    bytes: &[u8],
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> Result<i32> {
    ensure!(!length.is_null(), "output length is required");
    unsafe {
        *length = bytes.len();
    }
    if capacity < bytes.len() {
        return Ok(BUFFER_TOO_SMALL);
    }
    ensure!(
        bytes.is_empty() || !buffer.is_null(),
        "invalid output buffer"
    );
    if !bytes.is_empty() {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len());
        }
    }
    Ok(OK)
}
unsafe fn cached_output(
    key: (u8, u64, u64, u64),
    cache_limit: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
    produce: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<i32> {
    ensure!(!length.is_null(), "output length is required");
    let cached = CURRENT_PENDING.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|p| p.key == key && capacity >= p.bytes.len())
        {
            slot.take().map(|p| p.bytes)
        } else {
            *slot = None;
            None
        }
    });
    let bytes = match cached {
        Some(bytes) => bytes,
        None => produce()?,
    };
    if capacity < bytes.len() {
        let len = bytes.len();
        if len <= cache_limit {
            PENDING_OUTPUT.with(|slot| {
                *slot.borrow_mut() = Some(PendingOutput { key, bytes });
            });
        }
        unsafe {
            *length = len;
        }
        return Ok(BUFFER_TOO_SMALL);
    }
    unsafe { output(&bytes, buffer, capacity, length) }
}
fn bytes_hash(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_abi_version_v1() -> u32 {
    1
}

/// Decrypt (authenticated v2 or legacy AES-CFB, both Base64) and validate a configuration.
///
/// # Safety
/// Input buffers must be readable for their lengths. Output buffer and length
/// must be writable, nonoverlapping, and must not overlap either input.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_decrypt_config_v1(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    unsafe {
        meta_decrypt_config_v2(
            data,
            len,
            password,
            password_len,
            std::ptr::null(),
            0,
            buffer,
            capacity,
            length,
        )
    }
}

/// # Safety
/// Same as v1; the additional optional input contains global network YAML.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_decrypt_config_v2(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    network_yaml: *const u8,
    network_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        ensure!(!length.is_null(), "output length is required");
        unsafe { *length = 0 };
        ensure!(capacity == 0 || !buffer.is_null(), "invalid output buffer");
        let ciphertext = unsafe { input_with_limit(data, len, 24 * 1024 * 1024)? };
        let password = std::str::from_utf8(unsafe { input(password, password_len)? })?;
        // Remote text files may have a final newline or wrapped Base64 lines.
        let ciphertext: Vec<u8> = ciphertext
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect();
        let plaintext = clyntis_config::crypto::decrypt(&ciphertext, password).map_err(|_| {
            anyhow::anyhow!("cannot decrypt configuration: check password and format")
        })?;
        ensure!(
            !plaintext.is_empty() && plaintext.len() <= LIMIT,
            "decrypted configuration is empty or exceeds 16 MiB"
        );
        // The legacy format has no authentication tag. Never expose unvalidated plaintext.
        let networks = clyntis_config::custom::network_names(std::str::from_utf8(unsafe {
            input(network_yaml, network_len)?
        })?)?;
        clyntis_config::Config::parse_with_external_networks(&plaintext, |n| networks.contains(n))
            .map_err(|_| {
                anyhow::anyhow!("cannot decrypt configuration: check password and format")
            })?;
        unsafe { output(&plaintext, buffer, capacity, length) }
    })
}

/// # Safety
/// Same pointer contract as `meta_decrypt_config_v1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_encrypt_config_v1(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    unsafe {
        meta_encrypt_config_v2(
            data,
            len,
            password,
            password_len,
            std::ptr::null(),
            0,
            buffer,
            capacity,
            length,
        )
    }
}

/// # Safety
/// Same as v1; the additional optional input contains global network YAML.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_encrypt_config_v2(
    data: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    network_yaml: *const u8,
    network_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        ensure!(!length.is_null(), "output length is required");
        unsafe { *length = 0 };
        ensure!(capacity == 0 || !buffer.is_null(), "invalid output buffer");
        let plaintext = unsafe { input_with_limit(data, len, LIMIT)? };
        let password = std::str::from_utf8(unsafe { input(password, password_len)? })?;
        ensure!(!password.is_empty(), "password is required");
        // Refuse to produce an export that could never be imported again.
        let networks = clyntis_config::custom::network_names(std::str::from_utf8(unsafe {
            input(network_yaml, network_len)?
        })?)?;
        clyntis_config::Config::parse_with_external_networks(plaintext, |n| networks.contains(n))?;
        let encoded = clyntis_config::crypto::encrypt(plaintext, password)?;
        unsafe { output(encoded.as_bytes(), buffer, capacity, length) }
    })
}

/// # Safety
/// Inputs and the hooks size field must be readable and aligned. If the size is
/// supported, hooks must point to a complete valid MetaHooksV1. Callback context
/// must stay live until stop/destroy returns. The handle output is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_create_v1(
    data: *const u8,
    len: usize,
    hooks: *const MetaHooksV1,
    out: *mut u64,
) -> i32 {
    unsafe { create(data, len, hooks, out, None) }
}

/// Create a host-owned packet tunnel without opening desktop proxy listeners.
///
/// # Safety
/// The same requirements as meta_create_v1 apply. directory must contain a
/// readable UTF-8 absolute path to an existing host-owned resource directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_create_packet_tunnel_v1(
    data: *const u8,
    len: usize,
    directory: *const u8,
    directory_len: usize,
    hooks: *const MetaHooksV1,
    out: *mut u64,
) -> i32 {
    // Parse the directory inside the boundary so invalid input remains a C error.
    unsafe { create(data, len, hooks, out, Some((directory, directory_len))) }
}

/// Check the syntax of one custom rule (UTF-8 `TYPE,VALUE,TARGET[,no-resolve]`).
/// MATCH is refused. Whether the target exists is checked when applying.
///
/// # Safety
/// `rule` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_custom_rule_validate_v1(rule: *const u8, len: usize) -> i32 {
    boundary(|| {
        clyntis_config::custom::validate(std::str::from_utf8(unsafe { input(rule, len)? })?)?;
        Ok(OK)
    })
}

/// Write the rule targets offered by `config` as a JSON array of strings:
/// DIRECT, REJECT, then proxy groups and proxies.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_custom_rule_targets_v1(
    config: *const u8,
    len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let targets = clyntis_config::custom::targets(yaml)?;
        unsafe { output(&serde_json::to_vec(&targets)?, buffer, capacity, length) }
    })
}

/// Apply custom rules (a JSON array or an object with `rules` and `networkYaml`) to `config`. Writes
/// JSON `{"yaml": "...", "skipped": [{"rule": "...", "reason": "..."}]}`;
/// rules the profile cannot use are skipped rather than failing it.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_custom_rules_apply_v1(
    config: *const u8,
    len: usize,
    rules: *const u8,
    rules_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml_bytes = unsafe { input(config, len)? };
        let rules_bytes = unsafe { input(rules, rules_len)? };
        let key = (1, bytes_hash(yaml_bytes), bytes_hash(rules_bytes), 0);
        unsafe {
            cached_output(key, CONFIG_LIMIT, buffer, capacity, length, || {
                let yaml = std::str::from_utf8(yaml_bytes)?;
                #[derive(serde::Deserialize)]
                #[serde(untagged, deny_unknown_fields)]
                enum Input {
                    Rules(Vec<String>),
                    WithNetworks {
                        #[serde(default)]
                        rules: Vec<String>,
                        #[serde(default, rename = "networkYaml")]
                        network_yaml: String,
                    },
                }
                let (rules, network_yaml) = match serde_json::from_slice(rules_bytes)? {
                    Input::Rules(rules) => (rules, String::new()),
                    Input::WithNetworks {
                        rules,
                        network_yaml,
                    } => (rules, network_yaml),
                };
                let applied =
                    clyntis_config::custom::apply_with_networks(yaml, &rules, &network_yaml)?;
                let value = serde_json::json!({"yaml": applied.yaml, "skipped": applied.skipped});
                Ok(serde_json::to_vec(&value)?)
            })
        }
    })
}

/// Apply app settings (`overrides`: JSON `{"logLevel","ipv6","sniffing","adblock","tailscale","mitm","rewrite"}`, each
/// optional) over `config`. Writes the resulting YAML; unset values keep the
/// profile's own.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_overrides_apply_v1(
    config: *const u8,
    len: usize,
    overrides: *const u8,
    overrides_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml_bytes = unsafe { input(config, len)? };
        let overrides_bytes = unsafe { input(overrides, overrides_len)? };
        let key = (2, bytes_hash(yaml_bytes), bytes_hash(overrides_bytes), 0);
        unsafe {
            cached_output(key, CONFIG_LIMIT, buffer, capacity, length, || {
                let yaml = std::str::from_utf8(yaml_bytes)?;
                let overrides: clyntis_config::overrides::Overrides =
                    serde_json::from_slice(overrides_bytes)?;
                Ok(overrides.apply(yaml)?.into_bytes())
            })
        }
    })
}

/// Check the YAML syntax of `config` for an editor. Writes JSON `null`, or
/// `{"line","column","message"}` (1-based) for the first error.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_yaml_check_v1(
    config: *const u8,
    len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let error = clyntis_config::syntax::check(yaml);
        unsafe { output(&serde_json::to_vec(&error)?, buffer, capacity, length) }
    })
}

/// Validate a YAML configuration without creating a Tokio runtime or `Core`.
///
/// # Safety
/// `config_ptr` must be readable for `config_len` bytes when `config_len > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_validate_config_v1(config_ptr: *const u8, config_len: usize) -> i32 {
    boundary(|| {
        let bytes = unsafe { input(config_ptr, config_len)? };
        ensure!(!bytes.is_empty(), "configuration is empty");
        clyntis_config::Config::parse(bytes)?;
        Ok(OK)
    })
}

/// Parse one or more node share links (`vless://`, `hysteria2://`, `hy2://`,
/// or Base64) into a minimal auto-routed YAML configuration. Writes JSON
/// `{"yaml","nodes":[{"name","kind","server","port"}],"skipped":[...],"autoRouting"}`.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
unsafe fn optional_utf8<'a>(ptr: *const u8, len: usize) -> Result<Option<&'a str>> {
    if ptr.is_null() || len == 0 {
        return Ok(None);
    }
    Ok(Some(std::str::from_utf8(unsafe { input(ptr, len)? })?))
}

/// Parse node share links (`vless://`, `hysteria2://`, `hy2://`, Base64, or
/// `CLYNTISE` encrypted Base64) into a minimal auto-routed YAML profile.
///
/// # Safety
/// Inputs must be readable (`password` may be null when `password_len == 0`);
/// buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_import_node_links_v1(
    text: *const u8,
    text_len: usize,
    mode: *const u8,
    mode_len: usize,
    password: *const u8,
    password_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let text = std::str::from_utf8(unsafe { input(text, text_len)? })?;
        let mode_str = std::str::from_utf8(unsafe { input(mode, mode_len)? })?;
        let password = unsafe { optional_utf8(password, password_len)? };
        let routing = clyntis_config::AutoRouting::parse(mode_str)?;
        let result = clyntis_config::uri::import_links_with_password(text, routing, password)?;
        unsafe { output(&serde_json::to_vec(&result)?, buffer, capacity, length) }
    })
}

/// Inspect a YAML profile's nodes and whether it uses automatic GeoIP/GeoSite routing.
/// Writes JSON `{"isAuto":bool,"autoRouting":"whitelist"|"blacklist"|null,"nodes":[...]}`.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_profile_nodes_v1(
    config: *const u8,
    len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let info = clyntis_config::uri::inspect_profile(yaml)?;
        unsafe { output(&serde_json::to_vec(&info)?, buffer, capacity, length) }
    })
}

/// Append node share links (or encrypted links when `password` is provided) to an
/// existing YAML profile's `proxies:`. Writes JSON
/// `{"yaml","nodes":[...],"skipped":[...],"autoRouting"}`.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_profile_add_links_v1(
    config: *const u8,
    len: usize,
    text: *const u8,
    text_len: usize,
    password: *const u8,
    password_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let text = std::str::from_utf8(unsafe { input(text, text_len)? })?;
        let password = unsafe { optional_utf8(password, password_len)? };
        let result = clyntis_config::uri::append_links_with_password(yaml, text, password)?;
        unsafe { output(&serde_json::to_vec(&result)?, buffer, capacity, length) }
    })
}

/// Parse a JSON `TailscaleNodeInput` into a minimal YAML profile.
/// Writes JSON `{"yaml","nodes":[...],"skipped":[],"autoRouting"}`.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_import_tailscale_node_v1(
    request: *const u8,
    request_len: usize,
    mode: *const u8,
    mode_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let req_bytes = unsafe { input(request, request_len)? };
        let node: clyntis_config::TailscaleNodeInput = serde_json::from_slice(req_bytes)?;
        let mode_str = std::str::from_utf8(unsafe { input(mode, mode_len)? })?;
        let routing = clyntis_config::AutoRouting::parse(mode_str)?;
        let result = clyntis_config::uri::import_tailscale_node(&node, routing)?;
        unsafe { output(&serde_json::to_vec(&result)?, buffer, capacity, length) }
    })
}

/// Append a JSON `TailscaleNodeInput` to an existing YAML profile's `proxies:`.
/// Writes JSON `{"yaml","nodes":[...],"skipped":[],"autoRouting"}`.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_profile_add_tailscale_v1(
    config: *const u8,
    len: usize,
    request: *const u8,
    request_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let req_bytes = unsafe { input(request, request_len)? };
        let node: clyntis_config::TailscaleNodeInput = serde_json::from_slice(req_bytes)?;
        let result = clyntis_config::uri::append_tailscale_node(yaml, &node)?;
        unsafe { output(&serde_json::to_vec(&result)?, buffer, capacity, length) }
    })
}

/// Export a YAML profile's VLESS/Hysteria2 nodes as share links, optionally
/// encrypted with `password`. Writes JSON `{"text","count","encrypted"}`.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_export_node_links_v1(
    config: *const u8,
    len: usize,
    password: *const u8,
    password_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let password = unsafe { optional_utf8(password, password_len)? };
        let exported = clyntis_config::uri::export_links(yaml, password)?;
        unsafe { output(&serde_json::to_vec(&exported)?, buffer, capacity, length) }
    })
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateNodesRequest {
    #[serde(default)]
    remove_names: Vec<String>,
    #[serde(default)]
    auto_routing: Option<clyntis_config::AutoRouting>,
}

/// Remove named proxies and/or update `auto-routing` mode on a YAML profile.
/// `request` is JSON `{"removeNames":[...],"autoRouting":"whitelist"|"blacklist"|null}`.
/// Writes the updated YAML bytes.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_profile_update_nodes_v1(
    config: *const u8,
    len: usize,
    request: *const u8,
    request_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let yaml = std::str::from_utf8(unsafe { input(config, len)? })?;
        let req: UpdateNodesRequest =
            serde_json::from_slice(unsafe { input(request, request_len)? })?;
        let updated = clyntis_config::uri::update_nodes(yaml, &req.remove_names, req.auto_routing)?;
        unsafe { output(updated.as_bytes(), buffer, capacity, length) }
    })
}

/// The Tencent COS target behind `url` as JSON `{"bucket", "region", "key"}`,
/// or `null` when it is not a COS object URL.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_cos_target_v1(
    url: *const u8,
    len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let url = std::str::from_utf8(unsafe { input(url, len)? })?;
        let target = clyntis_core::cos::CosTarget::from_url(url);
        unsafe { output(&serde_json::to_vec(&target)?, buffer, capacity, length) }
    })
}

/// Uploads `data` to Tencent COS, replacing the object. `request` is JSON:
/// `{"target": {"bucket", "region", "key"}, "credentials": {"secret_id",
/// "secret_key"}, "content_type": "text/plain"}`. Blocks until COS answers
/// (at most 30 s); the error text says why it failed.
///
/// # Safety
/// `request` and `data` must be readable for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_cos_put_v1(
    request: *const u8,
    request_len: usize,
    data: *const u8,
    len: usize,
) -> i32 {
    #[derive(serde::Deserialize)]
    struct Request {
        target: clyntis_core::cos::CosTarget,
        credentials: clyntis_core::cos::CosCredentials,
        content_type: Option<String>,
    }
    boundary(|| {
        let request: Request = serde_json::from_slice(unsafe { input(request, request_len)? })?;
        let body = unsafe { input(data, len)? }.to_vec();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(clyntis_core::cos::put_object(
                &request.target,
                &request.credentials,
                body,
                request.content_type.as_deref().unwrap_or("text/plain"),
            ))?;
        Ok(OK)
    })
}

/// Move buffered core log lines into `buffer` as newline-separated JSON objects
/// (`time` in Unix seconds, `type` debug/info/warning/error, `payload`). Lines
/// are removed only when they fit; otherwise `length` reports the size needed.
///
/// # Safety
/// Buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_drain_logs_v1(
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| unsafe {
        cached_output((9, 0, 0, 0), LIMIT, buffer, capacity, length, || {
            Ok(logs::drain_bytes())
        })
    })
}

/// Download missing or expired routing resources (GeoIP/GeoSite, rule providers)
/// referenced by `config` into `directory`, then validate them. Returns at once
/// when every referenced file is present and current. Blocks until done. Hosts
/// may call this as an optional cache warmup. Tunnel startup never requires
/// prefetch: missing resources are fetched and applied after connecting.
///
/// # Safety
/// `data` and `directory` must be readable for their lengths; `directory` is
/// a UTF-8 absolute path to an existing directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_prefetch_resources_v1(
    data: *const u8,
    len: usize,
    directory: *const u8,
    directory_len: usize,
) -> i32 {
    boundary(|| {
        let mut config = clyntis_config::Config::parse(unsafe { input(data, len)? })?;
        let path = std::path::PathBuf::from(std::str::from_utf8(unsafe {
            input(directory, directory_len)?
        })?);
        ensure!(
            path.is_absolute() && path.is_dir(),
            "resource directory must exist and be absolute"
        );
        config.directory = path;
        config.tun.enable = false;
        config.internal_host_packet_io = cfg!(target_os = "ios");
        let core =
            clyntis_core::Core::new(config, std::sync::Arc::new(clyntis_platform::DefaultHooks))?;
        // Current files were validated when they were downloaded, and the
        // tunnel parses them again anyway; parsing ~20 MB of geo data here
        // only delayed every connect.
        if core.resource_freshness()? == clyntis_core::Freshness::Current {
            return Ok(OK);
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(core.prepare_resources(true))?;
        Ok(OK)
    })
}

/// Report whether the routing files `config` references exist in `directory`
/// and are within their update intervals: `state` receives 0 (current),
/// 1 (present but expired: usable, refresh when convenient) or 2 (missing or
/// unusable: fetched after connecting). Cheap; parses no geo data.
///
/// # Safety
/// `data` and `directory` must be readable for their lengths; `state` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_resources_state_v1(
    data: *const u8,
    len: usize,
    directory: *const u8,
    directory_len: usize,
    state: *mut u32,
) -> i32 {
    boundary(|| {
        ensure!(!state.is_null(), "state output is required");
        let mut config = clyntis_config::Config::parse(unsafe { input(data, len)? })?;
        config.directory = std::path::PathBuf::from(std::str::from_utf8(unsafe {
            input(directory, directory_len)?
        })?);
        config.tun.enable = false;
        config.internal_host_packet_io = cfg!(target_os = "ios");
        let core =
            clyntis_core::Core::new(config, std::sync::Arc::new(clyntis_platform::DefaultHooks))?;
        let value = match core.resource_freshness()? {
            clyntis_core::Freshness::Current => 0,
            clyntis_core::Freshness::Expired => 1,
            clyntis_core::Freshness::Missing => 2,
        };
        unsafe { state.write(value) };
        Ok(OK)
    })
}

unsafe fn create(
    data: *const u8,
    len: usize,
    hooks: *const MetaHooksV1,
    out: *mut u64,
    directory: Option<(*const u8, usize)>,
) -> i32 {
    boundary(|| {
        ensure!(!out.is_null(), "handle output is required");
        unsafe {
            *out = 0;
        }
        host::check_lifecycle()?;
        let mut config = clyntis_config::Config::parse(unsafe { input(data, len)? })?;
        logs::init(&config.log.log_level);
        if let Some((path, path_len)) = directory {
            let path =
                std::path::PathBuf::from(std::str::from_utf8(unsafe { input(path, path_len)? })?);
            ensure!(
                path.is_absolute() && path.is_dir(),
                "host directory must exist and be absolute"
            );
            logs::set_panic_file(path.join("panic.log"));
            config.directory = path;
            config.internal_host_packet_io = true;
            config.port = 0;
            config.socks_port = 0;
            config.mixed_port = 0;
            config.allow_lan = false;
            config.external_controller = None;
            config.external_ui.clear();
            config.log.log_path.clear();
            // Packet DNS interception uses the resolver without a local listener.
            config.dns.enable = false;
            config.tun.enable = true;
            config.tun.auto_route = false;
            config.tun.auto_dns = false;
            config.tun.auto_detect_interface = false;
            config.tun.interface = None;
            config.tun.mtu = 1280;
            config.tun.dns_hijack = vec!["any:53".into()];
        }
        let hooks = if hooks.is_null() {
            HostHooks::default()
        } else {
            let size = unsafe { std::ptr::addr_of!((*hooks).size).read() };
            ensure!(
                size as usize == std::mem::size_of::<MetaHooksV1>(),
                "unsupported host hooks size"
            );
            HostHooks::new(unsafe { *hooks })?
        };
        let mut registry = handles().lock().unwrap();
        ensure!(registry.len() < 16, "core handle capacity reached");
        let id = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| anyhow::anyhow!("core handle identifiers exhausted"))?;
        registry.insert(id, Arc::new(Handle::new(id, config, hooks)?));
        unsafe {
            *out = id;
        }
        Ok(OK)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_start_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.start()?;
        Ok(OK)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_stop_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.shutdown_bounded(None)?;
        Ok(OK)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_destroy_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.shutdown_bounded(None)?;
        handles().lock().unwrap().remove(&id);
        Ok(OK)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_destroy_bounded_v1(id: u64, timeout_ms: u64) -> i32 {
    boundary(|| {
        let joined =
            handle(id)?.shutdown_bounded(Some(std::time::Duration::from_millis(timeout_ms)))?;
        handles().lock().unwrap().remove(&id);
        Ok(if joined { OK } else { WOULD_BLOCK })
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_close_connections_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.core.close_connections();
        Ok(OK)
    })
}
/// Tells the core the device network changed (sockets, relays and paths are
/// rebuilt). Returns at once; changes reported while one is being handled are
/// handled together. Fails only for an unknown or stopped core.
#[unsafe(no_mangle)]
pub extern "C" fn meta_network_changed_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.report_network(None, true)?;
        Ok(OK)
    })
}
/// Tells the core the host woke from sleep so idle DNS/proxy pools are cleared
/// in the background without closing active TCP connections. Returns at once;
/// fails only for an unknown or stopped core.
#[unsafe(no_mangle)]
pub extern "C" fn meta_wake_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.wake()?;
        Ok(OK)
    })
}
/// What the host knows of the device network, as UTF-8 JSON: `{"type":
/// "wifi"|"cellular"|"wired", "ssid": "...", "addresses": ["192.168.2.7"],
/// "gateways": ["192.168.2.1"]}`, every field optional. The configuration's
/// `network-overrides` entry for it applies before this returns. Report it
/// once the network is known and before each `meta_network_changed_v1`.
///
/// # Safety
/// Data must be readable for len bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_set_network_v1(id: u64, data: *const u8, len: usize) -> i32 {
    boundary(|| {
        let info: clyntis_config::network::NetworkInfo =
            serde_json::from_slice(unsafe { input(data, len)? })?;
        handle(id)?.core.set_network(info)?;
        Ok(OK)
    })
}
/// Submits the latest network facts without waiting for the policy to apply.
/// If reconnect is nonzero, the worker also rebuilds the egress after applying
/// the policy. A newer pending report replaces the network facts but keeps any
/// pending reconnect.
///
/// # Safety
/// Data must be readable for len bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_report_network_v1(
    id: u64,
    data: *const u8,
    len: usize,
    reconnect: u32,
) -> i32 {
    boundary(|| {
        let info = serde_json::from_slice(unsafe { input(data, len)? })?;
        handle(id)?.report_network(Some(info), reconnect != 0)?;
        Ok(OK)
    })
}
/// # Safety
/// fd must be a live configured Android TUN descriptor. This function duplicates
/// it before return; the caller keeps ownership of the original descriptor.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_set_tun_fd_v1(id: u64, fd: i32) -> i32 {
    boundary(|| {
        ensure!(fd >= 0, "invalid TUN descriptor");
        let owned = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        handle(id)?.set_fd(owned)?;
        Ok(OK)
    })
}

/// # Safety
/// Buffer and length output must be writable for the specified capacity/size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_error_v1(
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        ERROR_TEXT
            .with(|text| unsafe { output(text.borrow().as_bytes(), buffer, capacity, length) })
    })
}

/// Discards an unconsumed caller-buffer result on the calling thread.
#[unsafe(no_mangle)]
pub extern "C" fn meta_discard_pending_output_v1() {
    PENDING_OUTPUT.with(|slot| *slot.borrow_mut() = None);
}

const TRAFFIC_DETAILS_JSON_CAP: usize = 512 * 1024;

/// # Safety
/// Buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_snapshot_v1(
    id: u64,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    #[derive(serde::Serialize)]
    struct SnapshotRest {
        selections: std::collections::HashMap<String, String>,
        connections: Vec<clyntis_core::Connection>,
        proxies: serde_json::Map<String, serde_json::Value>,
        adblock: serde_json::Value,
        rewrite: serde_json::Value,
        network: serde_json::Value,
        mitm: serde_json::Value,
        upload: u64,
        download: u64,
        stopped: bool,
    }
    boundary(|| {
        let handle = handle(id)?;
        unsafe {
            cached_output(
                (3, id, 0, 0),
                SNAPSHOT_CACHE_LIMIT,
                buffer,
                capacity,
                length,
                || {
                    let rest = SnapshotRest {
                        selections: handle.core.selections(),
                        connections: handle.core.connections(),
                        proxies: handle.core.proxy_status(),
                        adblock: handle.core.adblock_status(),
                        rewrite: handle.core.rewrite_status(),
                        network: handle.core.network_status(),
                        mitm: handle.core.mitm_status(),
                        upload: handle.core.upload.load(Ordering::Relaxed),
                        download: handle.core.download.load(Ordering::Relaxed),
                        stopped: handle.core.stop.is_cancelled(),
                    };
                    let mut out = Vec::with_capacity(
                        1024 + handle.cached_groups_json.len() + handle.cached_proxies_json.len(),
                    );
                    serde_json::to_writer(&mut out, &rest)?;
                    debug_assert_eq!(out.last(), Some(&b'}'));
                    out.pop();
                    out.extend_from_slice(b",\"config\":{\"mode\":");
                    serde_json::to_writer(&mut out, &handle.core.current_mode())?;
                    out.extend_from_slice(b",\"proxy-groups\":");
                    out.extend_from_slice(handle.cached_groups_json.as_bytes());
                    out.extend_from_slice(b",\"proxies\":");
                    out.extend_from_slice(handle.cached_proxies_json.as_bytes());
                    out.extend_from_slice(b",\"log-level\":");
                    serde_json::to_writer(&mut out, &handle.core.config.log_level)?;
                    out.extend_from_slice(b",\"mixed-port\":");
                    serde_json::to_writer(&mut out, &handle.core.config.mixed_port)?;
                    out.extend_from_slice(b"}}");
                    Ok(out)
                },
            )
        }
    })
}
/// Traffic breakdown by destination host and connection, as UTF-8 JSON.
/// When `host_len > 0`, `connections` is filtered in the core to that host
/// before truncation. Serialized output is capped at 512 KiB.
///
/// # Safety
/// `host` must be readable for `host_len` bytes when non-zero; `buffer` and
/// `length` must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_traffic_details_v1(
    id: u64,
    host: *const u8,
    host_len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let host_bytes = unsafe { input_with_limit(host, host_len, 4096)? };
        let host = std::str::from_utf8(host_bytes)?;
        let host = (!host.trim().is_empty()).then_some(host);
        let handle = handle(id)?;
        let key = (4, id, bytes_hash(host_bytes), 0);
        unsafe {
            cached_output(
                key,
                TRAFFIC_DETAILS_JSON_CAP,
                buffer,
                capacity,
                length,
                || {
                    Ok(handle
                        .core
                        .traffic_details(host)
                        .to_capped_json_vec(TRAFFIC_DETAILS_JSON_CAP)?)
                },
            )
        }
    })
}
/// The few figures a host checks periodically, as JSON: `stopped`,
/// `connections` (a count), `upload` and `download`. Unlike
/// `meta_snapshot_v1` it does not serialize the configuration and the
/// connection list, which cost a tunnel CPU and memory every few seconds.
///
/// # Safety
/// Buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_status_v1(
    id: u64,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let handle = handle(id)?;
        let value = serde_json::json!({
            "stopped": handle.core.stop.is_cancelled(),
            "connections": handle.core.connection_count(),
            "upload": handle.core.upload.load(Ordering::Relaxed),
            "download": handle.core.download.load(Ordering::Relaxed),
            "tun_stack_config": &handle.core.config.tun.stack,
            "tun_tcp_mode": handle.core.tun_tcp_mode_name(),
            "tun_native_tcp_accepted": handle.core.tun_native_tcp_accepted.load(Ordering::Relaxed),
            "tun_smoltcp_tcp_accepted": handle.core.tun_smoltcp_tcp_accepted.load(Ordering::Relaxed),
        });
        unsafe { output(&serde_json::to_vec(&value)?, buffer, capacity, length) }
    })
}

/// Reads whether the core configuration enables IPv6.
///
/// # Safety
/// `enabled` must be writable for one `u32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_config_ipv6_v1(id: u64, enabled: *mut u32) -> i32 {
    boundary(|| {
        ensure!(!enabled.is_null(), "IPv6 flag output is required");
        let handle = handle(id)?;
        unsafe { enabled.write(u32::from(handle.core.config.ipv6)) };
        Ok(OK)
    })
}

/// # Safety
/// Data must be readable for len bytes and contain UTF-8 JSON.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_update_v1(id: u64, data: *const u8, len: usize) -> i32 {
    boundary(|| {
        let value: serde_json::Value = serde_json::from_slice(unsafe { input(data, len)? })?;
        let object = value.as_object().context("update must be an object")?;
        ensure!(
            object
                .keys()
                .all(|k| ["mode", "rules", "adblock-allow", "mitm"].contains(&k.as_str())),
            "only mode, rules, adblock-allow and mitm can update online"
        );
        if let Some(mitm) = object.get("mitm") {
            handle(id)?
                .core
                .set_mitm(serde_json::from_value(mitm.clone())?)?;
        }
        if let Some(allow) = object.get("adblock-allow") {
            handle(id)?
                .core
                .set_adblock_allow(serde_json::from_value(allow.clone())?)?;
        }
        let mode = object
            .get("mode")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()?;
        let rules = object
            .get("rules")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()?;
        if mode.is_some() || rules.is_some() {
            handle(id)?.core.update_policy(mode, rules)?;
        }
        Ok(OK)
    })
}
/// The request log after id `after`, oldest first, at most `limit` entries:
/// JSON `{"requests": [...], "next": id}`.
///
/// # Safety
/// The buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_requests_v1(
    id: u64,
    after: u64,
    limit: u32,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    #[derive(serde::Serialize)]
    struct RequestsPage {
        requests: Vec<clyntis_core::requests::Request>,
        next: u64,
    }
    boundary(|| {
        let handle = handle(id)?;
        let key = (5, id, after, u64::from(limit));
        unsafe {
            cached_output(key, REQUEST_CACHE_LIMIT, buffer, capacity, length, || {
                let (requests, next) = handle
                    .core
                    .requests
                    .list(after, limit.clamp(1, 5000) as usize);
                Ok(serde_json::to_vec(&RequestsPage { requests, next })?)
            })
        }
    })
}
/// One request log entry with headers and bodies, as JSON.
///
/// # Safety
/// The buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_request_detail_v1(
    id: u64,
    request: u64,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let handle = handle(id)?;
        let key = (6, id, request, 0);
        unsafe {
            cached_output(key, REQUEST_CACHE_LIMIT, buffer, capacity, length, || {
                handle
                    .core
                    .requests
                    .detail_json(request)
                    .context("request not found")
            })
        }
    })
}
/// The request log as a file: `format` 0 writes HAR (HTTP requests with
/// headers and bodies), 1 CSV (every entry).
///
/// # Safety
/// The buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_requests_export_v1(
    id: u64,
    format: u32,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let handle = handle(id)?;
        let key = (7, id, u64::from(format), 0);
        unsafe {
            cached_output(key, LIMIT, buffer, capacity, length, || {
                let requests = &handle.core.requests;
                let bytes = match format {
                    0 => requests.export_har_json()?,
                    1 => requests.export_csv().into_bytes(),
                    _ => anyhow::bail!("unknown export format"),
                };
                Ok(bytes)
            })
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn meta_clear_requests_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.core.requests.clear();
        Ok(OK)
    })
}
/// Decrypts again hosts whose clients refused the certificate.
#[unsafe(no_mangle)]
pub extern "C" fn meta_clear_mitm_bypass_v1(id: u64) -> i32 {
    boundary(|| {
        handle(id)?.core.clear_mitm_bypass();
        Ok(OK)
    })
}
/// A new decryption CA: JSON `{"cert": PEM, "key": PEM}`.
///
/// # Safety
/// The buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_mitm_generate_ca_v1(
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| unsafe {
        cached_output(
            (8, 0, 0, 0),
            SNAPSHOT_CACHE_LIMIT,
            buffer,
            capacity,
            length,
            || {
                let (cert, key) = clyntis_core::generate_authority()?;
                let value = serde_json::json!({"cert": cert, "key": key});
                Ok(serde_json::to_vec(&value)?)
            },
        )
    })
}
/// Checks a CA (`json`: `{"cert": PEM, "key": PEM}`) and writes JSON with
/// its description (`ca`), its DER (`caDer`) and a server certificate it
/// signs for `host` (`leaf`), base64, for the system's trust evaluation.
///
/// # Safety
/// Inputs must be readable; buffer and length output writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_mitm_check_ca_v1(
    json: *const u8,
    len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let value: serde_json::Value = serde_json::from_slice(unsafe { input(json, len)? })?;
        let field = |name: &str| value[name].as_str().unwrap_or_default().to_owned();
        let check = clyntis_core::check_authority(&field("cert"), &field("key"))?;
        unsafe { output(&serde_json::to_vec(&check)?, buffer, capacity, length) }
    })
}
/// # Safety
/// Both name buffers must be readable UTF-8 strings of the specified lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_select_v1(
    id: u64,
    group: *const u8,
    group_len: usize,
    node: *const u8,
    node_len: usize,
) -> i32 {
    boundary(|| {
        handle(id)?.core.select(
            std::str::from_utf8(unsafe { input(group, group_len)? })?,
            std::str::from_utf8(unsafe { input(node, node_len)? })?,
        )?;
        Ok(OK)
    })
}
/// Close the connection `id` from the snapshot's `connections`; unknown or
/// finished ids are ignored. `meta_close_connections_v1` closes all of them.
///
/// # Safety
/// `id` must be readable UTF-8 for `id_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_close_connection_v1(
    handle_id: u64,
    id: *const u8,
    id_len: usize,
) -> i32 {
    boundary(|| {
        let id = std::str::from_utf8(unsafe { input(id, id_len)? })?;
        handle(handle_id)?.core.close_connection(id);
        Ok(OK)
    })
}
/// Measures the delay through proxy `name` (an HTTPS request to
/// gstatic generate_204), waiting at most `timeout_ms`; writes milliseconds to
/// `delay_ms`. Blocks: call it off the packet path. The result also appears in
/// the snapshot's `proxies` status.
///
/// # Safety
/// `name` must be readable UTF-8 for `name_len` bytes; `delay_ms` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_probe_v1(
    id: u64,
    name: *const u8,
    name_len: usize,
    timeout_ms: u32,
    delay_ms: *mut u32,
) -> i32 {
    boundary(|| {
        ensure!(!delay_ms.is_null(), "delay output is required");
        let name = std::str::from_utf8(unsafe { input(name, name_len)? })?;
        let delay = handle(id)?.probe(name, u64::from(timeout_ms.clamp(100, 30_000)))?;
        unsafe { delay_ms.write(delay.min(u64::from(u32::MAX)) as u32) };
        Ok(OK)
    })
}
/// Routes a domain or address like a new connection, without connecting.
/// Input JSON: `{"target": "example.com", "port": 443, "network": "tcp"}`
/// (only `target` is required; it may also be an IP address or URL). Output:
/// the core's `RouteTest` as JSON (`rule`, `matched`, `chain`, `node`, ...).
/// Blocks while a rule resolves the name: call it off the packet path.
///
/// # Safety
/// `data` must be readable for `len` bytes; buffer and length output must be
/// writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_test_route_v1(
    id: u64,
    data: *const u8,
    len: usize,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let value: serde_json::Value = serde_json::from_slice(unsafe { input(data, len)? })?;
        let target = value["target"].as_str().context("target required")?;
        let port = match &value["port"] {
            serde_json::Value::Null => None,
            port => Some(
                port.as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p != 0)
                    .context("invalid port")?,
            ),
        };
        let network = value["network"].as_str().unwrap_or("tcp");
        let target = clyntis_core::parse_test_target(target, port)?;
        let result = handle(id)?.test_route(target, network)?;
        unsafe { output(&serde_json::to_vec(&result)?, buffer, capacity, length) }
    })
}
/// DNS leak detection as JSON. `online` 0: the configuration review only
/// (`{"audit": {...}}`), immediate. `online` 1: also the bash.ws test
/// (`{"audit": {...}, "test": {...}}`); blocks for up to ~30 seconds, so
/// call it off the packet path.
///
/// # Safety
/// Buffer and length output must be writable and nonoverlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_dns_leak_v1(
    id: u64,
    online: u32,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    boundary(|| {
        let handle = handle(id)?;
        let mut value = serde_json::json!({ "audit": handle.core.dns_leak_audit() });
        if online != 0 {
            value["test"] = serde_json::to_value(handle.dns_leak_test()?)?;
        }
        unsafe { output(&serde_json::to_vec(&value)?, buffer, capacity, length) }
    })
}
/// # Safety
/// Data must be readable for len bytes. The packet is copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_write_packet_v1(id: u64, data: *const u8, len: usize) -> i32 {
    packet_boundary(|| {
        ensure!((20..=65535).contains(&len), "invalid IP packet length");
        let packet = unsafe { input(data, len)? };
        ensure!(matches!(packet[0] >> 4, 4 | 6), "invalid IP version");
        let handle = handle(id)?;
        ensure!(!handle.core.stop.is_cancelled(), "core is stopped");
        handle.check_packet_queue()?;
        let input = handle.packet_input.as_ref().context("TUN is disabled")?;
        let mut buf = handle.inbound_pool.take(packet.len());
        buf.extend_from_slice(packet);
        match input.try_send(buf) {
            Ok(()) => Ok(OK),
            Err(mpsc::error::TrySendError::Full(buf)) => {
                handle.inbound_pool.recycle(buf);
                Ok(WOULD_BLOCK)
            }
            Err(mpsc::error::TrySendError::Closed(buf)) => {
                handle.inbound_pool.recycle(buf);
                anyhow::bail!("packet channel closed");
            }
        }
    })
}
/// # Safety
/// Buffer/length must be writable and nonoverlapping. A too-small buffer leaves
/// the packet queued. No Rust allocation is transferred to the host.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_read_packet_v1(
    id: u64,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    packet_boundary(|| {
        ensure!(!length.is_null(), "output length is required");
        unsafe {
            *length = 0;
        }
        let handle = handle(id)?;
        handle.check_packet_queue()?;
        let mut queue = handle.packet_output.lock().unwrap();
        if !queue.fill()? {
            return Ok(WOULD_BLOCK);
        }
        let status = unsafe { output(queue.pending.as_ref().unwrap(), buffer, capacity, length)? };
        if status == OK
            && let Some(buf) = queue.pending.take()
        {
            queue.pool.recycle(buf);
        }
        Ok(status)
    })
}

const MAX_PACKET_BATCH: usize = 64;

#[repr(C)]
pub struct MetaPacketQueuesV1 {
    input_queued: usize,
    output_queued: usize,
    last_input_age_ms: u64,
}

/// Reads host packet queue depths and the time since the core last dequeued input.
///
/// # Safety
/// `stats` must be writable and properly aligned for one `MetaPacketQueuesV1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_packet_queues_v1(id: u64, stats: *mut MetaPacketQueuesV1) -> i32 {
    packet_boundary(|| {
        ensure!(!stats.is_null(), "packet queue stats output is required");
        let handle = handle(id)?;
        handle.check_packet_queue()?;
        let input = handle.packet_input.as_ref().context("TUN is disabled")?;
        let output = handle.packet_output.lock().unwrap();
        // A packet peeked during a short read still belongs to the output queue.
        let value = MetaPacketQueuesV1 {
            input_queued: input.max_capacity() - input.capacity(),
            output_queued: output.receiver.len() + usize::from(output.pending.is_some()),
            last_input_age_ms: handle.packet_input_age_ms(),
        };
        // SAFETY: the caller supplies writable storage of the declared type.
        unsafe { stats.write(value) };
        Ok(OK)
    })
}

#[repr(C)]
pub struct MetaTunnelProgressV1 {
    last_input_age_ms: u64,
    last_output_age_ms: u64,
    network_apply_age_ms: u64,
    packet_turns: u64,
    packet_phase: u32,
    reserved: u32,
}

/// Samples progress without waiting on the packet queues or network policy.
///
/// # Safety
/// `progress` must be writable and aligned for one `MetaTunnelProgressV1`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_tunnel_progress_v1(
    id: u64,
    progress: *mut MetaTunnelProgressV1,
) -> i32 {
    packet_boundary(|| {
        ensure!(!progress.is_null(), "tunnel progress output is required");
        let handle = match handles().try_lock() {
            Ok(registry) => registry.get(&id).cloned(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(WOULD_BLOCK),
            Err(error) => anyhow::bail!("core handle registry unavailable: {error}"),
        }
        .context("invalid or destroyed core handle")?;
        let value = MetaTunnelProgressV1 {
            last_input_age_ms: handle.packet_input_age_ms(),
            last_output_age_ms: handle.packet_output_age_ms(),
            network_apply_age_ms: handle.network_apply_age_ms(),
            packet_turns: handle.core.packet_turns(),
            packet_phase: handle.core.packet_phase(),
            reserved: 0,
        };
        // SAFETY: the caller supplies writable storage of the declared type.
        unsafe { progress.write(value) };
        Ok(OK)
    })
}

/// Writes a batch of `[u16_le len][bytes]...` framed IP packets to the core.
///
/// # Safety
/// `data` must be readable for `len` bytes (or null when `len == 0`), and
/// `written` must be a valid, writable, non-null pointer. All packet bytes are
/// copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_write_packets_v1(
    id: u64,
    data: *const u8,
    len: usize,
    written: *mut usize,
) -> i32 {
    packet_boundary(|| {
        ensure!(!written.is_null(), "written count is required");
        unsafe {
            *written = 0;
        }
        let framed = unsafe { input(data, len)? };
        let handle = handle(id)?;
        ensure!(!handle.core.stop.is_cancelled(), "core is stopped");
        handle.check_packet_queue()?;
        let input = handle.packet_input.as_ref().context("TUN is disabled")?;
        let mut offset = 0usize;
        let mut count = 0usize;
        while offset < framed.len() {
            ensure!(offset + 2 <= framed.len(), "truncated packet frame header");
            let pkt_len = u16::from_le_bytes([framed[offset], framed[offset + 1]]) as usize;
            offset += 2;
            ensure!(
                offset + pkt_len <= framed.len(),
                "truncated packet frame payload"
            );
            let packet = &framed[offset..offset + pkt_len];
            offset += pkt_len;
            ensure!((20..=65535).contains(&pkt_len), "invalid IP packet length");
            ensure!(matches!(packet[0] >> 4, 4 | 6), "invalid IP version");
            let mut buf = handle.inbound_pool.take(pkt_len);
            buf.extend_from_slice(packet);
            match input.try_send(buf) {
                Ok(()) => count += 1,
                Err(mpsc::error::TrySendError::Full(buf)) => {
                    handle.inbound_pool.recycle(buf);
                    unsafe {
                        *written = count;
                    }
                    return Ok(WOULD_BLOCK);
                }
                Err(mpsc::error::TrySendError::Closed(buf)) => {
                    handle.inbound_pool.recycle(buf);
                    anyhow::bail!("packet channel closed");
                }
            }
        }
        unsafe {
            *written = count;
        }
        Ok(OK)
    })
}

/// Reads up to `max_packets` (clamped to 64) queued IP packets into `buffer`
/// using `[u16_le len][bytes]...` framing.
///
/// # Safety
/// `length` and `count` must be writable, non-null, nonoverlapping pointers.
/// `buffer` must be writable for `capacity` bytes (or null when `capacity == 0`).
/// No Rust allocation is transferred to the host.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn meta_read_packets_v1(
    id: u64,
    buffer: *mut u8,
    capacity: usize,
    length: *mut usize,
    count: *mut usize,
    max_packets: usize,
) -> i32 {
    packet_boundary(|| {
        ensure!(!length.is_null(), "output length is required");
        ensure!(!count.is_null(), "packet count is required");
        unsafe {
            *length = 0;
            *count = 0;
        }
        let handle = handle(id)?;
        handle.check_packet_queue()?;
        let max = max_packets.min(MAX_PACKET_BATCH);
        if max == 0 {
            return Ok(OK);
        }
        let mut queue = handle.packet_output.lock().unwrap();
        let mut offset = 0usize;
        let mut packets_read = 0usize;
        while packets_read < max {
            if !queue.fill()? {
                break;
            }
            let pkt = queue.pending.as_ref().unwrap();
            let pkt_len = u16::try_from(pkt.len()).context("IP packet exceeds u16 frame")?;
            let framed_len = 2 + pkt.len();
            if offset + framed_len > capacity {
                if packets_read == 0 {
                    unsafe {
                        *length = framed_len;
                    }
                    return Ok(BUFFER_TOO_SMALL);
                }
                break;
            }
            ensure!(!buffer.is_null(), "invalid output buffer");
            unsafe {
                std::ptr::copy_nonoverlapping(
                    pkt_len.to_le_bytes().as_ptr(),
                    buffer.add(offset),
                    2,
                );
                std::ptr::copy_nonoverlapping(pkt.as_ptr(), buffer.add(offset + 2), pkt.len());
            }
            offset += framed_len;
            packets_read += 1;
            if let Some(buf) = queue.pending.take() {
                queue.pool.recycle(buf);
            }
        }
        if packets_read == 0 {
            return Ok(WOULD_BLOCK);
        }
        unsafe {
            *length = offset;
            *count = packets_read;
        }
        Ok(OK)
    })
}

#[cfg(test)]
mod opt_tests {
    use super::*;

    #[test]
    fn snapshot_config_matches_legacy_dom_format() {
        let yaml = b"mixed-port: 7890\nlog-level: info\nmode: rule\nproxies:\n  - {name: P1, type: vless, server: 1.2.3.4, port: 443, uuid: 11111111-1111-1111-1111-111111111111}\nproxy-groups:\n  - {name: Auto, type: select, proxies: [P1, DIRECT]}\nrules:\n  - MATCH,Auto\n";
        let mut id = 0u64;
        assert_eq!(
            unsafe { meta_create_v1(yaml.as_ptr(), yaml.len(), std::ptr::null(), &mut id) },
            OK
        );
        let mut length = 0usize;
        assert_eq!(
            unsafe { meta_snapshot_v1(id, std::ptr::null_mut(), 0, &mut length) },
            BUFFER_TOO_SMALL
        );
        let mut buf = vec![0u8; length];
        assert_eq!(
            unsafe { meta_snapshot_v1(id, buf.as_mut_ptr(), buf.len(), &mut length) },
            OK
        );
        let snap: serde_json::Value = serde_json::from_slice(&buf[..length]).unwrap();
        let h = handle(id).unwrap();
        let mut expected = h.core.snapshot_config();
        expected.as_object_mut().unwrap().insert(
            "log-level".into(),
            serde_json::Value::String(h.core.config.log_level.clone()),
        );
        expected.as_object_mut().unwrap().insert(
            "mixed-port".into(),
            serde_json::Value::from(h.core.config.mixed_port),
        );
        assert_eq!(snap["config"], expected);
        assert_eq!(meta_destroy_v1(id), OK);
    }

    #[test]
    fn drain_logs_cached_output_avoids_double_drain_on_retry() {
        let mut scratch = vec![0u8; 64 * 1024];
        let mut length = 0usize;
        let _ = unsafe { meta_drain_logs_v1(scratch.as_mut_ptr(), scratch.len(), &mut length) };
        logs::record_for_test(r#"{"time":1.0,"type":"info","payload":"opt-ffi-retry-test"}"#);

        let mut tiny = [0u8; 4];
        assert_eq!(
            unsafe { meta_drain_logs_v1(tiny.as_mut_ptr(), tiny.len(), &mut length) },
            BUFFER_TOO_SMALL
        );
        assert!(length > tiny.len());

        let mut exact = vec![0u8; length];
        assert_eq!(
            unsafe { meta_drain_logs_v1(exact.as_mut_ptr(), exact.len(), &mut length) },
            OK
        );
        let text = std::str::from_utf8(&exact[..length]).unwrap();
        assert!(text.contains("opt-ffi-retry-test"), "{text}");
    }
}
