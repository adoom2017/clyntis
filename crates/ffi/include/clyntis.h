#ifndef CLYNTIS_H
#define CLYNTIS_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

enum { META_OK = 0, META_ERROR = 1, META_WOULD_BLOCK = 2, META_BUFFER_TOO_SMALL = 3 };
typedef uint64_t meta_handle;
typedef struct {
    uint32_t size;
    uint32_t version;
    void *context;
    int32_t (*protect_socket)(void *context, uint64_t socket);
    void (*packet_ready)(void *context);
} meta_hooks_v1;

/* Set size=sizeof(meta_hooks_v1), version=1. The size field is read before the
 * remaining fields; unsupported sizes are rejected. Hooks are optional except Android
 * requires protect_socket. A socket is borrowed, never close it. Return zero on
 * successful protection. Callbacks can run concurrently on worker threads and
 * must return promptly. Context must outlive stop/destroy. Callbacks may read
 * packets/snapshots, but must not call lifecycle functions. packet_ready signals
 * that the host can drain meta_read_packet_v1, and must: it is not sent again
 * until a read has returned META_WOULD_BLOCK, so a host that stops draining
 * early stops receiving packets. Notifications are coalesced, not one per packet.
 *
 * Every handle owns its runtime. start is allowed once. stop/destroy join the
 * worker and all callbacks; neither can run inside a callback. Full configuration
 * changes use a newly created handle after stopping the previous one.
 *
 * No Rust buffer ownership crosses this API. All input bytes are copied/consumed
 * before return. Output is UTF-8 JSON/text or one raw IP packet, never NUL-terminated.
 * On META_BUFFER_TOO_SMALL, length reports required capacity and no bytes are
 * written; a queued packet remains available. Null output with zero capacity is
 * a size query. Output buffers and length fields must not overlap. Each function
 * returning META_ERROR records a thread-local error readable with meta_error_v1.
 * Handles are checked IDs: destroyed handles never become valid again.
 *
 * Packet calls require tun.enable=true. Hosts supply VPN permissions, system
 * routes/DNS and lifecycle. Packets have no Darwin address-family prefix.
 */
uint32_t meta_abi_version_v1(void);
/* Decrypt Base64 configuration with a UTF-8 password, then validate YAML.
 * Reads the authenticated v2 format (Argon2id + XChaCha20-Poly1305) and the
 * legacy unauthenticated AES-CFB format.
 * Accepts ASCII whitespace in Base64. Ciphertext limit: 24 MiB; decrypted YAML:
 * 16 MiB. Returns original plaintext bytes (including comments/credentials),
 * not serialized/sanitized YAML. No handle or listener is created. Standard
 * caller-buffer/size-query contract applies; on error length=0 and no plaintext
 * is copied. Output must not overlap inputs. Password is consumed only here. */
int32_t meta_decrypt_config_v1(const uint8_t *config, size_t length,
    const uint8_t *password, size_t password_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Encrypt validated YAML (<= 16 MiB) into the authenticated v2 Base64 format
 * accepted by meta_decrypt_config_v1. Password must be non-empty UTF-8.
 * Standard caller-buffer/size-query contract applies. */
int32_t meta_encrypt_config_v1(const uint8_t *config, size_t length,
    const uint8_t *password, size_t password_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* As above, resolving source references against the optional global network YAML.
 * Defaults are used only for validation, never included in the output. */
int32_t meta_decrypt_config_v2(const uint8_t *config, size_t length,
    const uint8_t *password, size_t password_length, const uint8_t *network_yaml, size_t network_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
int32_t meta_encrypt_config_v2(const uint8_t *config, size_t length,
    const uint8_t *password, size_t password_length, const uint8_t *network_yaml, size_t network_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Custom rules: user rules outside any profile, matched before its own.
 * validate: syntax of one UTF-8 rule line (MATCH refused).
 * targets: JSON array of names usable as a rule target in config.
 * apply: rules is a JSON array of strings or {"rules":[...],"networkYaml":"..."}; writes JSON
 *   {"yaml":"...","skipped":[{"rule":"...","reason":"..."}]} with the usable
 *   rules prepended; rules whose target/provider the profile lacks are skipped.
 * targets/apply follow the caller-buffer/size-query contract. */
int32_t meta_custom_rule_validate_v1(const uint8_t *rule, size_t length);
int32_t meta_custom_rule_targets_v1(const uint8_t *config, size_t length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
int32_t meta_custom_rules_apply_v1(const uint8_t *config, size_t length,
    const uint8_t *rules, size_t rules_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* App settings over a profile. overrides is JSON {"logLevel":"debug|info|
 * warning|error|silent","ipv6":bool,"sniffing":bool,"adblock":{...},
 * "tailscale":bool,"mitm":{"enable","hostnames","caCert","caKey"},
 * "rewrite":{"enabled","modules":[{"name","url","enabled"}],"custom"}}, every key optional;
 * absent keys keep the profile's value. Writes the resulting YAML; follows the
 * caller-buffer/size-query contract. */
int32_t meta_overrides_apply_v1(const uint8_t *config, size_t length,
    const uint8_t *overrides, size_t overrides_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* YAML syntax of config for an editor: writes JSON null, or
 * {"line":n,"column":n,"message":"..."} (1-based) for the first error.
 * Follows the caller-buffer/size-query contract. */
int32_t meta_yaml_check_v1(const uint8_t *config, size_t length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Validate a YAML configuration without creating a core handle or runtime.
 * Returns META_OK when valid; on META_ERROR, meta_error_v1 describes the error. */
int32_t meta_validate_config_v1(const uint8_t *config_ptr, size_t config_len);
/* Parse node share links (vless://, hysteria2://, hy2://, Base64, or CLYNTISE
 * encrypted Base64) into a minimal auto-routed YAML profile. mode is
 * "whitelist" (default when empty) or "blacklist"; password may be NULL when
 * unencrypted. Writes JSON {"yaml","nodes":[...],"skipped":[...],"autoRouting"}. */
int32_t meta_import_node_links_v1(const uint8_t *text, size_t text_len,
    const uint8_t *mode, size_t mode_len,
    const uint8_t *password, size_t password_len,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Inspect a profile's nodes and whether automatic GeoIP/GeoSite routing is active.
 * Writes JSON {"isAuto":bool,"autoRouting":"whitelist"|"blacklist"|null,"nodes":[...]}. */
int32_t meta_profile_nodes_v1(const uint8_t *config, size_t length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Append node share links (or encrypted links when password is provided) to an
 * existing YAML profile's proxies. Writes JSON
 * {"yaml","nodes":[...],"skipped":[...],"autoRouting"}. */
int32_t meta_profile_add_links_v1(const uint8_t *config, size_t length,
    const uint8_t *text, size_t text_len,
    const uint8_t *password, size_t password_len,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Import a Tailscale node from JSON TailscaleNodeInput into a minimal YAML profile.
 * mode is "whitelist" (default when empty) or "blacklist". Writes JSON
 * {"yaml","nodes":[...],"skipped":[],"autoRouting"}. */
int32_t meta_import_tailscale_node_v1(const uint8_t *request, size_t request_len,
    const uint8_t *mode, size_t mode_len,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Append a Tailscale node from JSON TailscaleNodeInput to an existing YAML profile.
 * Writes JSON {"yaml","nodes":[...],"skipped":[],"autoRouting"}. */
int32_t meta_profile_add_tailscale_v1(const uint8_t *config, size_t length,
    const uint8_t *request, size_t request_len,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Export a profile's VLESS/Hysteria2 nodes as share links, optionally encrypted
 * with password (when non-NULL/non-empty). Writes JSON {"text","count","encrypted"}. */
int32_t meta_export_node_links_v1(const uint8_t *config, size_t length,
    const uint8_t *password, size_t password_len,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Remove named proxies and/or update auto-routing mode. request is JSON
 * {"removeNames":[...],"autoRouting":"whitelist"|"blacklist"|null}. Writes YAML. */
int32_t meta_profile_update_nodes_v1(const uint8_t *config, size_t length,
    const uint8_t *request, size_t request_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* The Tencent COS target behind a URL: writes JSON {"bucket","region","key"},
 * or null when url is not a COS object URL. Caller-buffer contract. */
int32_t meta_cos_target_v1(const uint8_t *url, size_t length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* Upload data to Tencent COS, replacing the object. request is JSON:
 * {"target":{"bucket","region","key"},"credentials":{"secret_id","secret_key"},
 * "content_type":"text/plain"}. Blocks until COS answers (at most 30 s);
 * meta_error_v1 says why it failed. */
int32_t meta_cos_put_v1(const uint8_t *request, size_t request_length,
    const uint8_t *data, size_t length);
/* Drain buffered core logs (all cores in this process) as newline-separated
 * JSON objects {"time":unix_seconds,"type":"info|warning|error|debug",
 * "payload":"..."}. Lines are removed only when they fit; otherwise
 * META_BUFFER_TOO_SMALL reports the required length. Up to 2000 lines are kept
 * between drains; older lines are dropped. */
int32_t meta_drain_logs_v1(uint8_t *buffer, size_t capacity, size_t *output_length);
/* Download missing or expired routing resources referenced by config into
 * directory (UTF-8 absolute existing path) and validate them; an expired file
 * is kept when its update fails. Blocking; creates no handle or listener.
 * Optional cache warmup: startup uses local files and fetches missing ones
 * asynchronously after connecting, applying them without reconnecting. */
int32_t meta_prefetch_resources_v1(const uint8_t *config, size_t length,
    const uint8_t *directory, size_t directory_length);
/* Whether the routing files a configuration references exist in directory
 * and are current: *state is 0 current, 1 expired (usable; refresh later),
 * 2 missing or unusable (fetched after connecting). Cheap; parses no geo data. */
int32_t meta_resources_state_v1(const uint8_t *config, size_t length,
    const uint8_t *directory, size_t directory_length, uint32_t *state);
int32_t meta_create_v1(const uint8_t *config, size_t length, const meta_hooks_v1 *hooks, meta_handle *out);
/* Host-owned packet-tunnel variant (iOS Network Extension). Keeps credentials
 * and routing policy from config; enables packet I/O, forces MTU=1280 and DNS
 * interception, and disables local HTTP/SOCKS/DNS/controller listeners and
 * native route/DNS/interface changes. directory is a UTF-8 absolute existing
 * host resource/cache directory. The persisted source YAML is not modified. */
int32_t meta_create_packet_tunnel_v1(const uint8_t *config, size_t length,
    const uint8_t *directory, size_t directory_length,
    const meta_hooks_v1 *hooks, meta_handle *out);
int32_t meta_start_v1(meta_handle handle);
int32_t meta_stop_v1(meta_handle handle);
int32_t meta_destroy_v1(meta_handle handle);
/* Stops the core and waits up to timeout_ms for its worker to exit; removes
 * the handle in all cases (unless handle is invalid). Returns META_OK if
 * joined cleanly within timeout_ms; if timeout_ms elapses first, atomically
 * fences host callbacks so hooks.context is never touched again, detaches the
 * stuck worker thread, and returns META_WOULD_BLOCK. */
int32_t meta_destroy_bounded_v1(meta_handle handle, uint64_t timeout_ms);
int32_t meta_close_connections_v1(meta_handle handle);
/* The device network changed. Returns at once (the core rebuilds sockets,
 * relays and paths in the background; changes in quick succession are
 * handled together). Fails only for an unknown or stopped core. */
int32_t meta_network_changed_v1(meta_handle handle);
/* The host woke from sleep. Returns at once (the core clears idle DNS/proxy
 * connection pools in the background without closing active TCP streams).
 * Fails only for an unknown or stopped core. */
int32_t meta_wake_v1(meta_handle handle);
/* What the host knows of the device network, as UTF-8 JSON:
 * {"type":"wifi"|"cellular"|"wired","ssid":"...","addresses":["192.168.2.7"],
 * "gateways":["192.168.2.1"]}, every field optional. The configuration's
 * network-overrides entry for it applies before this returns. Report it once
 * the network is known and before each meta_network_changed_v1. */
int32_t meta_set_network_v1(meta_handle handle, const uint8_t *network, size_t length);
/* Submit the same JSON asynchronously. The worker applies the latest pending
 * facts, then rebuilds egress if any pending report requested reconnect. */
int32_t meta_report_network_v1(meta_handle handle, const uint8_t *network,
    size_t length, uint32_t reconnect);
#ifdef __ANDROID__
/* Before start, duplicates a configured TUN fd. The host keeps its original fd.
 * Once set, meta_read/write_packet_v1 return META_ERROR; use fd packet I/O. */
int32_t meta_set_tun_fd_v1(meta_handle handle, int32_t fd);
#endif
int32_t meta_error_v1(uint8_t *buffer, size_t capacity, size_t *length);
/* Releases any pending result when the calling thread abandons a buffer retry. */
void meta_discard_pending_output_v1(void);
int32_t meta_snapshot_v1(meta_handle handle, uint8_t *buffer, size_t capacity, size_t *length);
/* Cheap periodic check: {"stopped":bool,"connections":n,"upload":n,"download":n}.
 * Use it instead of meta_snapshot_v1 when the configuration is not needed. */
int32_t meta_status_v1(meta_handle handle, uint8_t *buffer, size_t capacity, size_t *length);
/* Writes the configured IPv6 flag (0 or 1). */
int32_t meta_config_ipv6_v1(meta_handle handle, uint32_t *enabled);
/* Traffic breakdown by destination host and connection, as UTF-8 JSON.
 * Pass host (length 0 for global breakdown, or a host name to filter
 * connections for drill-down). Response size is capped separately from
 * meta_snapshot_v1. Follows the caller-buffer contract. */
int32_t meta_traffic_details_v1(meta_handle handle,
    const uint8_t *host, size_t host_length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
int32_t meta_update_v1(meta_handle handle, const uint8_t *json, size_t length);
/* Request log (connections, refused ones, and HTTP requests read from
 * decrypted or plain HTTP connections): entries after id `after`, oldest
 * first, at most `limit`: {"requests":[...],"next":id}. Pass `next` as
 * `after` to get only new entries; a smaller `next` means a new core. */
int32_t meta_requests_v1(meta_handle handle, uint64_t after, uint32_t limit,
    uint8_t *buffer, size_t capacity, size_t *length);
/* One entry with requestHeaders, responseHeaders, requestBody and
 * responseBody ({size,truncated,decoded,text|base64}). */
int32_t meta_request_detail_v1(meta_handle handle, uint64_t id,
    uint8_t *buffer, size_t capacity, size_t *length);
/* The log as a file: format 0 HAR (HTTP requests with headers and bodies,
 * for Charles, Proxyman or browser tools), 1 CSV (every entry). */
int32_t meta_requests_export_v1(meta_handle handle, uint32_t format,
    uint8_t *buffer, size_t capacity, size_t *length);
int32_t meta_clear_requests_v1(meta_handle handle);
/* HTTPS decryption: settings change with meta_update_v1 {"mitm":{enable,
 * hostname,ca-cert,ca-key}}; the snapshot's "mitm" holds the status and the
 * hosts whose clients refused the certificate, which this clears. */
int32_t meta_clear_mitm_bypass_v1(meta_handle handle);
/* A new CA: {"cert":PEM,"key":PEM}. */
int32_t meta_mitm_generate_ca_v1(uint8_t *buffer, size_t capacity, size_t *length);
/* json {"cert":PEM,"key":PEM}: writes {"ca":{name,fingerprint,thumbprint,
 * notAfter},"caDer":b64,"leaf":b64,"host":"..."}, the leaf a server
 * certificate for host signed by the CA, to evaluate with the system's SSL
 * policy (whether the user trusts the CA). */
int32_t meta_mitm_check_ca_v1(const uint8_t *json, size_t length,
    uint8_t *buffer, size_t capacity, size_t *length_out);
int32_t meta_select_v1(meta_handle handle, const uint8_t *group, size_t group_length, const uint8_t *node, size_t node_length);
/* Close connection `id` from meta_snapshot_v1's "connections" (unknown or
 * finished ids are ignored); meta_close_connections_v1 closes them all. */
int32_t meta_close_connection_v1(meta_handle handle, const uint8_t *id, size_t id_length);
/* Delay through proxy `name` (HTTPS to gstatic generate_204, at most
 * timeout_ms); writes milliseconds. Blocks the caller: never call it on the
 * packet path. The outcome also appears in meta_snapshot_v1's "proxies". */
int32_t meta_probe_v1(meta_handle handle, const uint8_t *name, size_t name_length,
    uint32_t timeout_ms, uint32_t *delay_ms);
/* Route test: which rule a domain or address matches and which node it would
 * leave through, without connecting. json: {"target":"example.com",
 * "port":443,"network":"tcp"} (only target required; also an IP or URL).
 * Writes JSON with host, port, network, mode, ip, rule, index, matched, chain
 * and node. Blocks while a rule resolves the name: never on the packet path. */
int32_t meta_test_route_v1(meta_handle handle, const uint8_t *json, size_t length,
    uint8_t *buffer, size_t capacity, size_t *output_length);
/* DNS leak detection as JSON: {"audit":{leaking,findings[]}} for online=0
 * (immediate); with online=1 also "test" (bash.ws: exit, node, matched,
 * verdict, routed and local resolvers). online=1 blocks up to ~30 s: never on the
 * packet path. */
int32_t meta_dns_leak_v1(meta_handle handle, uint32_t online,
    uint8_t *buffer, size_t capacity, size_t *output_length);
int32_t meta_write_packet_v1(meta_handle handle, const uint8_t *packet, size_t length);
int32_t meta_read_packet_v1(meta_handle handle, uint8_t *buffer, size_t capacity, size_t *length);
typedef struct {
    size_t input_queued;
    size_t output_queued;
    uint64_t last_input_age_ms; /* UINT64_MAX until the core dequeues its first packet. */
} meta_packet_queue_stats_v1;
/* Snapshot of the host packet queues. Does not consume packets or change notifications. */
int32_t meta_packet_queues_v1(meta_handle handle, meta_packet_queue_stats_v1 *stats);
enum {
    META_TUNNEL_PACKET_STOPPED = 0,
    META_TUNNEL_PACKET_WAITING = 1,
    META_TUNNEL_PACKET_INGRESS = 2,
    META_TUNNEL_PACKET_MAINTENANCE = 3,
    META_TUNNEL_PACKET_SMOLTCP = 4,
    META_TUNNEL_PACKET_SESSIONS = 5,
    META_TUNNEL_PACKET_REPLIES = 6
};
typedef struct {
    uint64_t last_input_age_ms;   /* UINT64_MAX until the first dequeue. */
    uint64_t last_output_age_ms;  /* UINT64_MAX until the first host reply is queued. */
    uint64_t network_apply_age_ms; /* UINT64_MAX while no update is being applied. */
    uint64_t packet_turns;         /* Iterations entered by the core's packet loop. */
    uint32_t packet_phase;
    uint32_t reserved;
} meta_tunnel_progress_stats_v1;
/* Does not wait for packet or policy locks; returns META_WOULD_BLOCK if the
 * handle registry is busy. The fields are sampled independently. */
int32_t meta_tunnel_progress_v1(meta_handle handle, meta_tunnel_progress_stats_v1 *progress);
/* Write a batch of framed IP packets ([u16_le length][bytes]...) to the core.
 * Packets are validated and enqueued in order. *written receives the number
 * of packets accepted before returning. Returns META_OK when every packet in
 * buffer was accepted, META_WOULD_BLOCK when the core's input queue is full
 * (with *written set to the partial count accepted), or META_ERROR on invalid
 * framing, invalid IP packet, or stopped/invalid handle. */
int32_t meta_write_packets_v1(meta_handle handle, const uint8_t *buffer, size_t length, size_t *written);
/* Read up to max_packets (clamped to 64) queued IP packets into buffer using
 * [u16_le length][bytes]... framing. Sets *length to bytes written and *count
 * to packets written. Returns META_OK if at least one packet was read (or
 * max_packets == 0), META_WOULD_BLOCK if no packet is queued (re-arming
 * packet_ready), or META_BUFFER_TOO_SMALL if the first packet's frame
 * (2 + packet.len()) exceeds capacity (leaving it queued, *length = frame size). */
int32_t meta_read_packets_v1(meta_handle handle, uint8_t *buffer, size_t capacity,
    size_t *length, size_t *count, size_t max_packets);
#ifdef __cplusplus
}
#endif
#endif
