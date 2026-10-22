/*
 * libopenvpn - a small C interface over the OpenVPN 3 Core client API.
 *
 * All structured data crosses this boundary as UTF-8 JSON so that callers
 * (Swift in NulOpenConnect, the privileged helper) can decode it with their
 * own tooling and the ABI stays stable as fields are added.
 *
 * Every function returning `char *` hands ownership to the caller, who must
 * release it with ovpn_string_free(). These functions never return NULL
 * except on allocation failure.
 */

#ifndef LIBOPENVPN_H
#define LIBOPENVPN_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OVPN_API_VERSION 1

void ovpn_string_free(char *string);

/*
 * {"library": "0.1.0", "core": "3.11.8", "platform": "...", "copyright": "...",
 *  "ssl": "OpenSSL 3.5.9 ..."}
 */
char *ovpn_version(void);

/*
 * Resolves a profile on disk into a single inline profile, pulling in files
 * referenced by `ca`, `cert`, `key`, `tls-auth`, ... directives.
 *
 * {"ok": true, "basename": "...", "content": "...", "references": ["..."]}
 * {"ok": false, "status": "MERGE_...", "message": "..."}
 */
char *ovpn_merge_profile_file(const char *path);

/*
 * Parses a profile without connecting. Takes the same JSON object as
 * ovpn_session_create() (only "content" is required) and returns what the
 * profile needs from the user:
 *
 * {"ok": true, "profile_name": "...", "friendly_name": "...",
 *  "autologin": false, "external_pki": false,
 *  "private_key_password_required": false, "allow_password_save": true,
 *  "userlocked_username": "",
 *  "static_challenge": {"text": "...", "echo": false} | null,
 *  "remote": {"host": "...", "port": "1194", "proto": "udp"},
 *  "servers": [{"server": "...", "friendly_name": "..."}]}
 * {"ok": false, "message": "..."}
 */
char *ovpn_eval_profile(const char *config_json);

/*
 * Decodes the cookie of a DYNAMIC_CHALLENGE event.
 *
 * {"ok": true, "challenge": "...", "echo": false, "response_required": true,
 *  "state_id": "..."}
 */
char *ovpn_parse_dynamic_challenge(const char *cookie);

/*
 * A session is a single connection lifetime: create it, call
 * ovpn_session_run() on a dedicated thread, and destroy it after run
 * returns. To connect again (for example after answering a dynamic
 * challenge) create a new session.
 */
typedef struct ovpn_session ovpn_session;

/*
 * Event JSON:
 * {"name": "CONNECTED", "info": "...", "error": false, "fatal": false}
 *
 * CONNECTED events also carry "connection" (see
 * ovpn_session_connection_info()), which includes the proxy's address in
 * proxy mode.
 *
 * Callbacks run on the session's thread. They must not block for long and
 * must not destroy the session.
 */
typedef void (*ovpn_event_callback)(void *context, const char *event_json);
typedef void (*ovpn_log_callback)(void *context, const char *line);

typedef struct ovpn_callbacks {
    void *context;
    ovpn_event_callback on_event;
    ovpn_log_callback on_log;
} ovpn_callbacks;

/*
 * Config JSON (all keys except "content" are optional):
 * {
 *   "content": "<inline .ovpn profile>",
 *   "username": "", "password": "",
 *   "static_challenge_response": "",
 *   "dynamic_challenge_cookie": "", "dynamic_challenge_response": "",
 *   "private_key_password": "",
 *   "server_override": "", "port_override": "", "proto_override": "",
 *   "connect_timeout": 0,
 *   "allow_local_lan_access": false,
 *   "google_dns_fallback": false,
 *   "tun_persist": true,
 *   "compression_mode": "",
 *   "tls_version_min_override": "",
 *   "enable_legacy_algorithms": false,
 *   "disable_client_cert": false,     (connect without a client certificate
 *                                      when the profile has none; otherwise
 *                                      the core asks for external PKI)
 *   "sso_methods": "openurl,webauth,crtext",
 *   "gui_version": "NulOpenConnect 0.1.0",
 *   "peer_info": {"UV_...": "..."},
 *
 *   "mode": "tun",                    ("tun": a utun interface and routes,
 *                                      needs root. "proxy": no interface;
 *                                      the tunnel is reached through a local
 *                                      SOCKS5/HTTP proxy, no root needed)
 *   "proxy": {                        (proxy mode only)
 *     "listen": "127.0.0.1", "port": 1080,   (port 0 picks a free one)
 *     "pac": ""                       (served at /proxy.pac when not empty)
 *   }
 * }
 *
 * On success returns a session and leaves *error_json NULL. On failure
 * returns NULL and, if error_json is not NULL, stores an error object
 * ({"ok": false, "message": "..."}) the caller must free.
 */
ovpn_session *ovpn_session_create(const char *config_json,
                                  ovpn_callbacks callbacks,
                                  char **error_json);

/*
 * Connects and blocks until the session ends.
 *
 * {"ok": true} after a normal disconnect, or
 * {"ok": false, "status": "...", "message": "..."}, where status is the
 * name of the fatal event that ended the session (e.g. "AUTH_FAILED") or a
 * core error code.
 */
char *ovpn_session_run(ovpn_session *session);

/* Thread-safe controls; they may be called from any thread at any time. */
void ovpn_session_stop(ovpn_session *session);
void ovpn_session_pause(ovpn_session *session, const char *reason);
void ovpn_session_resume(ovpn_session *session);
void ovpn_session_reconnect(ovpn_session *session, int seconds);

/*
 * Answers a server "CR_TEXT" challenge (delivered as an INFO event while
 * AUTH_PENDING) without reconnecting.
 */
void ovpn_session_send_cr_response(ovpn_session *session, const char *response);

/*
 * {"defined": true, "user": "...", "server_host": "...", "server_port": "...",
 *  "server_proto": "...", "server_ip": "...", "vpn_ip4": "...",
 *  "vpn_ip6": "...", "vpn_mtu": "...", "gateway4": "...", "gateway6": "...",
 *  "client_ip": "...", "tun_name": "utun5" ("proxy" in proxy mode),
 *  "proxy": {"listen": "127.0.0.1", "port": 1080} | null}
 */
char *ovpn_session_connection_info(ovpn_session *session);

/*
 * {"bytes_in": 0, "bytes_out": 0, "packets_in": 0, "packets_out": 0,
 *  "last_packet_received": -1,
 *  "tun": {"bytes_in": 0, ...}}
 */
char *ovpn_session_stats(ovpn_session *session);

void ovpn_session_destroy(ovpn_session *session);

#ifdef __cplusplus
}
#endif

#endif /* LIBOPENVPN_H */
