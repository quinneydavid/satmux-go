/* satmux app core: carriers to one relay, packet mode and the local HTTPS proxy.
 * Callbacks run on the engine's threads. Strings returned by the library are freed with
 * satmux_string_free. */
#ifndef SATMUX_TUNNEL_H
#define SATMUX_TUNNEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SatmuxTunnel SatmuxTunnel;

/* IP packets for the system. */
typedef void (*satmux_packets_cb)(void *ctx, const uint8_t *const *packets, const size_t *lens, size_t count);
/* JSON events: {"type":"config","config":{...}}, {"type":"config_change",...},
 * {"type":"error","error":"..."}, {"type":"ready","carriers":n}. */
typedef void (*satmux_event_cb)(void *ctx, const char *json);

/* relay_json: {"host":"..","ports":[8444,993,443],"psk":"hex","pin":"hex","proto":5}
 * options_json (may be ""): {"carriers":6,"packetMode":true,"queueLimit":262144,
 *   "handshakeTimeout":20,"maxBackoff":10,"startTimeout":45,"client":"satmux-ios/0.8.3"}
 * Returns NULL on bad input; *error_out (if given) then holds a message. */
SatmuxTunnel *satmux_tunnel_new(const char *relay_json, const char *options_json, void *ctx,
                                satmux_packets_cb packets, satmux_event_cb event, char **error_out);
void satmux_tunnel_start(SatmuxTunnel *t);
void satmux_tunnel_send_packets(SatmuxTunnel *t, const uint8_t *const *packets, const size_t *lens, size_t count);
/* Port of the local HTTPS proxy on 127.0.0.1, or 0. */
uint16_t satmux_tunnel_proxy_start(SatmuxTunnel *t);
/* JSON with the apps' TunnelStats keys. */
char *satmux_tunnel_stats(SatmuxTunnel *t);
void satmux_tunnel_reconnect(SatmuxTunnel *t);
/* Stops and frees; no callback runs after it returns. */
void satmux_tunnel_free(SatmuxTunnel *t);
void satmux_string_free(char *s);
const char *satmux_version(void);

#ifdef __cplusplus
}
#endif
#endif
