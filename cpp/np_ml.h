/*
 * networkpanda - C++ ML engine (C ABI)
 *
 * Built-in, self-contained machine learning for networkpanda:
 *   1. Traffic classifier: random forest prior (trained at startup from embedded
 *      class priors) fused with an online softmax regression head that learns from
 *      weak labels of observed flows (semi-supervised self-training).
 *   2. Device classifier: random forest over fingerprints (vendor / hostname /
 *      service evidence, open ports, TTL, randomized MAC, traffic profile).
 *   3. Streaming anomaly detector: Half-Space Trees + per-dimension EWMA z-scores.
 *
 * Implementation notes:
 *   - C++17, no third-party dependencies, deterministic for a given seed.
 *   - SIMD: AVX2 batch inference when built with -mavx2 (runtime scalar fallback).
 *   - The engine is not internally locked; callers serialise access.
 */
#ifndef NP_ML_H
#define NP_ML_H

#include <stdint.h>

#ifdef __cplusplus
#include <cstddef>
#define NP_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stddef.h>
#include <assert.h>
#define NP_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------- Flow classes ------------------------------ */
enum {
    NP_FLOW_UNKNOWN = 0,
    NP_FLOW_WEB,           /* HTTPS / TLS web browsing, app APIs over TLS */
    NP_FLOW_HTTP,          /* plaintext web */
    NP_FLOW_DNS,           /* DNS lookups (53, DoT/DoH flows often look like TLS) */
    NP_FLOW_SSH,           /* SSH / SFTP */
    NP_FLOW_REMOTE_ACCESS, /* RDP, VNC, Telnet, remote support tools */
    NP_FLOW_FILE_TRANSFER, /* SMB, NFS, FTP, rsync, WebDAV bulk transfers */
    NP_FLOW_STREAMING,     /* video / music streaming */
    NP_FLOW_VOIP,          /* voice / video calls (RTP, STUN, SIP) */
    NP_FLOW_GAMING,        /* online games */
    NP_FLOW_CHAT,          /* messaging / push notifications */
    NP_FLOW_P2P,           /* BitTorrent and peer-to-peer */
    NP_FLOW_SCANNING,      /* port scans / probes / unanswered SYNs */
    NP_FLOW_IOT,           /* IoT telemetry & control (MQTT, CoAP, mDNS, SSDP, vendor clouds) */
    NP_FLOW_EMAIL,         /* SMTP / IMAP / POP3 / submission */
    NP_FLOW_CLASS_COUNT
};

/* ------------------------------ Device classes ----------------------------- */
enum {
    NP_DEV_UNKNOWN = 0,
    NP_DEV_ROUTER,       /* router / gateway / access point / modem */
    NP_DEV_PHONE,        /* smartphone */
    NP_DEV_LAPTOP_PC,    /* laptop, desktop, workstation */
    NP_DEV_TV_MEDIA,     /* smart TV, streaming stick, speaker, media box */
    NP_DEV_IOT,          /* smart home, plugs, sensors, hubs, bulbs */
    NP_DEV_CAMERA,       /* IP camera, doorbell, NVR */
    NP_DEV_PRINTER,      /* printer / scanner / MFP */
    NP_DEV_NAS_SERVER,   /* NAS, home server, media server */
    NP_DEV_GAME_CONSOLE, /* console / handheld */
    NP_DEV_WEARABLE,     /* smart watch / fitness band */
    NP_DEV_CLASS_COUNT
};
#define NP_FLOW_PROBS_LEN NP_FLOW_CLASS_COUNT
#define NP_DEV_PROBS_LEN  NP_DEV_CLASS_COUNT

/* --------------------------- Flow feature vector --------------------------- */
/*
 * Built by the Rust flow tracker. One flow = bidirectional 5-tuple.
 * `server_port` is the well-known / listening side's port (0 if unknown);
 * "fwd" = initiator -> responder, where the responder is the server side.
 */
typedef struct np_flow_features {
    uint8_t  l4_proto;          /* 6 TCP, 17 UDP, 1 ICMP/other */
    uint8_t  has_tls_sni;       /* 1 if a TLS ClientHello with SNI was seen */
    uint8_t  has_http_host;     /* 1 if an HTTP Host header was seen */
    uint8_t  has_dns;           /* 1 if a DNS query was seen */
    uint16_t server_port;       /* 0..65535 */
    uint16_t client_port;       /* 0..65535 */
    uint8_t  tcp_flags_seen;    /* OR of all TCP flags seen in both directions */
    uint8_t  handshake_complete;/* 1 if SYN and SYN-ACK were both seen */
    uint8_t  rst_seen;          /* 1 if RST was seen */
    uint8_t  has_syn_only;      /* 1 if SYN was sent but never answered */
    uint16_t pkt_count;         /* total packets, capped at 65535 */
    uint8_t  ssh_banner;        /* 1 if an SSH banner was seen */
    uint8_t  has_app_name;      /* 1 if SNI/Host/DNS name was extracted */
    uint32_t bytes_total;       /* wire bytes both directions, saturating */
    uint32_t pkts_fwd;          /* initiator -> responder packets */
    uint32_t pkts_rev;          /* responder -> initiator packets */
    uint32_t bytes_fwd;
    uint32_t bytes_rev;
    uint32_t payload_bytes;
    float    duration_s;        /* last_seen - first_seen, seconds */
    float    pkts_per_s;
    float    bytes_per_s;
    float    avg_pkt_size;      /* bytes_total / pkt_count */
    float    fwd_rev_ratio;     /* bytes_fwd / max(1, bytes_rev) */
    float    payload_ratio;     /* payload_bytes / max(1, bytes_total) */
    float    ia_cv;             /* stddev/mean of inter-arrival times (0 if < 3 pkts) */
    float    tls_version;       /* 0 if none; else ClientHello legacy_version as 3.3-style float (0x0303 -> 3.3) */
    uint16_t dns_qtype;         /* query type of first DNS query, 0 if none */
    uint8_t  dns_query_count;   /* number of DNS queries in this flow, capped 255 */
    uint8_t  dns_name_entropy;  /* x10: Shannon entropy of DNS qname (0..80), 0 if none */
    uint8_t  dns_name_len;      /* length of first DNS qname, 0 if none */
    uint8_t  app_known_iot;     /* 1 if app name matched a known IoT/mDNS/SSDP marker */
    uint8_t  app_known_streaming;/* 1 if app name matched a known streaming/CDN marker */
    uint8_t  app_known_chat;    /* 1 if app name matched a known chat/push marker */
    uint8_t  _pad;
} np_flow_features_t;

/* --------------------------- Device observation ---------------------------- */
/*
 * Raw-ish device fingerprint assembled by the Rust scanner / passive discovery.
 * C++ turns strings into keyword evidence features internally.
 */
typedef struct np_device_obs {
    char     vendor[48];         /* OUI vendor string, "" if unknown */
    char     hostname[80];       /* DHCP / mDNS / reverse-DNS name, "" if unknown */
    char     services[192];      /* semicolon separated hints, e.g.
                                    "ssdp:SERVER=Linux/5 UPnP/1.0;mdns:_googlecast._tcp.local;http:Server=nginx" */
    uint16_t open_ports[32];     /* open TCP ports, sorted or unsorted, n_open_ports valid */
    uint8_t  n_open_ports;
    uint8_t  ttl;                /* observed TTL/hop limit from scan or traffic, 0 unknown */
    uint8_t  is_random_mac;      /* 1 if locally administered / randomized MAC */
    uint8_t  have_traffic;       /* 1 if traffic_profile is meaningful; 0 => all zeros */
    float    traffic_profile[8]; /* [0] upload_ratio 0..1
                                    [1] avg_pkt_size/1500 0..1
                                    [2] dns_share 0..1
                                    [3] streaming_share 0..1
                                    [4] iot_port_share 0..1
                                    [5] bytes_per_s / 1e6 (MB/s) 0..100
                                    [6] unique_peers / 50 0..1
                                    [7] new_flows_per_s / 10 0..1 */
} np_device_obs_t;

/* ABI guards: the Rust mirrors in crates/np-core/src/ffi.rs must stay byte-compatible. */
#define NP_FLOW_FEATURES_BYTES 84
#define NP_DEVICE_OBS_BYTES 420
NP_STATIC_ASSERT(sizeof(np_flow_features_t) == NP_FLOW_FEATURES_BYTES,
              "np_flow_features_t ABI drift");
NP_STATIC_ASSERT(sizeof(np_device_obs_t) == NP_DEVICE_OBS_BYTES,
              "np_device_obs_t ABI drift");
/* Field-offset guards mirror the Rust repr(C) mirrors in crates/np-core/src/ffi.rs.
 * Equal-sized field reordering keeps sizeof() green, so every offset the Rust
 * side reads is pinned here. */
#define NP_FF_OFF(f) NP_STATIC_ASSERT(offsetof(np_flow_features_t, f) == NP_FF_OFF_##f, \
                                   "np_flow_features_t field " #f " moved")
#define NP_FF_OFF_l4_proto 0
#define NP_FF_OFF_has_tls_sni 1
#define NP_FF_OFF_has_http_host 2
#define NP_FF_OFF_has_dns 3
#define NP_FF_OFF_server_port 4
#define NP_FF_OFF_client_port 6
#define NP_FF_OFF_tcp_flags_seen 8
#define NP_FF_OFF_handshake_complete 9
#define NP_FF_OFF_rst_seen 10
#define NP_FF_OFF_has_syn_only 11
#define NP_FF_OFF_pkt_count 12
#define NP_FF_OFF_ssh_banner 14
#define NP_FF_OFF_has_app_name 15
#define NP_FF_OFF_bytes_total 16
#define NP_FF_OFF_pkts_fwd 20
#define NP_FF_OFF_pkts_rev 24
#define NP_FF_OFF_bytes_fwd 28
#define NP_FF_OFF_bytes_rev 32
#define NP_FF_OFF_payload_bytes 36
#define NP_FF_OFF_duration_s 40
#define NP_FF_OFF_pkts_per_s 44
#define NP_FF_OFF_bytes_per_s 48
#define NP_FF_OFF_avg_pkt_size 52
#define NP_FF_OFF_fwd_rev_ratio 56
#define NP_FF_OFF_payload_ratio 60
#define NP_FF_OFF_ia_cv 64
#define NP_FF_OFF_tls_version 68
#define NP_FF_OFF_dns_qtype 72
#define NP_FF_OFF_dns_query_count 74
#define NP_FF_OFF_dns_name_entropy 75
#define NP_FF_OFF_dns_name_len 76
#define NP_FF_OFF_app_known_iot 77
#define NP_FF_OFF_app_known_streaming 78
#define NP_FF_OFF_app_known_chat 79
#define NP_FF_OFF__pad 80
NP_FF_OFF(l4_proto); NP_FF_OFF(has_tls_sni); NP_FF_OFF(has_http_host); NP_FF_OFF(has_dns);
NP_FF_OFF(server_port); NP_FF_OFF(client_port); NP_FF_OFF(tcp_flags_seen);
NP_FF_OFF(handshake_complete); NP_FF_OFF(rst_seen); NP_FF_OFF(has_syn_only);
NP_FF_OFF(pkt_count); NP_FF_OFF(ssh_banner); NP_FF_OFF(has_app_name);
NP_FF_OFF(bytes_total); NP_FF_OFF(pkts_fwd); NP_FF_OFF(pkts_rev); NP_FF_OFF(bytes_fwd);
NP_FF_OFF(bytes_rev); NP_FF_OFF(payload_bytes); NP_FF_OFF(duration_s);
NP_FF_OFF(pkts_per_s); NP_FF_OFF(bytes_per_s); NP_FF_OFF(avg_pkt_size);
NP_FF_OFF(fwd_rev_ratio); NP_FF_OFF(payload_ratio); NP_FF_OFF(ia_cv);
NP_FF_OFF(tls_version); NP_FF_OFF(dns_qtype); NP_FF_OFF(dns_query_count);
NP_FF_OFF(dns_name_entropy); NP_FF_OFF(dns_name_len); NP_FF_OFF(app_known_iot);
NP_FF_OFF(app_known_streaming); NP_FF_OFF(app_known_chat); NP_FF_OFF(_pad);
#define NP_DO_OFF(f) NP_STATIC_ASSERT(offsetof(np_device_obs_t, f) == NP_DO_OFF_##f, \
                                   "np_device_obs_t field " #f " moved")
#define NP_DO_OFF_vendor 0
#define NP_DO_OFF_hostname 48
#define NP_DO_OFF_services 128
#define NP_DO_OFF_open_ports 320
#define NP_DO_OFF_n_open_ports 384
#define NP_DO_OFF_ttl 385
#define NP_DO_OFF_is_random_mac 386
#define NP_DO_OFF_have_traffic 387
#define NP_DO_OFF_traffic_profile 388
NP_DO_OFF(vendor); NP_DO_OFF(hostname); NP_DO_OFF(services); NP_DO_OFF(open_ports);
NP_DO_OFF(n_open_ports); NP_DO_OFF(ttl); NP_DO_OFF(is_random_mac);
NP_DO_OFF(have_traffic); NP_DO_OFF(traffic_profile);

typedef struct np_ml_engine np_ml_engine_t;
typedef struct np_anomaly np_anomaly_t;

/* ------------------------------- Engine ------------------------------------ */

/* Create an engine and train the embedded-prior forests (deterministic for a seed).
 * Returns NULL on allocation failure. Training must stay under ~500 ms. */
np_ml_engine_t *np_ml_new(uint32_t seed);
void np_ml_free(np_ml_engine_t *e);

/* Infer the class for one flow. Returns class id (argmax); probs may be NULL,
 * otherwise probs[NP_FLOW_CLASS_COUNT] is filled (sums to 1, may include smoothing). */
int np_ml_classify_flow(np_ml_engine_t *e, const np_flow_features_t *f, float *probs);

/* Online adaptation: feed a (weakly) labelled flow. label must be a valid flow class.
 * weight in (0, 1]; uses SGD on the softmax head. Safe to call for every flow. */
void np_ml_observe_flow(np_ml_engine_t *e, const np_flow_features_t *f, int label, float weight);

/* Heuristic weak labeller used for self-training. Returns a flow class id, or -1
 * when the evidence is too weak to be trusted. conf (optional) is set to 0..1. */
int np_ml_weak_flow_label(const np_flow_features_t *f, float *conf);

/* Batch inference (SIMD path when available). n >= 0; out_labels[n]; out_probs optional,
 * n * NP_FLOW_CLASS_COUNT floats. Returns 0 on success, -1 on bad args. */
int np_ml_classify_flows_batch(np_ml_engine_t *e, const np_flow_features_t *f, int n,
                               int *out_labels, float *out_probs);

/* Infer the device class from a fingerprint. Returns class id (argmax; may be
 * NP_DEV_UNKNOWN when confidence is too low). probs may be NULL, otherwise
 * probs[NP_DEV_CLASS_COUNT] filled. */
int np_ml_classify_device(np_ml_engine_t *e, const np_device_obs_t *obs, float *probs);

/* --------------------------- Streaming anomaly ----------------------------- */
/*
 * Per-device streaming anomaly detector. Call np_anomaly_update once per tick
 * with a feature vector in a FIXED layout of 8 non-negative values:
 *   [0] bytes/s / 1e6          [1] packets/s / 1000
 *   [2] unique destinations/10 [3] unique dst ports/10
 *   [4] syn_only_ratio 0..1    [5] dns queries/10s / 50
 *   [6] upload_ratio 0..1      [7] new flows/10s / 50
 * Score is in [0,1]. Cold start (first 20 updates) keeps scores <= 0.45.
 */
np_anomaly_t *np_anomaly_new(int dims, uint32_t seed);
void np_anomaly_free(np_anomaly_t *a);
float np_anomaly_update(np_anomaly_t *a, const float *x);
float np_anomaly_score_only(const np_anomaly_t *a, const float *x);

/* --------------------------------- Misc ------------------------------------ */
const char *np_ml_flow_class_name(int cls);   /* static string, never NULL */
const char *np_ml_device_class_name(int cls); /* static string, never NULL */
const char *np_ml_version(void);

typedef struct np_ml_stats {
    uint64_t flow_infer_ns;
    uint64_t flow_infer_count;
    uint64_t device_infer_ns;
    uint64_t device_infer_count;
    uint64_t anomaly_updates;
    uint64_t flow_online_updates;
    uint64_t forest_nodes;
    uint32_t flow_trees;
    uint32_t device_trees;
    float    flow_train_acc;     /* held-out synthetic accuracy at engine creation */
    float    device_train_acc;   /* held-out synthetic accuracy at engine creation */
    uint32_t simd_enabled;       /* 1 if AVX2 batch path is compiled in */
    uint32_t anomaly_detectors;  /* currently allocated (live) detectors */
} np_ml_stats_t;

void np_ml_stats(np_ml_engine_t *e, np_ml_stats_t *out);

typedef struct np_ml_bench {
    double flow_ops_per_sec;
    double flow_ns_per_op;
    double batch_flow_ops_per_sec;
    double device_ops_per_sec;
    double anomaly_ops_per_sec;
    double anomaly_score_ops_per_sec;
    double simd_speedup;          /* batch vs scalar-equivalent, 0 if no SIMD */
    float  flow_train_acc;
    float  device_train_acc;
    float  anomaly_attack_score;  /* mean score on injected outlier vectors */
    float  anomaly_normal_score;  /* mean score on normal vectors after warmup */
    int    flow_batch_matches_scalar; /* 1 if SIMD batch labels == scalar labels */
    int    simd_enabled;
} np_ml_bench_t;

/* Full built-in verification + benchmark. Returns 0 on success, non-zero on failure
 * (accuracy thresholds, SIMD mismatch, NaN). Fills out when non-NULL. Keep < 3 s. */
int np_ml_self_test(np_ml_bench_t *out);

#ifdef __cplusplus
}
#endif

#endif /* NP_ML_H */
