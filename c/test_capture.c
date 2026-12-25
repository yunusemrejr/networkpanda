/*
 * Standalone tests for c/np_capture.c.
 *
 * Build:
 *   gcc -std=c11 -O2 -Wall -Wextra -Werror c/np_capture.c c/test_capture.c \
 *       -o /tmp/test_capture
 * Run:
 *   /tmp/test_capture [optional-real.pcap]
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "np_capture.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------------- */
/* Test harness                                                              */
/* ------------------------------------------------------------------------- */

static int g_checks = 0;
static int g_fail = 0;
static int g_groups = 0;
static int g_groups_passed = 0;

#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            g_fail++;                                                          \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);                      \
            printf(__VA_ARGS__);                                               \
            printf("\n");                                                      \
        }                                                                      \
    } while (0)

#define RUN_GROUP(fn)                                                          \
    do {                                                                       \
        int before_ = g_fail;                                                  \
        fn();                                                                  \
        g_groups++;                                                            \
        if (g_fail == before_) {                                               \
            g_groups_passed++;                                                 \
            printf("[PASS] %s\n", #fn);                                        \
        } else {                                                               \
            printf("[FAIL] %s\n", #fn);                                        \
        }                                                                      \
    } while (0)

/* ------------------------------------------------------------------------- */
/* Programmatic packet builder                                               */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint8_t d[8192];
    uint32_t n;
} buf_t;

static void b_init(buf_t *b)
{
    b->n = 0;
}

static void b_u8(buf_t *b, uint8_t v)
{
    if (b->n < sizeof(b->d))
        b->d[b->n++] = v;
}

static void b_bytes(buf_t *b, const void *p, size_t n)
{
    if (b->n + n > sizeof(b->d))
        n = sizeof(b->d) - b->n;
    memcpy(b->d + b->n, p, n);
    b->n += (uint32_t)n;
}

static void b_be16(buf_t *b, uint16_t v)
{
    b_u8(b, (uint8_t)(v >> 8));
    b_u8(b, (uint8_t)v);
}

static void b_be24(buf_t *b, uint32_t v)
{
    b_u8(b, (uint8_t)(v >> 16));
    b_u8(b, (uint8_t)(v >> 8));
    b_u8(b, (uint8_t)v);
}

static void b_be32(buf_t *b, uint32_t v)
{
    b_u8(b, (uint8_t)(v >> 24));
    b_u8(b, (uint8_t)(v >> 16));
    b_u8(b, (uint8_t)(v >> 8));
    b_u8(b, (uint8_t)v);
}

static void b_le32(buf_t *b, uint32_t v)
{
    b_u8(b, (uint8_t)v);
    b_u8(b, (uint8_t)(v >> 8));
    b_u8(b, (uint8_t)(v >> 16));
    b_u8(b, (uint8_t)(v >> 24));
}

static void b_patch_be16(buf_t *b, uint32_t off, uint16_t v)
{
    if (off + 2 <= sizeof(b->d)) {
        b->d[off] = (uint8_t)(v >> 8);
        b->d[off + 1] = (uint8_t)v;
    }
}

static const uint8_t MAC_DST[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t MAC_SRC[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t MAC_BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static const uint8_t MAC_MCAST[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
static const uint8_t MAC_ZERO[6] = {0, 0, 0, 0, 0, 0};
static const uint8_t IP_SRC[4] = {10, 0, 0, 1};
static const uint8_t IP_DST[4] = {10, 0, 0, 2};

static void put_eth(buf_t *b, const uint8_t *dst, const uint8_t *src,
                    uint16_t etype)
{
    b_bytes(b, dst, 6);
    b_bytes(b, src, 6);
    b_be16(b, etype);
}

static uint32_t start_ipv4(buf_t *b, const uint8_t *src, const uint8_t *dst,
                           uint8_t proto, uint8_t ttl, uint16_t frag)
{
    uint8_t h[20];
    uint32_t off = b->n;
    memset(h, 0, sizeof(h));
    h[0] = 0x45;
    h[6] = (uint8_t)(frag >> 8);
    h[7] = (uint8_t)frag;
    h[8] = ttl;
    h[9] = proto;
    memcpy(h + 12, src, 4);
    memcpy(h + 16, dst, 4);
    b_bytes(b, h, sizeof(h));
    return off;
}

static void finish_ipv4(buf_t *b, uint32_t off)
{
    b_patch_be16(b, off + 2, (uint16_t)(b->n - off));
}

static uint32_t start_ipv6(buf_t *b, const uint8_t *src, const uint8_t *dst,
                           uint8_t next, uint8_t hop)
{
    uint8_t h[40];
    uint32_t off = b->n;
    memset(h, 0, sizeof(h));
    h[0] = 0x60;
    h[6] = next;
    h[7] = hop;
    memcpy(h + 8, src, 16);
    memcpy(h + 24, dst, 16);
    b_bytes(b, h, sizeof(h));
    return off;
}

static void finish_ipv6(buf_t *b, uint32_t off)
{
    b_patch_be16(b, off + 4, (uint16_t)(b->n - off - 40));
}

static void put_tcp(buf_t *b, uint16_t sp, uint16_t dp, uint32_t seq,
                    uint32_t ack, uint8_t flags, uint16_t win,
                    const uint8_t *pl, uint32_t plen)
{
    uint8_t h[20];
    memset(h, 0, sizeof(h));
    h[0] = (uint8_t)(sp >> 8);
    h[1] = (uint8_t)sp;
    h[2] = (uint8_t)(dp >> 8);
    h[3] = (uint8_t)dp;
    h[4] = (uint8_t)(seq >> 24);
    h[5] = (uint8_t)(seq >> 16);
    h[6] = (uint8_t)(seq >> 8);
    h[7] = (uint8_t)seq;
    h[8] = (uint8_t)(ack >> 24);
    h[9] = (uint8_t)(ack >> 16);
    h[10] = (uint8_t)(ack >> 8);
    h[11] = (uint8_t)ack;
    h[12] = 0x50;
    h[13] = flags;
    h[14] = (uint8_t)(win >> 8);
    h[15] = (uint8_t)win;
    b_bytes(b, h, sizeof(h));
    if (plen > 0)
        b_bytes(b, pl, plen);
}

static void put_udp(buf_t *b, uint16_t sp, uint16_t dp, const uint8_t *pl,
                    uint32_t plen)
{
    uint8_t h[8];
    uint16_t ulen = (uint16_t)(8 + plen);
    h[0] = (uint8_t)(sp >> 8);
    h[1] = (uint8_t)sp;
    h[2] = (uint8_t)(dp >> 8);
    h[3] = (uint8_t)dp;
    h[4] = (uint8_t)(ulen >> 8);
    h[5] = (uint8_t)ulen;
    h[6] = 0;
    h[7] = 0;
    b_bytes(b, h, sizeof(h));
    if (plen > 0)
        b_bytes(b, pl, plen);
}

static void build_tcp_ipv4(buf_t *b, uint16_t sp, uint16_t dp,
                           const uint8_t *pl, uint32_t plen, uint8_t flags)
{
    uint32_t ip;
    b_init(b);
    put_eth(b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(b, IP_SRC, IP_DST, 6, 64, 0);
    put_tcp(b, sp, dp, 100, 200, flags, 65535, pl, plen);
    finish_ipv4(b, ip);
}

static void build_udp_ipv4(buf_t *b, uint16_t sp, uint16_t dp,
                           const uint8_t *pl, uint32_t plen)
{
    uint32_t ip;
    b_init(b);
    put_eth(b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(b, IP_SRC, IP_DST, 17, 64, 0);
    put_udp(b, sp, dp, pl, plen);
    finish_ipv4(b, ip);
}

/* --- DNS helpers --------------------------------------------------------- */

static void put_dns_name(buf_t *b, const char *name)
{
    const char *p = name;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l > 63)
            l = 63;
        b_u8(b, (uint8_t)l);
        b_bytes(b, p, l);
        if (!dot)
            break;
        p = dot + 1;
    }
    b_u8(b, 0);
}

static uint32_t build_dns_query(uint8_t *out, uint16_t id, const char *name,
                                uint16_t qtype)
{
    buf_t b;
    b_init(&b);
    b_be16(&b, id);
    b_be16(&b, 0x0100); /* RD */
    b_be16(&b, 1);
    b_be16(&b, 0);
    b_be16(&b, 0);
    b_be16(&b, 0);
    put_dns_name(&b, name);
    b_be16(&b, qtype);
    b_be16(&b, 1);
    memcpy(out, b.d, b.n);
    return b.n;
}

static uint32_t build_dns_response(uint8_t *out, uint16_t id, const char *name,
                                   uint16_t qtype)
{
    buf_t b;
    b_init(&b);
    b_be16(&b, id);
    b_be16(&b, 0x8180); /* QR=1, RD, RA */
    b_be16(&b, 1);
    b_be16(&b, 0);
    b_be16(&b, 0);
    b_be16(&b, 0);
    put_dns_name(&b, name);
    b_be16(&b, qtype);
    b_be16(&b, 1);
    memcpy(out, b.d, b.n);
    return b.n;
}

/* --- TLS ClientHello builder -------------------------------------------- */

static uint32_t build_tls_clienthello(uint8_t *out, const char *sni,
                                      uint16_t version)
{
    buf_t body, ext, ed, hs, rec;
    uint32_t i;

    b_init(&body);
    b_be16(&body, version);
    for (i = 0; i < 32; i++)
        b_u8(&body, (uint8_t)(i * 7 + 1));
    b_u8(&body, 0);    /* session id length */
    b_be16(&body, 2);  /* cipher suites length */
    b_be16(&body, 0x1301);
    b_u8(&body, 1);    /* compression methods length */
    b_u8(&body, 0);

    b_init(&ext);
    if (sni != NULL) {
        size_t sl = strlen(sni);
        b_init(&ed);
        b_be16(&ed, (uint16_t)(1 + 2 + sl));
        b_u8(&ed, 0); /* host_name */
        b_be16(&ed, (uint16_t)sl);
        b_bytes(&ed, sni, sl);
        b_be16(&ext, 0x0000);
        b_be16(&ext, (uint16_t)ed.n);
        b_bytes(&ext, ed.d, ed.n);
    }
    b_be16(&body, (uint16_t)ext.n);
    if (ext.n > 0)
        b_bytes(&body, ext.d, ext.n);

    b_init(&hs);
    b_u8(&hs, 1); /* ClientHello */
    b_be24(&hs, body.n);
    b_bytes(&hs, body.d, body.n);

    b_init(&rec);
    b_u8(&rec, 0x16);
    b_u8(&rec, 0x03);
    b_u8(&rec, 0x01);
    b_be16(&rec, (uint16_t)hs.n);
    b_bytes(&rec, hs.d, hs.n);
    memcpy(out, rec.d, rec.n);
    return rec.n;
}

/* ------------------------------------------------------------------------- */
/* Parsed-packet sanity helper                                               */
/* ------------------------------------------------------------------------- */

static void check_sane(const np_packet_t *p)
{
    CHECK(p->app_kind <= NP_APP_MDNS, "app_kind=%u", (unsigned)p->app_kind);
    CHECK(memchr(p->app_data, '\0', sizeof(p->app_data)) != NULL,
          "app_data not NUL terminated");
    CHECK(memchr(p->app_extra, '\0', sizeof(p->app_extra)) != NULL,
          "app_extra not NUL terminated");
    CHECK(p->ip_version == 0 || p->ip_version == 4 || p->ip_version == 6,
          "ip_version=%u", (unsigned)p->ip_version);
    if (p->ip_version == 0) {
        CHECK(p->eth_type == 0x0806, "non-IP eth_type=0x%04x",
              (unsigned)p->eth_type);
        CHECK(p->l4_proto == 0, "ARP l4_proto=%u", (unsigned)p->l4_proto);
        CHECK(p->src_port == 0 && p->dst_port == 0, "ARP ports nonzero");
        CHECK(p->payload_len == 0, "ARP payload_len=%u",
              (unsigned)p->payload_len);
    } else if (p->ip_version == 4) {
        CHECK(p->eth_type == 0x0800, "IPv4 eth_type=0x%04x",
              (unsigned)p->eth_type);
    } else {
        CHECK(p->eth_type == 0x86dd, "IPv6 eth_type=0x%04x",
              (unsigned)p->eth_type);
    }
    if (p->l4_proto != 6 && p->l4_proto != 17) {
        CHECK(p->src_port == 0 && p->dst_port == 0,
              "proto %u has ports %u/%u", (unsigned)p->l4_proto,
              (unsigned)p->src_port, (unsigned)p->dst_port);
    }
    if (p->l4_proto == 0)
        CHECK(p->payload_len == 0, "l4_proto=0 payload_len=%u",
              (unsigned)p->payload_len);
}

/* ------------------------------------------------------------------------- */
/* Parser tests                                                              */
/* ------------------------------------------------------------------------- */

static void test_tls_sni(void)
{
    buf_t b;
    uint8_t hello[1024];
    uint32_t hlen;
    np_packet_t p;
    int r;

    hlen = build_tls_clienthello(hello, "Secure.Example.COM", 0x0303);
    build_tcp_ipv4(&b, 54321, 443, hello, hlen, NP_TCP_ACK | NP_TCP_PSH);
    r = np_parse_ethernet(b.d, b.n, 1234567890123ull, &p);
    CHECK(r == 1, "TLS frame ret=%d", r);
    CHECK(p.ts_ns == 1234567890123ull, "ts copied");
    CHECK(p.caplen == b.n && p.wirelen == b.n, "caplen/wirelen");
    CHECK(p.eth_type == 0x0800, "eth_type");
    CHECK(p.ip_version == 4 && p.l4_proto == 6, "ip/tcp");
    CHECK(p.ttl == 64, "ttl");
    CHECK(memcmp(p.src_ip, IP_SRC, 4) == 0 &&
          memcmp(p.dst_ip, IP_DST, 4) == 0, "IPs");
    CHECK(p.src_port == 54321 && p.dst_port == 443, "ports");
    CHECK(p.tcp_seq == 100 && p.tcp_ack == 200, "seq/ack");
    CHECK(p.tcp_flags == (NP_TCP_ACK | NP_TCP_PSH), "flags=0x%02x",
          (unsigned)p.tcp_flags);
    CHECK(p.tcp_window == 65535, "window");
    CHECK(p.payload_len == hlen, "payload_len=%u vs %u",
          (unsigned)p.payload_len, (unsigned)hlen);
    CHECK(p.tls_version == 0x0303, "tls_version=0x%04x",
          (unsigned)p.tls_version);
    CHECK(p.app_kind == NP_APP_TLS_SNI, "app_kind=%u",
          (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "secure.example.com") == 0, "sni='%s'",
          p.app_data);

    /* Incomplete ClientHello in this segment: skipped silently. */
    r = np_parse_ethernet(b.d, b.n - 10, 1, &p);
    CHECK(r == 1, "truncated TLS still IP packet ret=%d", r);
    CHECK(p.app_kind == NP_APP_NONE, "truncated TLS app_kind=%u",
          (unsigned)p.app_kind);
    CHECK(p.tls_version == 0, "truncated TLS version=0x%04x",
          (unsigned)p.tls_version);

    /* Long SNI is capped at 127 chars. */
    {
        char longname[260];
        memset(longname, 'A', 200);
        longname[0] = 'h';
        longname[200] = '\0';
        hlen = build_tls_clienthello(hello, longname, 0x0303);
        build_tcp_ipv4(&b, 40000, 443, hello, hlen, NP_TCP_ACK);
        r = np_parse_ethernet(b.d, b.n, 1, &p);
        CHECK(r == 1 && p.app_kind == NP_APP_TLS_SNI, "long SNI parsed");
        CHECK(strlen(p.app_data) == 127, "long SNI len=%zu",
              strlen(p.app_data));
    }
}

static void test_dns_udp_tcp(void)
{
    buf_t b;
    uint8_t q[512], resp[512];
    uint32_t qlen, rlen;
    np_packet_t p;
    int r;

    qlen = build_dns_query(q, 0x1234, "Example.COM", 28);
    build_udp_ipv4(&b, 55555, 53, q, qlen);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "DNS ret=%d", r);
    CHECK(p.l4_proto == 17 && p.src_port == 55555 && p.dst_port == 53,
          "DNS ports");
    CHECK(p.payload_len == qlen, "DNS payload_len");
    CHECK(p.app_kind == NP_APP_DNS_QUERY, "DNS app_kind=%u",
          (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "example.com") == 0, "qname='%s'", p.app_data);
    CHECK(p.dns_qtype == 28, "qtype=%u", (unsigned)p.dns_qtype);
    CHECK(p.dns_is_response == 0, "dns_is_response=%u",
          (unsigned)p.dns_is_response);
    check_sane(&p);

    rlen = build_dns_response(resp, 0x1234, "example.com", 1);
    build_udp_ipv4(&b, 53, 55555, resp, rlen);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "DNS response ret=%d", r);
    CHECK(p.dns_is_response == 1, "dns_is_response=1");
    CHECK(p.app_kind == NP_APP_NONE, "DNS response app_kind=%u",
          (unsigned)p.app_kind);
    CHECK(p.dns_qtype == 1, "DNS response qtype=%u",
          (unsigned)p.dns_qtype);
    CHECK(p.dns_txid == 0x1234, "DNS response txid=0x%04x",
          (unsigned)p.dns_txid);
    CHECK(p.dns_rcode == 0, "DNS response rcode=%u",
          (unsigned)p.dns_rcode);
    CHECK(strcmp(p.app_data, "example.com") == 0,
          "DNS response qname='%s'", p.app_data);

    /* DNS NXDOMAIN response (RCODE=3) */
    {
        uint8_t nxd[512];
        uint32_t nlen = build_dns_response(nxd, 0x5678, "missing.example", 1);
        nxd[3] = (uint8_t)((nxd[3] & 0xf0u) | 3u);
        build_udp_ipv4(&b, 53, 55556, nxd, nlen);
        r = np_parse_ethernet(b.d, b.n, 2, &p);
        CHECK(r == 1 && p.dns_is_response == 1 && p.dns_txid == 0x5678 &&
              p.dns_rcode == 3 && strcmp(p.app_data, "missing.example") == 0,
              "DNS NXDOMAIN parsed txid=0x%04x rcode=%u name='%s'",
              (unsigned)p.dns_txid, (unsigned)p.dns_rcode, p.app_data);
    }

    /* TLS 1.3 ClientHello (supported_versions 0x002b + GREASE) & ServerHello cipher */
    {
        buf_t exts, body, hs, rec;
        const char *host = "api.tls13.example";
        size_t slen = strlen(host);
        b_init(&exts);
        /* SNI extension (0x0000) */
        b_be16(&exts, 0x0000);
        b_be16(&exts, (uint16_t)(slen + 5));
        b_be16(&exts, (uint16_t)(slen + 3));
        b_u8(&exts, 0);
        b_be16(&exts, (uint16_t)slen);
        b_bytes(&exts, host, slen);
        /* supported_versions extension (0x002b): GREASE 0x4a4a + TLS 1.3 0x0304 + TLS 1.2 0x0303 */
        b_be16(&exts, 0x002b);
        b_be16(&exts, 7);
        b_u8(&exts, 6);
        b_be16(&exts, 0x4a4a);
        b_be16(&exts, 0x0304);
        b_be16(&exts, 0x0303);

        b_init(&body);
        b_be16(&body, 0x0303); /* legacy_version TLS 1.2 */
        for (int i = 0; i < 32; i++) b_u8(&body, (uint8_t)i);
        b_u8(&body, 0);        /* session id len */
        b_be16(&body, 2);      /* cipher suites */
        b_be16(&body, 0x1301);
        b_u8(&body, 1); b_u8(&body, 0); /* compression */
        b_be16(&body, (uint16_t)exts.n);
        b_bytes(&body, exts.d, exts.n);

        b_init(&hs);
        b_u8(&hs, 0x01);
        b_be24(&hs, body.n);
        b_bytes(&hs, body.d, body.n);
        b_init(&rec);
        b_u8(&rec, 0x16); b_u8(&rec, 0x03); b_u8(&rec, 0x01);
        b_be16(&rec, (uint16_t)hs.n);
        b_bytes(&rec, hs.d, hs.n);

        build_tcp_ipv4(&b, 41234, 443, rec.d, rec.n, NP_TCP_ACK | NP_TCP_PSH);
        r = np_parse_ethernet(b.d, b.n, 3, &p);
        CHECK(r == 1 && p.app_kind == NP_APP_TLS_SNI &&
              strcmp(p.app_data, "api.tls13.example") == 0 &&
              p.tls_version == 0x0304 && p.tls_handshake_type == 1,
              "TLS 1.3 ClientHello ver=0x%04x ht=%u sni='%s'",
              (unsigned)p.tls_version, (unsigned)p.tls_handshake_type, p.app_data);

        /* ServerHello selecting TLS_AES_256_GCM_SHA384 (0x1302) + TLS 1.3 (0x0304) */
        b_init(&exts);
        b_be16(&exts, 0x002b);
        b_be16(&exts, 2);
        b_be16(&exts, 0x0304);
        b_init(&body);
        b_be16(&body, 0x0303);
        for (int i = 0; i < 32; i++) b_u8(&body, (uint8_t)(i + 1));
        b_u8(&body, 0);        /* session id len */
        b_be16(&body, 0x1302); /* selected cipher */
        b_u8(&body, 0);        /* compression */
        b_be16(&body, (uint16_t)exts.n);
        b_bytes(&body, exts.d, exts.n);
        b_init(&hs);
        b_u8(&hs, 0x02);
        b_be24(&hs, body.n);
        b_bytes(&hs, body.d, body.n);
        b_init(&rec);
        b_u8(&rec, 0x16); b_u8(&rec, 0x03); b_u8(&rec, 0x03);
        b_be16(&rec, (uint16_t)hs.n);
        b_bytes(&rec, hs.d, hs.n);
        build_tcp_ipv4(&b, 443, 41234, rec.d, rec.n, NP_TCP_ACK | NP_TCP_PSH);
        r = np_parse_ethernet(b.d, b.n, 4, &p);
        CHECK(r == 1 && p.tls_handshake_type == 2 && p.tls_version == 0x0304 &&
              p.tls_cipher == 0x1302,
              "TLS 1.3 ServerHello ver=0x%04x cipher=0x%04x ht=%u",
              (unsigned)p.tls_version, (unsigned)p.tls_cipher, (unsigned)p.tls_handshake_type);
    }

    /* DNS over TCP with 2-byte length prefix. */
    {
        uint8_t tcpbuf[600];
        tcpbuf[0] = (uint8_t)(qlen >> 8);
        tcpbuf[1] = (uint8_t)qlen;
        memcpy(tcpbuf + 2, q, qlen);
        build_tcp_ipv4(&b, 40000, 53, tcpbuf, qlen + 2, NP_TCP_ACK);
        r = np_parse_ethernet(b.d, b.n, 1, &p);
        CHECK(r == 1 && p.app_kind == NP_APP_DNS_QUERY,
              "TCP DNS parsed kind=%u", (unsigned)p.app_kind);
        CHECK(strcmp(p.app_data, "example.com") == 0 &&
              p.dns_qtype == 28, "TCP DNS qname/qtype");
    }
}

static void test_http_request(void)
{
    const char *req =
        "GET /index.html HTTP/1.1\r\n"
        "Host: Example.COM:8080\r\n"
        "User-Agent: PandaTest/1.0\r\n"
        "Accept: */*\r\n"
        "\r\n";
    buf_t b;
    np_packet_t p;
    int r;

    build_tcp_ipv4(&b, 40000, 8080, (const uint8_t *)req, (uint32_t)strlen(req),
                   NP_TCP_PSH | NP_TCP_ACK);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "HTTP req ret=%d", r);
    CHECK(p.app_kind == NP_APP_HTTP_HOST, "HTTP req kind=%u",
          (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "example.com") == 0, "Host='%s'", p.app_data);
    CHECK(strcmp(p.app_extra, "PandaTest/1.0") == 0, "UA='%s'",
          p.app_extra);

    /* Header names are case-insensitive, trailing dot stripped. */
    {
        const char *req2 = "POST /x HTTP/1.0\r\nhost: example.org.:443\r\n"
                           "user-agent: Odd/1\r\n\r\n";
        build_tcp_ipv4(&b, 40000, 9000, (const uint8_t *)req2,
                       (uint32_t)strlen(req2), NP_TCP_ACK);
        r = np_parse_ethernet(b.d, b.n, 1, &p);
        CHECK(r == 1 && p.app_kind == NP_APP_HTTP_HOST, "HTTP req2");
        CHECK(strcmp(p.app_data, "example.org") == 0, "Host2='%s'",
              p.app_data);
        CHECK(strcmp(p.app_extra, "Odd/1") == 0, "UA2='%s'", p.app_extra);
    }

    /* Oversized Host/UA are bounded and NUL-terminated. */
    {
        char big[600];
        size_t off = (size_t)snprintf(big, sizeof(big),
                                      "GET / HTTP/1.1\r\nHost: ");
        memset(big + off, 'a', 200);
        off += 200;
        off += (size_t)snprintf(big + off, sizeof(big) - off,
                                ".com\r\nUser-Agent: ");
        memset(big + off, 'b', 200);
        off += 200;
        off += (size_t)snprintf(big + off, sizeof(big) - off, "\r\n\r\n");
        build_tcp_ipv4(&b, 40000, 80, (const uint8_t *)big, (uint32_t)off,
                       NP_TCP_ACK);
        r = np_parse_ethernet(b.d, b.n, 1, &p);
        CHECK(r == 1 && p.app_kind == NP_APP_HTTP_HOST, "big HTTP");
        CHECK(strlen(p.app_data) == 127, "big Host len=%zu",
              strlen(p.app_data));
        CHECK(strlen(p.app_extra) == 95, "big UA len=%zu",
              strlen(p.app_extra));
    }
}

static void test_http_response(void)
{
    const char *resp =
        "HTTP/1.1 200 OK\r\n"
        "Date: Mon, 01 Jan 2024 00:00:00 GMT\r\n"
        "Server: nginx/1.24.0 (TestOS)\r\n"
        "X-Powered-By: PHP/8.2\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
    buf_t b;
    np_packet_t p;
    int r;

    /* Non-standard port: parsed anyway because of payload prefix. */
    build_tcp_ipv4(&b, 9001, 80, (const uint8_t *)resp,
                   (uint32_t)strlen(resp), NP_TCP_ACK);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "HTTP resp ret=%d", r);
    CHECK(p.app_kind == NP_APP_HTTP_SERVER, "HTTP resp kind=%u",
          (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "nginx/1.24.0 (TestOS)") == 0, "Server='%s'",
          p.app_data);
    CHECK(strcmp(p.app_extra, "PHP/8.2") == 0, "XPB='%s'", p.app_extra);

    build_tcp_ipv4(&b, 12345, 7000, (const uint8_t *)resp,
                   (uint32_t)strlen(resp), NP_TCP_ACK);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_HTTP_SERVER,
          "HTTP resp nonstandard port");
}

static void test_rtsp_and_ssh(void)
{
    const char *rtsp =
        "RTSP/1.0 200 OK\r\n"
        "CSeq: 1\r\n"
        "Server: Live555 Streaming Media v2020\r\n"
        "\r\n";
    const char *ssh = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n";
    buf_t b;
    np_packet_t p;
    int r;

    build_tcp_ipv4(&b, 50000, 554, (const uint8_t *)rtsp,
                   (uint32_t)strlen(rtsp), NP_TCP_ACK);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "RTSP ret=%d", r);
    CHECK(p.app_kind == NP_APP_RTSP_SERVER, "RTSP kind=%u",
          (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "Live555 Streaming Media v2020") == 0,
          "RTSP Server='%s'", p.app_data);

    build_tcp_ipv4(&b, 2222, 22, (const uint8_t *)ssh,
                   (uint32_t)strlen(ssh), NP_TCP_ACK);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "SSH ret=%d", r);
    CHECK(p.app_kind == NP_APP_SSH_BANNER, "SSH kind=%u",
          (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3") == 0,
          "SSH banner='%s'", p.app_data);
}

static void test_dhcp(void)
{
    buf_t b, d;
    uint8_t zero[236];
    const char *host = "panda-host";
    const char *vendor = "udhcp 1.36.1";
    np_packet_t p;
    int r;

    b_init(&d);
    memset(zero, 0, sizeof(zero));
    b_bytes(&d, zero, sizeof(zero));
    d.d[0] = 1; /* BOOTREQUEST */
    d.d[1] = 1; /* Ethernet */
    d.d[2] = 6; /* hlen */
    b_u8(&d, 0x63);
    b_u8(&d, 0x82);
    b_u8(&d, 0x53);
    b_u8(&d, 0x63);
    b_u8(&d, 53);
    b_u8(&d, 1);
    b_u8(&d, 1);
    b_u8(&d, 12);
    b_u8(&d, (uint8_t)strlen(host));
    b_bytes(&d, host, strlen(host));
    b_u8(&d, 60);
    b_u8(&d, (uint8_t)strlen(vendor));
    b_bytes(&d, vendor, strlen(vendor));
    b_u8(&d, 0);   /* pad */
    b_u8(&d, 255); /* end */

    build_udp_ipv4(&b, 68, 67, d.d, d.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "DHCP ret=%d", r);
    CHECK(p.app_kind == NP_APP_DHCP, "DHCP kind=%u", (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "panda-host") == 0, "DHCP host='%s'",
          p.app_data);
    CHECK(strcmp(p.app_extra, "udhcp 1.36.1") == 0, "DHCP vendor='%s'",
          p.app_extra);

    /* Bad magic cookie: no DHCP app. */
    d.d[236] = 0;
    build_udp_ipv4(&b, 68, 67, d.d, d.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_NONE, "bad DHCP cookie skipped");
}

static void test_ssdp(void)
{
    const char *resp =
        "HTTP/1.1 200 OK\r\n"
        "CACHE-CONTROL: max-age=120\r\n"
        "SERVER: Linux/5.0 UPnP/1.1 Test/1.0\r\n"
        "USN: uuid:1234::urn:schemas-upnp-org:device:Test:1\r\n"
        "ST: upnp:rootdevice\r\n"
        "\r\n";
    const char *notify =
        "NOTIFY * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "server: Test/1.0\r\n"
        "usn: uuid:abc\r\n"
        "\r\n";
    const char *msearch =
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n";
    buf_t b;
    np_packet_t p;
    int r;

    build_udp_ipv4(&b, 1900, 50000, (const uint8_t *)resp,
                   (uint32_t)strlen(resp));
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "SSDP ret=%d", r);
    CHECK(p.app_kind == NP_APP_SSDP, "SSDP kind=%u", (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "Linux/5.0 UPnP/1.1 Test/1.0") == 0,
          "SSDP SERVER='%s'", p.app_data);
    CHECK(strcmp(p.app_extra,
                 "uuid:1234::urn:schemas-upnp-org:device:Test:1") == 0,
          "SSDP USN='%s'", p.app_extra);

    build_udp_ipv4(&b, 1900, 50000, (const uint8_t *)notify,
                   (uint32_t)strlen(notify));
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_SSDP, "NOTIFY parsed");
    CHECK(strcmp(p.app_data, "Test/1.0") == 0 &&
          strcmp(p.app_extra, "uuid:abc") == 0, "NOTIFY headers");

    build_udp_ipv4(&b, 50000, 1900, (const uint8_t *)msearch,
                   (uint32_t)strlen(msearch));
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_NONE, "M-SEARCH ignored");
}

static void test_mdns(void)
{
    buf_t msg, b;
    uint32_t rdlen_off;
    np_packet_t p;
    int r;

    /* Response: PTR service in answer, SRV target in additional. */
    b_init(&msg);
    b_be16(&msg, 0);
    b_be16(&msg, 0x8400); /* QR=1, AA */
    b_be16(&msg, 0);
    b_be16(&msg, 1); /* an */
    b_be16(&msg, 0); /* ns */
    b_be16(&msg, 1); /* ar */
    put_dns_name(&msg, "_googlecast._tcp.local");
    b_be16(&msg, 12);      /* PTR */
    b_be16(&msg, 0x8001);  /* cache flush */
    b_be32(&msg, 120);
    rdlen_off = msg.n;
    b_be16(&msg, 0);
    {
        uint32_t rs = msg.n;
        put_dns_name(&msg, "Chromecast-123._googlecast._tcp.local");
        b_patch_be16(&msg, rdlen_off, (uint16_t)(msg.n - rs));
    }
    put_dns_name(&msg, "_googlecast._tcp.local");
    b_be16(&msg, 33); /* SRV */
    b_be16(&msg, 0x8001);
    b_be32(&msg, 120);
    rdlen_off = msg.n;
    b_be16(&msg, 0);
    {
        uint32_t rs = msg.n;
        b_be16(&msg, 0);
        b_be16(&msg, 0);
        b_be16(&msg, 8009);
        put_dns_name(&msg, "Chromecast-123.local");
        b_patch_be16(&msg, rdlen_off, (uint16_t)(msg.n - rs));
    }

    build_udp_ipv4(&b, 5353, 5353, msg.d, msg.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "mDNS ret=%d", r);
    CHECK(p.app_kind == NP_APP_MDNS, "mDNS kind=%u", (unsigned)p.app_kind);
    CHECK(strcmp(p.app_data, "_googlecast._tcp.local") == 0,
          "mDNS PTR='%s'", p.app_data);
    CHECK(strcmp(p.app_extra, "chromecast-123.local") == 0,
          "mDNS SRV target='%s'", p.app_extra);
    CHECK(p.dns_is_response == 1, "mDNS dns_is_response");

    /* Compression pointer in answer owner name pointing at the question. */
    b_init(&msg);
    b_be16(&msg, 0);
    b_be16(&msg, 0x8400);
    b_be16(&msg, 1); /* qd */
    b_be16(&msg, 1); /* an */
    b_be16(&msg, 0);
    b_be16(&msg, 0);
    put_dns_name(&msg, "_airplay._tcp.local");
    b_be16(&msg, 12);
    b_be16(&msg, 1);
    b_be16(&msg, 0xc00c); /* pointer to offset 12 */
    b_be16(&msg, 12);
    b_be16(&msg, 1);
    b_be32(&msg, 120);
    rdlen_off = msg.n;
    b_be16(&msg, 0);
    {
        uint32_t rs = msg.n;
        put_dns_name(&msg, "LivingRoom._airplay._tcp.local");
        b_patch_be16(&msg, rdlen_off, (uint16_t)(msg.n - rs));
    }
    build_udp_ipv4(&b, 5353, 5353, msg.d, msg.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_MDNS, "compressed mDNS parsed");
    CHECK(strcmp(p.app_data, "_airplay._tcp.local") == 0,
          "compressed PTR='%s'", p.app_data);

    /* mDNS query (QR=0) is not treated as mDNS. */
    b_init(&msg);
    b_be16(&msg, 0);
    b_be16(&msg, 0x0000);
    b_be16(&msg, 1);
    b_be16(&msg, 0);
    b_be16(&msg, 0);
    b_be16(&msg, 0);
    put_dns_name(&msg, "_services._dns-sd._udp.local");
    b_be16(&msg, 12);
    b_be16(&msg, 1);
    build_udp_ipv4(&b, 5353, 5353, msg.d, msg.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_NONE, "mDNS query ignored");

    /* Response with no PTR/SRV: dns_is_response set, no app. */
    b_init(&msg);
    b_be16(&msg, 0);
    b_be16(&msg, 0x8400);
    b_be16(&msg, 0);
    b_be16(&msg, 1);
    b_be16(&msg, 0);
    b_be16(&msg, 0);
    put_dns_name(&msg, "host.local");
    b_be16(&msg, 1); /* A */
    b_be16(&msg, 1);
    b_be32(&msg, 120);
    b_be16(&msg, 4);
    b_bytes(&msg, IP_SRC, 4);
    build_udp_ipv4(&b, 5353, 5353, msg.d, msg.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.app_kind == NP_APP_NONE &&
          p.dns_is_response == 1, "mDNS no PTR/SRV");
}

static void test_arp(void)
{
    buf_t b;
    np_packet_t p;
    uint8_t sha[6] = {0x02, 0, 0, 0, 0, 0x0a};
    uint8_t tha[6] = {0, 0, 0, 0, 0, 0};
    uint8_t tmac[6] = {0x02, 0, 0, 0, 0, 0x0b};
    uint8_t spa[4] = {192, 168, 1, 10};
    uint8_t tpa[4] = {192, 168, 1, 1};
    int r;

    b_init(&b);
    put_eth(&b, MAC_BCAST, MAC_SRC, 0x0806);
    b_be16(&b, 1);
    b_be16(&b, 0x0800);
    b_u8(&b, 6);
    b_u8(&b, 4);
    b_be16(&b, 1);
    b_bytes(&b, sha, 6);
    b_bytes(&b, spa, 4);
    b_bytes(&b, tha, 6);
    b_bytes(&b, tpa, 4);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "ARP req ret=%d", r);
    CHECK(p.eth_type == 0x0806 && p.arp_op == 1, "ARP req type/op");
    CHECK(memcmp(p.src_mac, sha, 6) == 0 &&
          memcmp(p.dst_mac, tha, 6) == 0, "ARP req MACs");
    CHECK(memcmp(p.src_ip, spa, 4) == 0 &&
          memcmp(p.dst_ip, tpa, 4) == 0, "ARP req IPs");
    CHECK(p.ip_version == 0 && p.l4_proto == 0, "ARP req ip/l4");
    CHECK(p.is_broadcast == 1, "ARP broadcast flag");
    check_sane(&p);

    /* ARP reply, unicast. */
    b_init(&b);
    put_eth(&b, MAC_DST, tmac, 0x0806);
    b_be16(&b, 1);
    b_be16(&b, 0x0800);
    b_u8(&b, 6);
    b_u8(&b, 4);
    b_be16(&b, 2);
    b_bytes(&b, tmac, 6);
    b_bytes(&b, tpa, 4);
    b_bytes(&b, sha, 6);
    b_bytes(&b, spa, 4);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.arp_op == 2, "ARP reply op=%u", (unsigned)p.arp_op);
    CHECK(memcmp(p.src_mac, tmac, 6) == 0 &&
          memcmp(p.dst_mac, sha, 6) == 0, "ARP reply MACs");
    CHECK(p.is_broadcast == 0 && p.is_multicast == 0, "ARP reply flags");

    /* Truncated ARP returns 0. */
    r = np_parse_ethernet(b.d, 14 + 20, 1, &p);
    CHECK(r == 0, "truncated ARP ret=%d", r);
}

static void test_vlan(void)
{
    buf_t ip, b;
    uint8_t q[256];
    uint32_t qlen;
    uint32_t ip_off;
    np_packet_t p;
    int r;

    qlen = build_dns_query(q, 7, "vlan.example", 1);
    b_init(&ip);
    ip_off = start_ipv4(&ip, IP_SRC, IP_DST, 17, 50, 0);
    put_udp(&ip, 33333, 53, q, qlen);
    finish_ipv4(&ip, ip_off);

    /* Stacked 802.1ad + 802.1Q. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x88a8);
    b_be16(&b, 100); /* TCI */
    b_be16(&b, 0x8100);
    b_be16(&b, 200); /* TCI */
    b_be16(&b, 0x0800);
    b_bytes(&b, ip.d, ip.n);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "VLAN ret=%d", r);
    CHECK(p.eth_type == 0x0800, "VLAN inner eth_type=0x%04x",
          (unsigned)p.eth_type);
    CHECK(p.ip_version == 4 && p.ttl == 50, "VLAN IP");
    CHECK(p.app_kind == NP_APP_DNS_QUERY &&
          strcmp(p.app_data, "vlan.example") == 0, "VLAN DNS parsed");
    check_sane(&p);

    /* Truncated VLAN tag. */
    r = np_parse_ethernet(b.d, 16, 1, &p);
    CHECK(r == 0, "truncated VLAN ret=%d", r);
}

static void test_ipv6(void)
{
    buf_t b;
    uint8_t q[256];
    uint32_t qlen;
    uint8_t src6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t dst6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 2};
    uint8_t mcast6[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0,
                          0, 0, 0, 0, 0, 0, 0, 0xfb};
    uint8_t ext[8];
    uint32_t ip;
    np_packet_t p;
    int r;

    qlen = build_dns_query(q, 0x4242, "IPv6.Example", 28);
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x86dd);
    ip = start_ipv6(&b, src6, dst6, 17, 64);
    put_udp(&b, 44444, 53, q, qlen);
    finish_ipv6(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "IPv6 ret=%d", r);
    CHECK(p.eth_type == 0x86dd && p.ip_version == 6, "IPv6 type/version");
    CHECK(p.ttl == 64 && p.l4_proto == 17, "IPv6 ttl/proto");
    CHECK(memcmp(p.src_ip, src6, 16) == 0 &&
          memcmp(p.dst_ip, dst6, 16) == 0, "IPv6 addrs");
    CHECK(p.app_kind == NP_APP_DNS_QUERY &&
          strcmp(p.app_data, "ipv6.example") == 0 &&
          p.dns_qtype == 28, "IPv6 DNS query");
    check_sane(&p);

    /* Hop-by-hop extension header (8 bytes) -> UDP DNS. */
    memset(ext, 0, sizeof(ext));
    ext[0] = 17; /* next header UDP */
    ext[1] = 0;  /* (0+1)*8 bytes */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x86dd);
    ip = start_ipv6(&b, src6, dst6, 0, 55); /* next = hop-by-hop */
    b_bytes(&b, ext, sizeof(ext));
    put_udp(&b, 44444, 53, q, qlen);
    finish_ipv6(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.l4_proto == 17, "IPv6 hop-by-hop l4=%u",
          (unsigned)p.l4_proto);
    CHECK(p.app_kind == NP_APP_DNS_QUERY &&
          strcmp(p.app_data, "ipv6.example") == 0,
          "IPv6 ext DNS parsed");

    /* IPv6 fragment, non-first: produced with l4_proto=0, ports 0. */
    memset(ext, 0, sizeof(ext));
    ext[0] = 17;
    ext[2] = 0;
    ext[3] = 0x08; /* offset = 1 (in 8-byte units) */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x86dd);
    ip = start_ipv6(&b, src6, dst6, 44, 60);
    b_bytes(&b, ext, sizeof(ext));
    b_bytes(&b, q, qlen);
    finish_ipv6(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "IPv6 frag ret=%d", r);
    CHECK(p.ip_version == 6 && p.l4_proto == 0, "IPv6 frag l4=%u",
          (unsigned)p.l4_proto);
    CHECK(p.src_port == 0 && p.dst_port == 0, "IPv6 frag ports 0");
    check_sane(&p);

    /* Multicast destination address. */
    b_init(&b);
    put_eth(&b, MAC_MCAST, MAC_SRC, 0x86dd);
    ip = start_ipv6(&b, src6, mcast6, 17, 1);
    put_udp(&b, 5353, 5353, q, qlen);
    finish_ipv6(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.is_multicast == 1, "IPv6 multicast flag");
}

static void test_icmp_and_fragments(void)
{
    buf_t b;
    uint8_t icmp[8];
    uint32_t ip;
    np_packet_t p;
    int r;

    memset(icmp, 0, sizeof(icmp));
    icmp[0] = 8; /* echo request */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, IP_DST, 1, 64, 0);
    b_bytes(&b, icmp, sizeof(icmp));
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "ICMP ret=%d", r);
    CHECK(p.ip_version == 4 && p.l4_proto == 1, "ICMP proto=%u",
          (unsigned)p.l4_proto);
    CHECK(p.src_port == 0 && p.dst_port == 0, "ICMP no ports");
    check_sane(&p);

    /* Non-first IPv4 fragment with TCP-looking payload. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, IP_DST, 6, 64, 0x0008); /* offset=1 */
    put_tcp(&b, 1234, 80, 1, 2, NP_TCP_ACK, 100, NULL, 0);
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1, "IP frag ret=%d", r);
    CHECK(p.ip_version == 4 && p.l4_proto == 0, "IP frag l4=%u",
          (unsigned)p.l4_proto);
    CHECK(p.src_port == 0 && p.dst_port == 0 && p.payload_len == 0,
          "IP frag ports/payload 0");
    CHECK(memcmp(p.src_ip, IP_SRC, 4) == 0 &&
          memcmp(p.dst_ip, IP_DST, 4) == 0, "IP frag addresses");
    check_sane(&p);

    /* First fragment (MF set, offset 0) still parses L4. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, IP_DST, 6, 64, 0x2000);
    put_tcp(&b, 1234, 80, 1, 2, NP_TCP_ACK, 100, NULL, 0);
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.l4_proto == 6 && p.src_port == 1234 &&
          p.dst_port == 80, "first fragment L4 parsed");
}

static void test_flags(void)
{
    buf_t b;
    uint8_t dummy[8];
    uint32_t ip;
    uint8_t bcast_ip[4] = {255, 255, 255, 255};
    uint8_t mcast_ip[4] = {239, 255, 255, 250};
    np_packet_t p;
    int r;

    memset(dummy, 0, sizeof(dummy));

    /* Broadcast MAC. */
    b_init(&b);
    put_eth(&b, MAC_BCAST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, IP_DST, 1, 64, 0);
    b_bytes(&b, dummy, sizeof(dummy));
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.is_broadcast == 1 && p.is_multicast == 0,
          "broadcast MAC flags b=%u m=%u", (unsigned)p.is_broadcast,
          (unsigned)p.is_multicast);

    /* Multicast MAC. */
    b_init(&b);
    put_eth(&b, MAC_MCAST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, IP_DST, 1, 64, 0);
    b_bytes(&b, dummy, sizeof(dummy));
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.is_multicast == 1 && p.is_broadcast == 0,
          "multicast MAC flags");

    /* IPv4 broadcast address. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, bcast_ip, 1, 64, 0);
    b_bytes(&b, dummy, sizeof(dummy));
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.is_broadcast == 1, "IPv4 broadcast flag");

    /* IPv4 multicast address. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, mcast_ip, 17, 64, 0);
    put_udp(&b, 12345, 1900, dummy, sizeof(dummy));
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.is_multicast == 1, "IPv4 multicast flag");

    /* Unicast: neither flag. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    ip = start_ipv4(&b, IP_SRC, IP_DST, 1, 64, 0);
    b_bytes(&b, dummy, sizeof(dummy));
    finish_ipv4(&b, ip);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 1 && p.is_broadcast == 0 && p.is_multicast == 0,
          "unicast flags");
}

static void test_linktypes(void)
{
    buf_t ip4, ip6, sll, sll2, b;
    uint8_t q[256];
    uint32_t qlen, ip_off;
    uint8_t src6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t dst6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 2};
    np_packet_t p;
    int r;

    CHECK(np_capture_check_linktype(1) == 0 &&
          np_capture_check_linktype(101) == 0 &&
          np_capture_check_linktype(113) == 0 &&
          np_capture_check_linktype(276) == 0,
          "supported linktypes");
    CHECK(np_capture_check_linktype(0) == -1 &&
          np_capture_check_linktype(147) == -1 &&
          np_capture_check_linktype(999) == -1,
          "unsupported linktypes");

    /* Build standalone IPv4/UDP/DNS. */
    qlen = build_dns_query(q, 9, "sll.example", 1);
    b_init(&ip4);
    ip_off = start_ipv4(&ip4, IP_SRC, IP_DST, 17, 64, 0);
    put_udp(&ip4, 22222, 53, q, qlen);
    finish_ipv4(&ip4, ip_off);

    /* SLL (113): 16-byte header, protocol at offset 14. */
    b_init(&sll);
    b_be16(&sll, 0); /* packet type */
    b_be16(&sll, 1); /* ARPHRD_ETHER */
    b_be16(&sll, 6); /* addr len */
    b_bytes(&sll, MAC_SRC, 6);
    b_u8(&sll, 0);
    b_u8(&sll, 0);
    b_be16(&sll, 0x0800);
    b_bytes(&sll, ip4.d, ip4.n);
    r = np_parse_linktype(113, sll.d, sll.n, 1, &p);
    CHECK(r == 1, "SLL ret=%d", r);
    CHECK(p.eth_type == 0x0800 && p.ip_version == 4, "SLL headers");
    CHECK(memcmp(p.src_mac, MAC_ZERO, 6) == 0 &&
          memcmp(p.dst_mac, MAC_ZERO, 6) == 0, "SLL zero MACs");
    CHECK(p.app_kind == NP_APP_DNS_QUERY &&
          strcmp(p.app_data, "sll.example") == 0, "SLL DNS parsed");
    check_sane(&p);
    r = np_parse_linktype(113, sll.d, 15, 1, &p);
    CHECK(r == 0, "truncated SLL ret=%d", r);

    /* SLL2 (276): 20-byte header, protocol at offset 0. */
    b_init(&sll2);
    b_be16(&sll2, 0x0800);
    b_be16(&sll2, 0);
    b_be32(&sll2, 1); /* ifindex */
    b_be16(&sll2, 1); /* hatype */
    b_u8(&sll2, 0);
    b_u8(&sll2, 6);
    b_bytes(&sll2, MAC_SRC, 6);
    b_u8(&sll2, 0);
    b_u8(&sll2, 0);
    b_bytes(&sll2, ip4.d, ip4.n);
    r = np_parse_linktype(276, sll2.d, sll2.n, 1, &p);
    CHECK(r == 1, "SLL2 ret=%d", r);
    CHECK(p.eth_type == 0x0800 && p.ip_version == 4 &&
          p.app_kind == NP_APP_DNS_QUERY, "SLL2 parsed");
    CHECK(memcmp(p.src_mac, MAC_ZERO, 6) == 0, "SLL2 zero MAC");
    r = np_parse_linktype(276, sll2.d, 19, 1, &p);
    CHECK(r == 0, "truncated SLL2 ret=%d", r);

    /* Raw IP (101), IPv4. */
    r = np_parse_linktype(101, ip4.d, ip4.n, 1, &p);
    CHECK(r == 1, "raw IPv4 ret=%d", r);
    CHECK(p.eth_type == 0x0800 && p.ip_version == 4 &&
          p.app_kind == NP_APP_DNS_QUERY &&
          strcmp(p.app_data, "sll.example") == 0, "raw IPv4 parsed");
    CHECK(memcmp(p.src_mac, MAC_ZERO, 6) == 0, "raw IPv4 zero MAC");
    check_sane(&p);

    /* Raw IP (101), IPv6. */
    b_init(&ip6);
    ip_off = start_ipv6(&ip6, src6, dst6, 17, 33);
    put_udp(&ip6, 22222, 53, q, qlen);
    finish_ipv6(&ip6, ip_off);
    r = np_parse_linktype(101, ip6.d, ip6.n, 1, &p);
    CHECK(r == 1, "raw IPv6 ret=%d", r);
    CHECK(p.eth_type == 0x86dd && p.ip_version == 6 && p.ttl == 33,
          "raw IPv6 parsed");
    CHECK(p.app_kind == NP_APP_DNS_QUERY &&
          strcmp(p.app_data, "sll.example") == 0, "raw IPv6 DNS");

    /* Invalid nibble, truncated raw, unsupported linktype. */
    b_init(&b);
    b_u8(&b, 0x00);
    b_bytes(&b, ip4.d, 40);
    r = np_parse_linktype(101, b.d, b.n, 1, &p);
    CHECK(r == 0, "raw invalid nibble ret=%d", r);
    r = np_parse_linktype(101, b.d, 0, 1, &p);
    CHECK(r == 0, "raw empty ret=%d", r);
    r = np_parse_linktype(999, ip4.d, ip4.n, 1, &p);
    CHECK(r == 0, "unsupported parse linktype ret=%d", r);
    CHECK(np_parse_ethernet(NULL, 10, 1, &p) == -1, "NULL buf");
    CHECK(np_parse_ethernet(ip4.d, ip4.n, 1, NULL) == -1, "NULL out");
}

static void test_truncation_and_unsupported(void)
{
    buf_t b, tlsb, httpb, arpb;
    uint8_t hello[1024];
    uint32_t hlen;
    np_packet_t p;
    uint32_t l;
    int r;

    /* Unsupported ethertype skipped. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x88b5);
    b_bytes(&b, "hello", 5);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 0, "unsupported ethertype ret=%d", r);

    /* Short Ethernet frame. */
    r = np_parse_ethernet(b.d, 13, 1, &p);
    CHECK(r == 0, "short Ethernet ret=%d", r);
    r = np_parse_ethernet(b.d, 0, 1, &p);
    CHECK(r == 0 && p.caplen == 0, "empty Ethernet ret=%d", r);

    /* Truncated IPv4 header. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x0800);
    b_bytes(&b, "\x45\x00\x00\x14", 4);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 0, "truncated IPv4 ret=%d", r);

    /* Truncated IPv6 header. */
    b_init(&b);
    put_eth(&b, MAC_DST, MAC_SRC, 0x86dd);
    b_u8(&b, 0x60);
    r = np_parse_ethernet(b.d, b.n, 1, &p);
    CHECK(r == 0, "truncated IPv6 ret=%d", r);

    /* Truncate a TLS frame at every length: never crash, sane. */
    hlen = build_tls_clienthello(hello, "trunc.example", 0x0303);
    build_tcp_ipv4(&tlsb, 40000, 443, hello, hlen, NP_TCP_ACK);
    for (l = 0; l <= tlsb.n; l++) {
        r = np_parse_ethernet(tlsb.d, l, l, &p);
        CHECK(r == 0 || r == 1, "TLS trunc len=%u ret=%d", l, r);
        if (r == 1)
            check_sane(&p);
    }

    /* Truncate an HTTP request frame at every length. */
    {
        const char *req = "GET / HTTP/1.1\r\nHost: trunc.example\r\n\r\n";
        build_tcp_ipv4(&httpb, 40000, 80, (const uint8_t *)req,
                       (uint32_t)strlen(req), NP_TCP_ACK);
        for (l = 0; l <= httpb.n; l++) {
            r = np_parse_ethernet(httpb.d, l, l, &p);
            CHECK(r == 0 || r == 1, "HTTP trunc len=%u ret=%d", l, r);
            if (r == 1)
                check_sane(&p);
            if (r == 1 && p.app_kind == NP_APP_HTTP_HOST) {
                size_t al = strlen(p.app_data);
                CHECK(al <= strlen("trunc.example") &&
                      strncmp(p.app_data, "trunc.example", al) == 0,
                      "HTTP truncated Host='%s'", p.app_data);
            }
        }
    }

    /* ARP truncated at various lengths. */
    b_init(&arpb);
    put_eth(&arpb, MAC_BCAST, MAC_SRC, 0x0806);
    b_bytes(&arpb, "\x00\x01\x08\x00\x06\x04\x00\x01", 8);
    b_bytes(&arpb, IP_SRC, 4);
    for (l = 0; l <= arpb.n; l++) {
        r = np_parse_ethernet(arpb.d, l, l, &p);
        CHECK(r == 0 || r == 1, "ARP trunc len=%u ret=%d", l, r);
    }
}

static uint32_t g_rng = 0x12345678u;
static uint32_t rng_next(void)
{
    uint32_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng = x;
    return x;
}

typedef struct {
    uint8_t data[8192];
    uint32_t len;
} frame_t;

static void save_frame(frame_t *f, const buf_t *b)
{
    memcpy(f->data, b->d, b->n);
    f->len = b->n;
}

static void test_fuzz(void)
{
    frame_t fx[10];
    int nf = 0;
    buf_t b;
    uint8_t hello[1024];
    uint32_t hlen, i, iter;
    uint8_t q[256];
    uint32_t qlen, ip_off;
    static const uint32_t lts[4] = {1, 101, 113, 276};
    uint8_t tmp[8192];
    np_packet_t p;

    hlen = build_tls_clienthello(hello, "fuzz.example", 0x0303);
    build_tcp_ipv4(&b, 40000, 443, hello, hlen, NP_TCP_ACK);
    save_frame(&fx[nf++], &b);

    {
        const char *req = "GET /f HTTP/1.1\r\nHost: fuzz.example\r\n"
                          "User-Agent: fuzz\r\n\r\n";
        build_tcp_ipv4(&b, 40000, 80, (const uint8_t *)req,
                       (uint32_t)strlen(req), NP_TCP_ACK);
        save_frame(&fx[nf++], &b);
    }

    qlen = build_dns_query(q, 1, "fuzz.example", 1);
    build_udp_ipv4(&b, 50000, 53, q, qlen);
    save_frame(&fx[nf++], &b);

    b_init(&b);
    put_eth(&b, MAC_BCAST, MAC_SRC, 0x0806);
    b_be16(&b, 1);
    b_be16(&b, 0x0800);
    b_u8(&b, 6);
    b_u8(&b, 4);
    b_be16(&b, 1);
    b_bytes(&b, MAC_SRC, 6);
    b_bytes(&b, IP_SRC, 4);
    b_bytes(&b, MAC_ZERO, 6);
    b_bytes(&b, IP_DST, 4);
    save_frame(&fx[nf++], &b);

    /* Stacked VLAN DNS */
    {
        buf_t ip;
        b_init(&ip);
        ip_off = start_ipv4(&ip, IP_SRC, IP_DST, 17, 64, 0);
        put_udp(&ip, 50000, 53, q, qlen);
        finish_ipv4(&ip, ip_off);
        b_init(&b);
        put_eth(&b, MAC_DST, MAC_SRC, 0x8100);
        b_be16(&b, 1);
        b_be16(&b, 0x0800);
        b_bytes(&b, ip.d, ip.n);
        save_frame(&fx[nf++], &b);
    }

    /* IPv6 DNS */
    {
        uint8_t src6[16] = {0};
        uint8_t dst6[16] = {0};
        src6[0] = 0x20;
        src6[1] = 0x01;
        dst6[0] = 0x20;
        dst6[1] = 0x01;
        dst6[15] = 2;
        b_init(&b);
        put_eth(&b, MAC_DST, MAC_SRC, 0x86dd);
        ip_off = start_ipv6(&b, src6, dst6, 17, 64);
        put_udp(&b, 50000, 53, q, qlen);
        finish_ipv6(&b, ip_off);
        save_frame(&fx[nf++], &b);
    }

    /* DHCP */
    {
        buf_t d;
        uint8_t zero[236];
        b_init(&d);
        memset(zero, 0, sizeof(zero));
        b_bytes(&d, zero, sizeof(zero));
        b_u8(&d, 0x63);
        b_u8(&d, 0x82);
        b_u8(&d, 0x53);
        b_u8(&d, 0x63);
        b_u8(&d, 12);
        b_u8(&d, 4);
        b_bytes(&d, "host", 4);
        b_u8(&d, 255);
        build_udp_ipv4(&b, 68, 67, d.d, d.n);
        save_frame(&fx[nf++], &b);
    }

    /* SSDP */
    {
        const char *r =
            "HTTP/1.1 200 OK\r\nSERVER: Fuzz/1.0\r\nUSN: uuid:f\r\n\r\n";
        build_udp_ipv4(&b, 1900, 50000, (const uint8_t *)r,
                       (uint32_t)strlen(r));
        save_frame(&fx[nf++], &b);
    }

    /* HTTP response */
    {
        const char *r = "HTTP/1.1 200 OK\r\nServer: FuzzSrv/1\r\n\r\n";
        build_tcp_ipv4(&b, 80, 40000, (const uint8_t *)r,
                       (uint32_t)strlen(r), NP_TCP_ACK);
        save_frame(&fx[nf++], &b);
    }

    /* SSH */
    {
        const char *r = "SSH-2.0-Fuzz\r\n";
        build_tcp_ipv4(&b, 22, 40000, (const uint8_t *)r,
                       (uint32_t)strlen(r), NP_TCP_ACK);
        save_frame(&fx[nf++], &b);
    }

    for (iter = 0; iter < 20000; iter++) {
        uint32_t mode = rng_next() % 4u;
        if (mode == 0) {
            uint32_t len = rng_next() % 512u;
            int r1, r2;
            for (i = 0; i < len; i++)
                tmp[i] = (uint8_t)rng_next();
            r1 = np_parse_ethernet(tmp, len, iter, &p);
            CHECK(r1 == 0 || r1 == 1, "fuzz random eth ret=%d", r1);
            if (r1 == 1)
                check_sane(&p);
            r2 = np_parse_linktype(lts[rng_next() % 4u], tmp, len, iter, &p);
            CHECK(r2 == 0 || r2 == 1, "fuzz random link ret=%d", r2);
            if (r2 == 1)
                check_sane(&p);
        } else {
            int fi = (int)(rng_next() % (uint32_t)nf);
            uint32_t len = rng_next() % (fx[fi].len + 1u);
            uint32_t muts = rng_next() % 4u;
            uint32_t m;
            int r1, r2;
            memcpy(tmp, fx[fi].data, len);
            for (m = 0; m < muts && len > 0; m++) {
                uint32_t idx = rng_next() % len;
                tmp[idx] ^= (uint8_t)(1u << (rng_next() % 8u));
            }
            r1 = np_parse_ethernet(tmp, len, iter, &p);
            CHECK(r1 == 0 || r1 == 1, "fuzz fixture eth ret=%d", r1);
            if (r1 == 1)
                check_sane(&p);
            r2 = np_parse_linktype(lts[rng_next() % 4u], tmp, len, iter, &p);
            CHECK(r2 == 0 || r2 == 1, "fuzz fixture link ret=%d", r2);
            if (r2 == 1)
                check_sane(&p);
        }
    }
}

/* ------------------------------------------------------------------------- */
/* PCAP stream tests                                                         */
/* ------------------------------------------------------------------------- */

typedef struct {
    np_packet_t pkts[32];
    int count;
    int stop_after;
} cap_ctx_t;

static int cap_cb(const np_packet_t *pkt, void *user)
{
    cap_ctx_t *c = (cap_ctx_t *)user;
    if (c->count < 32)
        c->pkts[c->count] = *pkt;
    c->count++;
    if (c->stop_after > 0 && c->count >= c->stop_after)
        return 1;
    return 0;
}

static void pcap_header(buf_t *b, int big, int nano, uint32_t linktype)
{
    b_init(b);
    if (!big && !nano) {
        b_u8(b, 0xd4);
        b_u8(b, 0xc3);
        b_u8(b, 0xb2);
        b_u8(b, 0xa1);
    } else if (big && !nano) {
        b_u8(b, 0xa1);
        b_u8(b, 0xb2);
        b_u8(b, 0xc3);
        b_u8(b, 0xd4);
    } else if (!big && nano) {
        b_u8(b, 0x4d);
        b_u8(b, 0x3c);
        b_u8(b, 0xb2);
        b_u8(b, 0xa1);
    } else {
        b_u8(b, 0xa1);
        b_u8(b, 0xb2);
        b_u8(b, 0x3c);
        b_u8(b, 0x4d);
    }
    /* version 2.4, thiszone 0, sigfigs 0, snaplen 65535, network */
    if (big) {
        b_u8(b, 0x00);
        b_u8(b, 2);
        b_u8(b, 0x00);
        b_u8(b, 4);
        b_be32(b, 0);
        b_be32(b, 0);
        b_be32(b, 65535);
        b_be32(b, linktype);
    } else {
        b_u8(b, 2);
        b_u8(b, 0);
        b_u8(b, 4);
        b_u8(b, 0);
        b_le32(b, 0);
        b_le32(b, 0);
        b_le32(b, 65535);
        b_le32(b, linktype);
    }
}

static void pcap_record(buf_t *b, int big, uint32_t sec, uint32_t frac,
                        const uint8_t *data, uint32_t len, uint32_t orig_len)
{
    if (big) {
        b_be32(b, sec);
        b_be32(b, frac);
        b_be32(b, len);
        b_be32(b, orig_len);
    } else {
        b_le32(b, sec);
        b_le32(b, frac);
        b_le32(b, len);
        b_le32(b, orig_len);
    }
    b_bytes(b, data, len);
}

static void write_all_fd(int fd, const uint8_t *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        off += (size_t)w;
    }
}

static int64_t file_capture_bytes(const uint8_t *data, size_t len,
                                  np_packet_cb cb, void *user)
{
    char path[] = "/tmp/np_test_XXXXXX";
    int fd = mkstemp(path);
    int64_t r;
    if (fd < 0)
        return -999;
    write_all_fd(fd, data, len);
    close(fd);
    r = np_capture_file(path, cb, user);
    unlink(path);
    return r;
}

static int64_t pipe_capture_bytes(const uint8_t *data, size_t len,
                                  size_t chunk, long delay_us,
                                  np_packet_cb cb, void *user, int *child_ok)
{
    int fds[2];
    pid_t pid;
    int st = 0;
    int64_t r;

    if (child_ok)
        *child_ok = 0;
    if (pipe(fds) != 0)
        return -999;
    pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -999;
    }
    if (pid == 0) {
        size_t off = 0;
        int ok = 1;
        close(fds[0]);
        while (off < len) {
            size_t take = len - off;
            ssize_t w;
            if (take > chunk)
                take = chunk;
            w = write(fds[1], data + off, take);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                ok = 0;
                break;
            }
            off += (size_t)w;
            if (delay_us > 0 && off < len) {
                struct timespec ts;
                ts.tv_sec = 0;
                ts.tv_nsec = delay_us * 1000L;
                nanosleep(&ts, NULL);
            }
        }
        close(fds[1]);
        _exit(ok ? 0 : 1);
    }
    close(fds[1]);
    r = np_capture_stream_fd(fds[0], cb, user);
    close(fds[0]);
    if (waitpid(pid, &st, 0) < 0)
        st = -1;
    if (child_ok)
        *child_ok = (st >= 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return r;
}


static int mix_cnt = 0;
static int mix_cb(const np_packet_t *p, void *u) { (void)p; (void)u; mix_cnt++; return 0; }

static void test_pcapng_mixed_sections(void)
{
    static const uint8_t mix[] = { 0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00, 0x00, 0x00, 0x4d, 0x3c, 0x2b, 0x1a, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x14, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x05, 0x02, 0x0a, 0x00, 0x00, 0x09, 0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x60, 0x00, 0x00, 0x00, 0x0a, 0x0d, 0x0d, 0x0a, 0x00, 0x00, 0x00, 0x1c, 0x1a, 0x2b, 0x3c, 0x4d, 0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x06, 0x02, 0x0a, 0x00, 0x01, 0x09, 0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x00, 0x00, 0x00, 0x60 };
    mix_cnt = 0;
    int64_t r = file_capture_bytes(mix, sizeof(mix), mix_cb, NULL);
    CHECK(r == 2, "mixed-endian sections delivered ret=%lld", (long long)r);
    CHECK(mix_cnt == 2, "mixed-endian sections packets=%d", mix_cnt);
    {
        static const uint8_t revx[] = { 0x0a, 0x0d, 0x0d, 0x0a, 0x00, 0x00, 0x00, 0x1c, 0x1a, 0x2b, 0x3c, 0x4d, 0x00, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x09, 0x02, 0x0a, 0x00, 0x04, 0x09, 0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x00, 0x00, 0x00, 0x60, 0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00, 0x00, 0x00, 0x4d, 0x3c, 0x2b, 0x1a, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x14, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00, 0xc0, 0xa8, 0x0a, 0x02, 0x0a, 0x00, 0x05, 0x09, 0x04, 0xd2, 0x00, 0x50, 0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x01, 0x50, 0x18, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x78, 0x60, 0x00, 0x00, 0x00 };
        mix_cnt = 0;
        int64_t r2 = file_capture_bytes(revx, sizeof(revx), mix_cb, NULL);
        CHECK(r2 == 2, "reversed-order sections delivered ret=%lld", (long long)r2);
        CHECK(mix_cnt == 2, "reversed-order sections packets=%d", mix_cnt);
    }
}

static void build_small_pcap(buf_t *b, int big, int nano,
                             const frame_t *frames, int nframes)
{
    uint32_t frac = nano ? 123456789u : 123456u;
    int i;
    pcap_header(b, big, nano, 1);
    for (i = 0; i < nframes; i++) {
        pcap_record(b, big, 1000u + (uint32_t)i, frac,
                    frames[i].data, frames[i].len, frames[i].len + 7u);
    }
}

static void make_two_frames(frame_t *f1, frame_t *f2)
{
    buf_t b;
    uint8_t q[256];
    uint32_t qlen;
    const char *req =
        "GET /pcap HTTP/1.1\r\nHost: pcap.example\r\n"
        "User-Agent: PcapAgent/2\r\n\r\n";

    qlen = build_dns_query(q, 0x2222, "pcap.example", 1);
    build_udp_ipv4(&b, 44444, 53, q, qlen);
    save_frame(f1, &b);

    build_tcp_ipv4(&b, 44445, 80, (const uint8_t *)req,
                   (uint32_t)strlen(req), NP_TCP_ACK);
    save_frame(f2, &b);
}

static void test_pcap_formats(void)
{
    frame_t f1, f2;
    buf_t pcap;
    cap_ctx_t ctx;
    int64_t r;
    int i;
    static const struct {
        const char *name;
        int big;
        int nano;
    } modes[4] = {
        {"LE-us", 0, 0},
        {"BE-us", 1, 0},
        {"LE-ns", 0, 1},
        {"BE-ns", 1, 1},
    };

    make_two_frames(&f1, &f2);
    for (i = 0; i < 4; i++) {
        uint32_t frac = modes[i].nano ? 123456789u : 123456u;
        uint64_t expect_ns = 1000ull * 1000000000ull +
                             (modes[i].nano ? (uint64_t)frac
                                            : (uint64_t)frac * 1000ull);
        int child_ok = 0;

        build_small_pcap(&pcap, modes[i].big, modes[i].nano, NULL, 0);
        pcap_record(&pcap, modes[i].big, 1000, frac, f1.data, f1.len,
                    f1.len + 7u);
        pcap_record(&pcap, modes[i].big, 1001, frac, f2.data, f2.len,
                    f2.len + 7u);

        memset(&ctx, 0, sizeof(ctx));
        r = file_capture_bytes(pcap.d, pcap.n, cap_cb, &ctx);
        CHECK(r == 2, "%s file ret=%lld", modes[i].name,
              (long long)r);
        CHECK(ctx.count == 2, "%s file count=%d", modes[i].name,
              ctx.count);
        CHECK(ctx.pkts[0].ts_ns == expect_ns, "%s ts0=%llu vs %llu",
              modes[i].name, (unsigned long long)ctx.pkts[0].ts_ns,
              (unsigned long long)expect_ns);
        CHECK(ctx.pkts[1].ts_ns == expect_ns + 1000000000ull,
              "%s ts1", modes[i].name);
        CHECK(ctx.pkts[0].caplen == f1.len &&
              ctx.pkts[0].wirelen == f1.len + 7u,
              "%s caplen/wirelen", modes[i].name);
        CHECK(ctx.pkts[0].app_kind == NP_APP_DNS_QUERY &&
              strcmp(ctx.pkts[0].app_data, "pcap.example") == 0,
              "%s DNS pkt", modes[i].name);
        CHECK(ctx.pkts[1].app_kind == NP_APP_HTTP_HOST &&
              strcmp(ctx.pkts[1].app_data, "pcap.example") == 0 &&
              strcmp(ctx.pkts[1].app_extra, "PcapAgent/2") == 0,
              "%s HTTP pkt", modes[i].name);

        /* Same bytes through a pipe, fed in tiny chunks. */
        memset(&ctx, 0, sizeof(ctx));
        r = pipe_capture_bytes(pcap.d, pcap.n, 7, 200, cap_cb, &ctx,
                               &child_ok);
        CHECK(r == 2, "%s pipe ret=%lld", modes[i].name, (long long)r);
        CHECK(child_ok, "%s pipe child ok", modes[i].name);
        CHECK(ctx.count == 2 && ctx.pkts[0].ts_ns == expect_ns,
              "%s pipe data", modes[i].name);
        CHECK(ctx.pkts[1].app_kind == NP_APP_HTTP_HOST,
              "%s pipe HTTP", modes[i].name);
    }

    /* Unsupported record (ethertype 0x88b5) is skipped, not counted. */
    {
        buf_t b;
        frame_t f3;
        b_init(&b);
        put_eth(&b, MAC_DST, MAC_SRC, 0x88b5);
        b_bytes(&b, "skipme", 6);
        save_frame(&f3, &b);
        pcap_header(&pcap, 0, 0, 1);
        pcap_record(&pcap, 0, 10, 0, f1.data, f1.len, f1.len);
        pcap_record(&pcap, 0, 11, 0, f3.data, f3.len, f3.len);
        pcap_record(&pcap, 0, 12, 0, f2.data, f2.len, f2.len);
        memset(&ctx, 0, sizeof(ctx));
        r = file_capture_bytes(pcap.d, pcap.n, cap_cb, &ctx);
        CHECK(r == 2 && ctx.count == 2, "skipped record ret=%lld count=%d",
              (long long)r, ctx.count);
    }
}

static void test_pcap_callback_stop(void)
{
    frame_t frames[3];
    buf_t pcap;
    cap_ctx_t ctx;
    int64_t r;
    buf_t b;
    const char *ssh = "SSH-2.0-StopTest\r\n";
    int child_ok = 0;

    make_two_frames(&frames[0], &frames[1]);
    build_tcp_ipv4(&b, 2222, 22, (const uint8_t *)ssh,
                   (uint32_t)strlen(ssh), NP_TCP_ACK);
    save_frame(&frames[2], &b);

    pcap_header(&pcap, 0, 0, 1);
    for (int i = 0; i < 3; i++)
        pcap_record(&pcap, 0, (uint32_t)(100 + i), 0,
                    frames[i].data, frames[i].len, frames[i].len);

    memset(&ctx, 0, sizeof(ctx));
    ctx.stop_after = 1;
    r = file_capture_bytes(pcap.d, pcap.n, cap_cb, &ctx);
    CHECK(r == 1 && ctx.count == 1, "stop after 1 ret=%lld count=%d",
          (long long)r, ctx.count);

    memset(&ctx, 0, sizeof(ctx));
    ctx.stop_after = 2;
    r = file_capture_bytes(pcap.d, pcap.n, cap_cb, &ctx);
    CHECK(r == 2 && ctx.count == 2, "stop after 2 ret=%lld count=%d",
          (long long)r, ctx.count);

    memset(&ctx, 0, sizeof(ctx));
    r = file_capture_bytes(pcap.d, pcap.n, cap_cb, &ctx);
    CHECK(r == 3 && ctx.count == 3, "all 3 ret=%lld count=%d",
          (long long)r, ctx.count);

    memset(&ctx, 0, sizeof(ctx));
    ctx.stop_after = 1;
    r = pipe_capture_bytes(pcap.d, pcap.n, 5, 0, cap_cb, &ctx,
                           &child_ok);
    /* The child may get EPIPE/SIGPIPE once we stop reading early. */
    CHECK(r == 1 && ctx.count == 1,
          "pipe stop after 1 ret=%lld", (long long)r);
}

static void test_pcap_errors(void)
{
    buf_t p;
    cap_ctx_t ctx;
    int64_t r;
    frame_t f1, f2;

    make_two_frames(&f1, &f2);
    memset(&ctx, 0, sizeof(ctx));

    r = np_capture_file("/nonexistent/np_capture_missing.pcap", cap_cb, &ctx);
    CHECK(r == NP_ERR_OPEN, "missing file ret=%lld", (long long)r);

    r = np_capture_stream_fd(-1, cap_cb, &ctx);
    CHECK(r == NP_ERR_READ, "bad fd ret=%lld", (long long)r);

    /* Bad magic. */
    pcap_header(&p, 0, 0, 1);
    p.d[0] = 0xde;
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == NP_ERR_FORMAT, "bad magic ret=%lld", (long long)r);

    /* Truncated global header. */
    r = file_capture_bytes(p.d, 10, cap_cb, &ctx);
    CHECK(r == NP_ERR_FORMAT, "short global header ret=%lld",
          (long long)r);

    /* Unsupported linktype. */
    pcap_header(&p, 0, 0, 147);
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == NP_ERR_LINKTYPE, "bad linktype ret=%lld", (long long)r);
    pcap_header(&p, 1, 0, 147);
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == NP_ERR_LINKTYPE, "bad linktype BE ret=%lld",
          (long long)r);

    /* Header only: clean EOF -> 0. */
    pcap_header(&p, 0, 0, 1);
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == 0, "empty pcap ret=%lld", (long long)r);

    /* Truncated record header. */
    pcap_header(&p, 0, 0, 1);
    pcap_record(&p, 0, 1, 0, f1.data, f1.len, f1.len);
    r = file_capture_bytes(p.d, p.n + 8, cap_cb, &ctx);
    CHECK(r == NP_ERR_FORMAT, "short record header ret=%lld",
          (long long)r);

    /* Mid-record EOF. */
    pcap_header(&p, 0, 0, 1);
    {
        uint8_t rh[16];
        memset(rh, 0, sizeof(rh));
        /* sec=1, frac=0, incl_len=100, orig_len=100 (LE) */
        rh[0] = 1;
        rh[8] = 100;
        rh[12] = 100;
        b_bytes(&p, rh, sizeof(rh));
        b_bytes(&p, f1.data, 10);
    }
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == NP_ERR_FORMAT, "mid-record EOF ret=%lld", (long long)r);

    /* Absurd incl_len. */
    pcap_header(&p, 0, 0, 1);
    {
        uint8_t rh[16];
        memset(rh, 0, sizeof(rh));
        rh[8] = 0x01;
        rh[9] = 0x00;
        rh[10] = 0x04; /* 262145 */
        b_bytes(&p, rh, sizeof(rh));
        b_bytes(&p, f1.data, 32);
    }
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == NP_ERR_FORMAT, "absurd incl_len ret=%lld", (long long)r);

    /* Valid record with incl_len 0 followed by valid frame: zero skipped. */
    pcap_header(&p, 0, 0, 1);
    pcap_record(&p, 0, 1, 0, f1.data, 0, 0);
    pcap_record(&p, 0, 2, 0, f2.data, f2.len, f2.len);
    memset(&ctx, 0, sizeof(ctx));
    r = file_capture_bytes(p.d, p.n, cap_cb, &ctx);
    CHECK(r == 1 && ctx.count == 1, "zero-len record skipped ret=%lld",
          (long long)r);

    /* Unsupported linktype via pipe as well. */
    {
        buf_t p2;
        int child_ok = 0;
        pcap_header(&p2, 0, 0, 2);
        r = pipe_capture_bytes(p2.d, p2.n, 5, 0, cap_cb, &ctx, &child_ok);
        CHECK(r == NP_ERR_LINKTYPE && child_ok,
              "pipe bad linktype ret=%lld", (long long)r);
    }

    /* Malformed pcapng EPB (no interfaces declared) must fail cleanly. */
    {
        buf_t ng;
        uint8_t shb[28];
        uint8_t epb[40];
        b_init(&ng);
        memset(shb, 0, sizeof(shb));
        shb[0] = 0x0a; shb[1] = 0x0d; shb[2] = 0x0d; shb[3] = 0x0a;
        shb[4] = 28; /* block total length (LE) */
        shb[8] = 0x4d; shb[9] = 0x3c; shb[10] = 0x2b; shb[11] = 0x1a;
        shb[24] = 28;
        b_bytes(&ng, shb, sizeof(shb));
        memset(epb, 0, sizeof(epb));
        epb[0] = 6; /* Enhanced Packet Block */
        epb[4] = 40; /* total length */
        epb[36] = 40; /* trailing total length */
        b_bytes(&ng, epb, sizeof(epb));
        r = file_capture_bytes(ng.d, ng.n, cap_cb, &ctx);
        CHECK(r == NP_ERR_FORMAT, "pcapng bad EPB ret=%lld", (long long)r);
    }
}

/* ------------------------------------------------------------------------- */
/* Optional real-pcap parse                                                  */
/* ------------------------------------------------------------------------- */

typedef struct {
    int64_t total;
    int64_t app[10];
    int64_t eth_v4;
    int64_t eth_v6;
    int64_t eth_arp;
    int64_t errors;
} real_stats_t;

static int real_cb(const np_packet_t *pkt, void *user)
{
    real_stats_t *s = (real_stats_t *)user;
    s->total++;
    if (pkt->app_kind < 10)
        s->app[pkt->app_kind]++;
    if (pkt->eth_type == 0x0800)
        s->eth_v4++;
    else if (pkt->eth_type == 0x86dd)
        s->eth_v6++;
    else if (pkt->eth_type == 0x0806)
        s->eth_arp++;
    else
        s->errors++;
    return 0;
}

static void run_real_pcap(const char *path)
{
    real_stats_t s;
    int64_t r;
    memset(&s, 0, sizeof(s));
    r = np_capture_file(path, real_cb, &s);
    printf("Real pcap '%s': result=%lld delivered=%lld "
           "ipv4=%lld ipv6=%lld arp=%lld\n",
           path, (long long)r, (long long)s.total,
           (long long)s.eth_v4, (long long)s.eth_v6, (long long)s.eth_arp);
    printf("  apps: none=%lld dns=%lld tls=%lld http_host=%lld "
           "http_srv=%lld dhcp=%lld ssdp=%lld ssh=%lld rtsp=%lld mdns=%lld\n",
           (long long)s.app[0], (long long)s.app[1], (long long)s.app[2],
           (long long)s.app[3], (long long)s.app[4], (long long)s.app[5],
           (long long)s.app[6], (long long)s.app[7], (long long)s.app[8],
           (long long)s.app[9]);
    CHECK(r >= 0, "real pcap parse returned %lld", (long long)r);
    CHECK(s.total > 0, "real pcap delivered no packets");
    CHECK(s.errors == 0, "real pcap produced unexpected eth_type");
}

int main(int argc, char **argv)
{
    printf("networkpanda np_capture tests\n");
    RUN_GROUP(test_tls_sni);
    RUN_GROUP(test_dns_udp_tcp);
    RUN_GROUP(test_http_request);
    RUN_GROUP(test_http_response);
    RUN_GROUP(test_rtsp_and_ssh);
    RUN_GROUP(test_dhcp);
    RUN_GROUP(test_ssdp);
    RUN_GROUP(test_mdns);
    RUN_GROUP(test_arp);
    RUN_GROUP(test_vlan);
    RUN_GROUP(test_ipv6);
    RUN_GROUP(test_icmp_and_fragments);
    RUN_GROUP(test_flags);
    RUN_GROUP(test_linktypes);
    RUN_GROUP(test_truncation_and_unsupported);
    RUN_GROUP(test_fuzz);
    RUN_GROUP(test_pcap_formats);
    RUN_GROUP(test_pcapng_mixed_sections);
    RUN_GROUP(test_pcap_callback_stop);
    RUN_GROUP(test_pcap_errors);

    if (argc > 1) {
        for (int i = 1; i < argc; i++)
            run_real_pcap(argv[i]);
    }

    printf("Summary: %d checks, %d failures, %d/%d test groups passed\n",
           g_checks, g_fail, g_groups_passed, g_groups);
    if (g_fail != 0) {
        printf("TESTS FAILED\n");
        return 1;
    }
    printf("ALL %d PASSED\n", g_checks);
    return 0;
}
