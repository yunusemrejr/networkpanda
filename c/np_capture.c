/*
 * networkpanda - C capture & packet parsing library
 *
 * Classic pcap stream reader, AF_PACKET live capture, and a bounds-checked
 * L2-L7 parser. The packet parser performs no heap allocation and no reads
 * past the supplied buffer length; file readers bound block buffers to 16 MiB.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "np_capture.h"

#include <assert.h>
#include <stddef.h>

_Static_assert(sizeof(np_packet_t) == NP_PACKET_BYTES,
               "np_packet_t ABI drift: update NP_PACKET_BYTES and the Rust mirror");
/* Field-offset guards mirror the Rust repr(C) mirror in crates/np-core/src/ffi.rs.
 * Equal-sized field reordering inside np_packet_t keeps sizeof() green, so each
 * offset the Rust side reads is pinned here. */
#define NP_PKT_OFF(f) _Static_assert(offsetof(np_packet_t, f) == NP_PKT_OFF_##f, \
                                    "np_packet_t field " #f " moved")
#define NP_PKT_OFF_ts_ns 0
#define NP_PKT_OFF_caplen 8
#define NP_PKT_OFF_wirelen 12
#define NP_PKT_OFF_payload_len 16
#define NP_PKT_OFF_tcp_seq 20
#define NP_PKT_OFF_tcp_ack 24
#define NP_PKT_OFF_src_port 28
#define NP_PKT_OFF_dst_port 30
#define NP_PKT_OFF_eth_type 32
#define NP_PKT_OFF_tcp_window 34
#define NP_PKT_OFF_tls_version 36
#define NP_PKT_OFF_dns_qtype 38
#define NP_PKT_OFF_ip_version 40
#define NP_PKT_OFF_l4_proto 41
#define NP_PKT_OFF_tcp_flags 42
#define NP_PKT_OFF_ttl 43
#define NP_PKT_OFF_src_mac 44
#define NP_PKT_OFF_dst_mac 50
#define NP_PKT_OFF_src_ip 56
#define NP_PKT_OFF_dst_ip 72
#define NP_PKT_OFF_arp_op 88
#define NP_PKT_OFF_is_broadcast 89
#define NP_PKT_OFF_is_multicast 90
#define NP_PKT_OFF_dns_is_response 91
#define NP_PKT_OFF_app_kind 92
#define NP_PKT_OFF_dns_rcode 93
#define NP_PKT_OFF_dns_txid 94
#define NP_PKT_OFF_tls_cipher 96
#define NP_PKT_OFF_tls_handshake_type 98
#define NP_PKT_OFF__pad 99
#define NP_PKT_OFF_app_data 104
#define NP_PKT_OFF_app_extra 232
NP_PKT_OFF(ts_ns); NP_PKT_OFF(caplen); NP_PKT_OFF(wirelen); NP_PKT_OFF(payload_len);
NP_PKT_OFF(tcp_seq); NP_PKT_OFF(tcp_ack); NP_PKT_OFF(src_port); NP_PKT_OFF(dst_port);
NP_PKT_OFF(eth_type); NP_PKT_OFF(tcp_window); NP_PKT_OFF(tls_version); NP_PKT_OFF(dns_qtype);
NP_PKT_OFF(ip_version); NP_PKT_OFF(l4_proto); NP_PKT_OFF(tcp_flags); NP_PKT_OFF(ttl);
NP_PKT_OFF(src_mac); NP_PKT_OFF(dst_mac); NP_PKT_OFF(src_ip); NP_PKT_OFF(dst_ip);
NP_PKT_OFF(arp_op); NP_PKT_OFF(is_broadcast); NP_PKT_OFF(is_multicast);
NP_PKT_OFF(dns_is_response); NP_PKT_OFF(app_kind); NP_PKT_OFF(dns_rcode);
NP_PKT_OFF(dns_txid); NP_PKT_OFF(tls_cipher); NP_PKT_OFF(tls_handshake_type);
NP_PKT_OFF(_pad); NP_PKT_OFF(app_data); NP_PKT_OFF(app_extra);

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Largest record / frame buffer we are willing to hold. */
#define NP_MAX_PCAP_RECORD 262144u
#define NP_STR_HOST        sizeof(((np_packet_t *)0)->app_data)
#define NP_STR_EXTRA       sizeof(((np_packet_t *)0)->app_extra)

/* ------------------------------------------------------------------------- */
/* Small byte / string helpers                                               */
/* ------------------------------------------------------------------------- */

static uint16_t np_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t np_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t np_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int np_ctolower(int c)
{
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    return c;
}

static void np_copy_raw(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    size_t i = 0;

    if (cap == 0)
        return;
    while (i + 1 < cap && i < len) {
        dst[i] = (char)src[i];
        i++;
    }
    dst[i] = '\0';
}

static void np_copy_lower(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    size_t i = 0;

    if (cap == 0)
        return;
    while (i + 1 < cap && i < len) {
        dst[i] = (char)np_ctolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

static void np_copy_str(char *dst, size_t cap, const char *src)
{
    size_t i = 0;

    if (cap == 0)
        return;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static int np_ci_prefix(const uint8_t *s, uint32_t n, const char *lit)
{
    size_t l = strlen(lit);
    size_t i;

    if ((size_t)n < l)
        return 0;
    for (i = 0; i < l; i++) {
        if (np_ctolower((unsigned char)s[i]) !=
            np_ctolower((unsigned char)lit[i]))
            return 0;
    }
    return 1;
}

static int np_memfind(const uint8_t *hay, uint32_t hlen,
                      const char *needle, size_t nlen)
{
    uint32_t i;

    if (nlen == 0 || (size_t)hlen < nlen)
        return 0;
    for (i = 0; i + (uint32_t)nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0)
            return 1;
    }
    return 0;
}

static int np_trim_range(const uint8_t *p, uint32_t n,
                         uint32_t *start, uint32_t *end)
{
    uint32_t s = 0, e = n;

    while (s < e && (p[s] == ' ' || p[s] == '\t' || p[s] == '\r'))
        s++;
    while (e > s && (p[e - 1] == ' ' || p[e - 1] == '\t' ||
                     p[e - 1] == '\r' || p[e - 1] == '\n'))
        e--;
    *start = s;
    *end = e;
    return e > s;
}

/* Extract a header value from an HTTP-like message. Scans lines after the
 * first one, matching `name` (including the ':') case-insensitively. */
static int np_header_get(const uint8_t *p, uint32_t n, const char *name,
                         char *dst, size_t cap, int lower, int strip_host)
{
    size_t nlen = strlen(name);
    uint32_t pos = 0;
    uint32_t first_nl = 0;
    int have_nl = 0;

    if (cap > 0)
        dst[0] = '\0';
    while (pos < n) {
        if (p[pos] == '\n') {
            first_nl = pos;
            have_nl = 1;
            break;
        }
        pos++;
    }
    if (!have_nl)
        return 0;
    pos = first_nl + 1;
    while (pos < n) {
        uint32_t le = pos;
        int found;
        while (le < n && p[le] != '\n')
            le++;
        found = ((uint32_t)(le - pos) >= (uint32_t)nlen &&
                 np_ci_prefix(p + pos, le - pos, name));
        if (found) {
            uint32_t vs = pos + (uint32_t)nlen;
            uint32_t ve = le;
            if (ve > vs && p[ve - 1] == '\r')
                ve--;
            {
                uint32_t ts2 = 0, te2 = ve - vs;
                if (np_trim_range(p + vs, ve - vs, &ts2, &te2)) {
                    uint32_t base = vs;
                    vs = base + ts2;
                    ve = base + te2;
                } else {
                    vs = ve;
                }
            }
            if (ve > vs) {
                if (strip_host) {
                    uint32_t l = ve - vs;
                    if (l > 0 && p[vs] == '[') {
                        uint32_t i;
                        for (i = 1; i < l; i++) {
                            if (p[vs + i] == ']') {
                                if (i + 1 < l && p[vs + i + 1] == ':')
                                    l = i + 1;
                                break;
                            }
                        }
                    } else {
                        uint32_t i;
                        for (i = 0; i < l; i++) {
                            if (p[vs + i] == ':') {
                                l = i;
                                break;
                            }
                        }
                    }
                    while (l > 0 && p[vs + l - 1] == '.')
                        l--;
                    if (lower)
                        np_copy_lower(dst, cap, p + vs, l);
                    else
                        np_copy_raw(dst, cap, p + vs, l);
                } else if (lower) {
                    np_copy_lower(dst, cap, p + vs, ve - vs);
                } else {
                    np_copy_raw(dst, cap, p + vs, ve - vs);
                }
            }
            return 1;
        }
        if (le >= n)
            break;
        pos = le + 1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* DNS name decoding (shared by DNS queries and mDNS)                        */
/* ------------------------------------------------------------------------- */

static int np_dns_decode_name(const uint8_t *msg, uint32_t len, uint32_t off,
                              char *out, size_t outcap, uint32_t *next_out)
{
    uint32_t cur = off;
    uint32_t end_off = off;
    size_t olen = 0;
    int jumped = 0;
    int jumps = 0;
    int steps = 0;

    if (outcap == 0)
        return -1;
    out[0] = '\0';
    if (off >= len)
        return -1;

    for (;;) {
        uint8_t b;
        uint8_t lab;
        uint32_t i;

        if (cur >= len)
            return -1;
        b = msg[cur];
        if (b == 0) {
            if (!jumped)
                end_off = cur + 1;
            break;
        }
        if ((b & 0xc0) == 0xc0) {
            uint16_t ptr;
            if (cur + 1 >= len)
                return -1;
            ptr = (uint16_t)(((uint16_t)(b & 0x3f) << 8) | msg[cur + 1]);
            if ((uint32_t)ptr >= len)
                return -1;
            if (!jumped) {
                end_off = cur + 2;
                jumped = 1;
            }
            if (++jumps > 16)
                return -1;
            cur = ptr;
            continue;
        }
        if ((b & 0xc0) != 0)
            return -1;
        lab = b;
        if (lab > 63)
            return -1;
        if (++steps > 256)
            return -1;
        cur++;
        if (cur + (uint32_t)lab > len)
            return -1;
        if (olen > 0) {
            if (olen + 1 < outcap)
                out[olen++] = '.';
        }
        for (i = 0; i < (uint32_t)lab; i++) {
            uint8_t c = msg[cur + i];
            c = (uint8_t)np_ctolower((int)c);
            if (olen + 1 < outcap)
                out[olen++] = (char)c;
        }
        cur += (uint32_t)lab;
    }
    out[olen] = '\0';
    if (next_out)
        *next_out = end_off;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Application-layer extractors                                              */
/* ------------------------------------------------------------------------- */

static void np_parse_dns(np_packet_t *out, uint8_t l4, const uint8_t *p,
                         uint32_t n)
{
    const uint8_t *d = p;
    uint32_t dn = n;
    uint16_t flags, qd, qtype;
    uint32_t next = 0;
    char name[128];
    int qr;

    /* TCP DNS normally prefixes the message with a 2-byte length. */
    if (l4 == 6 && dn >= 14 && (uint32_t)np_be16(p) + 2u == dn) {
        d = p + 2;
        dn -= 2;
    }
    if (dn < 12)
        return;
    out->dns_txid = np_be16(d);
    flags = np_be16(d + 2);
    qr = (flags & 0x8000) != 0;
    if (qr) {
        out->dns_is_response = 1;
        out->dns_rcode = (uint8_t)(flags & 0x000fu);
    }
    qd = np_be16(d + 4);
    if (qd < 1)
        return;
    if (np_dns_decode_name(d, dn, 12, name, sizeof(name), &next) != 0)
        return;
    if (next + 4 > dn)
        return;
    qtype = np_be16(d + next);
    out->dns_qtype = qtype;
    np_copy_str(out->app_data, NP_STR_HOST, name);
    if (qr)
        return;
    out->app_kind = NP_APP_DNS_QUERY;
}

static void np_parse_mdns(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    uint16_t flags, qd, an, ns, ar;
    uint32_t off = 12;
    uint32_t counts[3];
    int sec, rr;
    int have_ptr = 0, have_srv = 0;

    if (n < 12)
        return;
    flags = np_be16(p + 2);
    if ((flags & 0x8000) == 0)
        return;
    out->dns_is_response = 1;
    qd = np_be16(p + 4);
    an = np_be16(p + 6);
    ns = np_be16(p + 8);
    ar = np_be16(p + 10);

    for (rr = 0; rr < (int)qd; rr++) {
        char tmp[128];
        uint32_t next = 0;
        if (np_dns_decode_name(p, n, off, tmp, sizeof(tmp), &next) != 0)
            return;
        off = next;
        if (off + 4 > n)
            return;
        if (rr == 0)
            out->dns_qtype = np_be16(p + off);
        off += 4;
    }

    counts[0] = an;
    counts[1] = ns;
    counts[2] = ar;
    for (sec = 0; sec < 3; sec++) {
        for (rr = 0; rr < (int)counts[sec]; rr++) {
            char name[128];
            uint32_t next = 0;
            uint16_t rtype, rdlen;
            uint32_t rstart, rend;
            if (np_dns_decode_name(p, n, off, name, sizeof(name), &next) != 0)
                goto done;
            off = next;
            if (off + 10 > n)
                goto done;
            rtype = np_be16(p + off);
            rdlen = np_be16(p + off + 8);
            rstart = off + 10;
            rend = rstart + (uint32_t)rdlen;
            if (rend > n)
                goto done;

            if (rtype == 12 && !have_ptr) {
                if (name[0] == '_') {
                    np_copy_str(out->app_data, NP_STR_HOST, name);
                    have_ptr = 1;
                } else if (rdlen > 0) {
                    char tname[128];
                    uint32_t tnext = 0;
                    if (np_dns_decode_name(p, n, rstart, tname,
                                           sizeof(tname), &tnext) == 0 &&
                        tnext <= rend && tname[0] == '_') {
                        np_copy_str(out->app_data, NP_STR_HOST, tname);
                        have_ptr = 1;
                    }
                }
            } else if (rtype == 33 && !have_srv) {
                if (rdlen >= 7) {
                    char tname[128];
                    uint32_t tnext = 0;
                    if (np_dns_decode_name(p, n, rstart + 6, tname,
                                           sizeof(tname), &tnext) == 0 &&
                        tnext <= rend && tname[0] != '\0') {
                        np_copy_str(out->app_extra, NP_STR_EXTRA, tname);
                        have_srv = 1;
                    }
                }
            }
            off = rend;
        }
    }

done:
    if (have_ptr || have_srv) {
        out->app_kind = NP_APP_MDNS;
    } else {
        out->app_kind = NP_APP_NONE;
    }
}

static void np_parse_dhcp(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    uint32_t i = 240;

    if (n < 240)
        return;
    if (p[236] != 0x63 || p[237] != 0x82 ||
        p[238] != 0x53 || p[239] != 0x63)
        return;
    out->app_kind = NP_APP_DHCP;
    while (i < n) {
        uint8_t code = p[i++];
        uint8_t l;
        if (code == 0)
            continue;
        if (code == 255)
            break;
        if (i >= n)
            break;
        l = p[i++];
        if ((uint32_t)l > n - i)
            break;
        if (code == 12)
            np_copy_raw(out->app_data, NP_STR_HOST, p + i, l);
        else if (code == 60)
            np_copy_raw(out->app_extra, NP_STR_EXTRA, p + i, l);
        i += (uint32_t)l;
    }
}

static int np_parse_ssdp(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    int ok = 0;
    int f1, f2;

    if (n >= 12 && memcmp(p, "HTTP/1.1 200", 12) == 0)
        ok = 1;
    else if (n >= 6 && np_ci_prefix(p, 6, "NOTIFY"))
        ok = 1;
    if (!ok)
        return 0;

    f1 = np_header_get(p, n, "SERVER:", out->app_data, NP_STR_HOST, 0, 0);
    f2 = np_header_get(p, n, "USN:", out->app_extra, NP_STR_EXTRA, 0, 0);
    if ((f1 && out->app_data[0] != '\0') ||
        (f2 && out->app_extra[0] != '\0')) {
        out->app_kind = NP_APP_SSDP;
        return 1;
    }
    return 0;
}

static int np_parse_ssh(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    uint32_t i, l;

    if (n < 4 || memcmp(p, "SSH-", 4) != 0)
        return 0;
    l = 0;
    while (l < n && p[l] != '\r' && p[l] != '\n')
        l++;
    i = 0;
    while (i + 1 < NP_STR_HOST && i < l) {
        out->app_data[i] = (char)p[i];
        i++;
    }
    out->app_data[i] = '\0';
    out->app_kind = NP_APP_SSH_BANNER;
    return 1;
}

static int np_tls_is_grease(uint16_t v)
{
    return (v & 0x0f0fu) == 0x0a0au && ((v >> 8) == (v & 0xffu));
}

static int np_parse_tls(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    uint32_t rlen, rec_end, hs_len, hs_end, q, exend;
    uint8_t htype;
    uint16_t ver;
    uint16_t cipher = 0;
    char sni_tmp[128];
    int found_sni = 0;
    sni_tmp[0] = '\0';

    if (n < 5)
        return 0;
    if (p[0] != 0x16)
        return 0;
    if (p[1] != 0x03 || p[2] > 0x04)
        return 0;
    rlen = np_be16(p + 3);
    if (rlen > n - 5)
        return 0;
    rec_end = 5 + rlen;
    if (rlen < 4)
        return 0;
    htype = p[5];
    if (htype != 0x01 && htype != 0x02)
        return 0;
    hs_len = ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) | p[8];
    hs_end = 9 + hs_len;
    if (hs_end > n || hs_end > rec_end)
        return 0;
    if (hs_end < 43)
        return 0;

    ver = np_be16(p + 9);
    q = 43;
    /* session id */
    if (q + 1 > hs_end)
        return 0;
    {
        uint8_t sid = p[q];
        q += 1;
        if (q + sid > hs_end)
            return 0;
        q += sid;
    }
    if (htype == 0x01) {
        /* ClientHello: cipher suites list + compression methods list */
        if (q + 2 > hs_end)
            return 0;
        {
            uint16_t cs = np_be16(p + q);
            q += 2;
            if (q + cs > hs_end)
                return 0;
            q += cs;
        }
        if (q + 1 > hs_end)
            return 0;
        {
            uint8_t cm = p[q];
            q += 1;
            if (q + cm > hs_end)
                return 0;
            q += cm;
        }
    } else {
        /* ServerHello: single selected cipher suite + compression method */
        if (q + 3 > hs_end)
            return 0;
        cipher = np_be16(p + q);
        q += 3;
    }
    if (q + 2 <= hs_end) {
        uint16_t ext_total = np_be16(p + q);
        q += 2;
        if (q + ext_total > hs_end)
            return 0;
        exend = q + ext_total;
        while (q + 4 <= exend) {
            uint16_t etype = np_be16(p + q);
            uint16_t elen = np_be16(p + q + 2);
            q += 4;
            if (q + elen > exend)
                return 0;
            if (htype == 0x01 && etype == 0 && !found_sni) {
                if (elen >= 5) {
                    uint16_t list_len = np_be16(p + q);
                    if ((uint32_t)list_len + 2 <= elen) {
                        uint32_t r = q + 2;
                        uint32_t rend = r + list_len;
                        while (r + 3 <= rend) {
                            uint8_t nt = p[r];
                            uint16_t nl = np_be16(p + r + 1);
                            r += 3;
                            if (r + nl > rend)
                                break;
                            if (nt == 0 && nl > 0) {
                                np_copy_lower(sni_tmp, sizeof(sni_tmp),
                                              p + r, nl);
                                found_sni = 1;
                                break;
                            }
                            r += nl;
                        }
                    }
                }
            } else if (etype == 0x002bu) {
                /* TLS supported_versions extension (RFC 8446) */
                if (htype == 0x01 && elen >= 3) {
                    uint8_t vlen = p[q];
                    if ((uint32_t)vlen + 1u <= elen && (vlen & 1u) == 0u) {
                        uint16_t best = 0;
                        uint32_t vi;
                        for (vi = 0; vi + 2u <= vlen; vi += 2u) {
                            uint16_t v = np_be16(p + q + 1 + vi);
                            if (!np_tls_is_grease(v) && v >= 0x0300u && v <= 0x0304u && v > best)
                                best = v;
                        }
                        if (best != 0)
                            ver = best;
                    }
                } else if (htype == 0x02 && elen == 2) {
                    uint16_t v = np_be16(p + q);
                    if (!np_tls_is_grease(v) && v >= 0x0300u && v <= 0x0304u)
                        ver = v;
                }
            }
            q += elen;
        }
    }
    if (found_sni) {
        np_copy_str(out->app_data, NP_STR_HOST, sni_tmp);
        out->app_kind = NP_APP_TLS_SNI;
    }
    out->tls_version = ver;
    out->tls_cipher = cipher;
    out->tls_handshake_type = htype;
    return 1;
}

static int np_parse_http_request(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    static const char *const methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ",
        "OPTIONS ", "PATCH ", "CONNECT "
    };
    size_t i;
    uint32_t line_len;
    int matched = 0;

    for (i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t ml = strlen(methods[i]);
        if ((size_t)n >= ml && memcmp(p, methods[i], ml) == 0) {
            matched = 1;
            break;
        }
    }
    if (!matched)
        return 0;
    line_len = 0;
    while (line_len < n && p[line_len] != '\n')
        line_len++;
    if (!np_memfind(p, line_len, " HTTP/1.", 8))
        return 0;
    out->app_kind = NP_APP_HTTP_HOST;
    np_header_get(p, n, "Host:", out->app_data, NP_STR_HOST, 1, 1);
    np_header_get(p, n, "User-Agent:", out->app_extra, NP_STR_EXTRA, 0, 0);
    return 1;
}

static int np_parse_http_response(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    if (n < 8 || memcmp(p, "HTTP/1.", 7) != 0)
        return 0;
    out->app_kind = NP_APP_HTTP_SERVER;
    np_header_get(p, n, "Server:", out->app_data, NP_STR_HOST, 0, 0);
    np_header_get(p, n, "X-Powered-By:", out->app_extra, NP_STR_EXTRA, 0, 0);
    return 1;
}

static int np_parse_rtsp_response(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    if (n < 5 || memcmp(p, "RTSP/", 5) != 0)
        return 0;
    out->app_kind = NP_APP_RTSP_SERVER;
    np_header_get(p, n, "Server:", out->app_data, NP_STR_HOST, 0, 0);
    return 1;
}

/* TCP application protocols, in priority order: SSH > TLS > HTTP/RTSP. */
static int np_parse_tcp_app(np_packet_t *out, const uint8_t *p, uint32_t n)
{
    if (np_parse_ssh(out, p, n))
        return 1;
    if (np_parse_tls(out, p, n))
        return 1;
    if (np_parse_http_request(out, p, n))
        return 1;
    if (np_parse_http_response(out, p, n))
        return 1;
    if (np_parse_rtsp_response(out, p, n))
        return 1;
    return 0;
}

static void np_extract_app(np_packet_t *out, uint8_t l4, const uint8_t *p,
                           uint32_t n)
{
    int dst53 = (out->src_port == 53 || out->dst_port == 53);
    int dst67 = (out->src_port == 67 || out->dst_port == 67 ||
                 out->src_port == 68 || out->dst_port == 68);
    int dst1900 = (out->src_port == 1900 || out->dst_port == 1900);
    int dst5353 = (out->src_port == 5353 || out->dst_port == 5353);

    if (!p || n == 0)
        return;
    if (l4 == 6) {
        if (np_parse_tcp_app(out, p, n))
            return;
    }
    if ((l4 == 6 || l4 == 17) && dst53) {
        np_parse_dns(out, l4, p, n);
        return;
    }
    if (l4 != 17)
        return;
    if (dst67) {
        np_parse_dhcp(out, p, n);
        return;
    }
    if (dst1900) {
        np_parse_ssdp(out, p, n);
        return;
    }
    if (dst5353) {
        np_parse_mdns(out, p, n);
        return;
    }
}

/* ------------------------------------------------------------------------- */
/* L4 / L3 / L2 parsing                                                      */
/* ------------------------------------------------------------------------- */

static void np_parse_l4(const uint8_t *p, uint32_t cap, uint8_t proto,
                        np_packet_t *out)
{
    /* l4_proto carries 6/17/1/58 only; anything else (unknown next-header
     * values, No Next Header 59) stays 0 per np_capture.h. */
    out->l4_proto =
        (proto == 6u || proto == 17u || proto == 1u || proto == 58u) ? proto : 0;
    switch (proto) {
    case 6: {
        uint32_t doff;
        if (cap < 20)
            return;
        out->src_port = np_be16(p);
        out->dst_port = np_be16(p + 2);
        out->tcp_seq = np_be32(p + 4);
        out->tcp_ack = np_be32(p + 8);
        doff = (uint32_t)(p[12] >> 4) * 4u;
        out->tcp_flags = (uint8_t)(p[13] & 0x3f);
        out->tcp_window = np_be16(p + 14);
        if (doff < 20 || doff > cap)
            return;
        out->payload_len = cap - doff;
        np_extract_app(out, 6, p + doff, out->payload_len);
        break;
    }
    case 17: {
        uint32_t ulen, wire, avail;
        if (cap < 8)
            return;
        out->src_port = np_be16(p);
        out->dst_port = np_be16(p + 2);
        ulen = np_be16(p + 4);
        wire = ulen >= 8 ? ulen - 8 : 0;
        avail = cap - 8;
        if (wire > avail)
            wire = avail;
        out->payload_len = wire;
        np_extract_app(out, 17, p + 8, wire);
        break;
    }
    case 1:
    case 58:
        break;
    default:
        break;
    }
}

static int np_parse_arp(const uint8_t *p, uint32_t len, np_packet_t *out)
{
    if (len < 28)
        return 0;
    if (np_be16(p) != 1 || np_be16(p + 2) != 0x0800)
        return 0;
    if (p[4] != 6 || p[5] != 4)
        return 0;
    {
        uint16_t oper = np_be16(p + 6);
        out->arp_op = oper == 1 ? 1 : (oper == 2 ? 2 : 0);
    }
    memcpy(out->src_mac, p + 8, 6);
    memcpy(out->src_ip, p + 14, 4);
    memcpy(out->dst_mac, p + 18, 6);
    memcpy(out->dst_ip, p + 24, 4);
    out->ip_version = 0;
    out->l4_proto = 0;
    return 1;
}

static int np_parse_ipv4(const uint8_t *p, uint32_t len, np_packet_t *out)
{
    uint32_t ihl, tot, bound, l4cap;
    uint16_t frag;

    if (len < 20)
        return 0;
    if ((p[0] >> 4) != 4)
        return 0;
    ihl = (uint32_t)(p[0] & 0x0f) * 4u;
    if (ihl < 20 || ihl > len)
        return 0;
    tot = np_be16(p + 2);
    if (tot < ihl)
        return 0;

    out->ip_version = 4;
    out->ttl = p[8];
    memcpy(out->src_ip, p + 12, 4);
    memcpy(out->dst_ip, p + 16, 4);
    if (p[16] == 255 && p[17] == 255 && p[18] == 255 && p[19] == 255)
        out->is_broadcast = 1;
    if ((p[16] & 0xf0) == 0xe0)
        out->is_multicast = 1;

    frag = np_be16(p + 6);
    if ((frag & 0x1fff) != 0) {
        /* Non-first fragment: produced, but no L4 parsing. */
        out->l4_proto = 0;
        out->payload_len = 0;
        return 1;
    }

    bound = len < tot ? len : tot;
    l4cap = bound - ihl;
    np_parse_l4(p + ihl, l4cap, p[9], out);
    return 1;
}

static int np_parse_ipv6(const uint8_t *p, uint32_t len, np_packet_t *out)
{
    uint32_t plen, bound, cur;
    uint8_t nh;
    uint64_t total64;

    if (len < 40)
        return 0;
    if ((p[0] >> 4) != 6)
        return 0;
    out->ip_version = 6;
    out->ttl = p[7];
    memcpy(out->src_ip, p + 8, 16);
    memcpy(out->dst_ip, p + 24, 16);
    if (p[24] == 0xff)
        out->is_multicast = 1;

    plen = np_be16(p + 4);
    total64 = 40ull + (uint64_t)plen;
    bound = total64 < (uint64_t)len ? (uint32_t)total64 : len;
    cur = 40;
    nh = p[6];

    for (;;) {
        if (nh == 0 || nh == 43 || nh == 60) {
            uint32_t elen;
            if (cur + 2 > bound)
                goto trunc_ext;
            elen = ((uint32_t)p[cur + 1] + 1u) * 8u;
            if (elen == 0 || cur + elen > bound)
                goto trunc_ext;
            nh = p[cur];
            cur += elen;
            continue;
        }
        if (nh == 44) {
            uint16_t fo;
            if (cur + 8 > bound)
                goto trunc_ext;
            fo = np_be16(p + cur + 2);
            nh = p[cur];
            cur += 8;
            if ((fo & 0xfff8) != 0) {
                out->l4_proto = 0;
                out->payload_len = 0;
                return 1;
            }
            continue;
        }
        if (nh == 51) {
            uint32_t elen;
            if (cur + 2 > bound)
                goto trunc_ext;
            elen = ((uint32_t)p[cur + 1] + 2u) * 4u;
            if (elen == 0 || cur + elen > bound)
                goto trunc_ext;
            nh = p[cur];
            cur += elen;
            continue;
        }
        break;
    }
    np_parse_l4(p + cur, bound - cur, nh, out);
    return 1;

trunc_ext:
    out->l4_proto = 0;
    out->payload_len = 0;
    return 1;
}

static int np_parse_by_ethertype(uint16_t etype, const uint8_t *p,
                                 uint32_t len, np_packet_t *out)
{
    switch (etype) {
    case 0x0806:
        out->eth_type = 0x0806;
        return np_parse_arp(p, len, out);
    case 0x0800:
        out->eth_type = 0x0800;
        return np_parse_ipv4(p, len, out);
    case 0x86dd:
        out->eth_type = 0x86dd;
        return np_parse_ipv6(p, len, out);
    default:
        return 0;
    }
}

int np_capture_check_linktype(uint32_t linktype)
{
    switch (linktype) {
    case 1:
    case 101:
    case 113:
    case 276:
        return 0;
    default:
        return -1;
    }
}

int np_parse_ethernet(const uint8_t *buf, uint32_t len, uint64_t ts_ns,
                      np_packet_t *out)
{
    uint32_t off;
    uint16_t etype;

    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    out->ts_ns = ts_ns;
    out->caplen = len;
    out->wirelen = len;
    if (!buf)
        return -1;
    if (len < 14)
        return 0;

    memcpy(out->dst_mac, buf, 6);
    memcpy(out->src_mac, buf + 6, 6);
    if (out->dst_mac[0] == 0xff && out->dst_mac[1] == 0xff &&
        out->dst_mac[2] == 0xff && out->dst_mac[3] == 0xff &&
        out->dst_mac[4] == 0xff && out->dst_mac[5] == 0xff) {
        out->is_broadcast = 1;
    } else if (out->dst_mac[0] & 0x01) {
        out->is_multicast = 1;
    }

    etype = np_be16(buf + 12);
    off = 14;
    while (etype == 0x8100 || etype == 0x88a8 || etype == 0x9100) {
        if (len - off < 4)
            return 0;
        etype = np_be16(buf + off + 2);
        off += 4;
    }
    return np_parse_by_ethertype(etype, buf + off, len - off, out);
}

int np_parse_linktype(uint32_t linktype, const uint8_t *buf, uint32_t len,
                      uint64_t ts_ns, np_packet_t *out)
{
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    out->ts_ns = ts_ns;
    out->caplen = len;
    out->wirelen = len;
    if (!buf)
        return -1;

    if (linktype == 1) {
        int r = np_parse_ethernet(buf, len, ts_ns, out);
        if (r < 0)
            return r;
        return r;
    }
    if (linktype == 101) {
        uint8_t v;
        if (len < 1)
            return 0;
        v = (uint8_t)(buf[0] >> 4);
        if (v == 4)
            return np_parse_by_ethertype(0x0800, buf, len, out);
        if (v == 6)
            return np_parse_by_ethertype(0x86dd, buf, len, out);
        return 0;
    }
    if (linktype == 113) {
        uint16_t proto;
        if (len < 16)
            return 0;
        proto = np_be16(buf + 14);
        return np_parse_by_ethertype(proto, buf + 16, len - 16, out);
    }
    if (linktype == 276) {
        uint16_t proto;
        if (len < 20)
            return 0;
        proto = np_be16(buf + 0);
        return np_parse_by_ethertype(proto, buf + 20, len - 20, out);
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Classic pcap stream reader                                                */
/* ------------------------------------------------------------------------- */

/* Returns 0 on success (got == n), -1 on I/O error; *got reports bytes read. */
static int np_read_exact(int fd, uint8_t *buf, size_t n, size_t *got)
{
    size_t off = 0;

    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            *got = off;
            return -1;
        }
        if (r == 0)
            break;
        off += (size_t)r;
    }
    *got = off;
    return 0;
}

int64_t np_capture_stream_fd(int fd, np_packet_cb cb, void *user)
{
    uint8_t hdr[24];
    uint8_t rec[16];
    uint8_t pktbuf[NP_MAX_PCAP_RECORD];
    size_t got = 0;
    int big_endian = 0;
    int nanosec = 0;
    uint32_t linktype;
    int64_t delivered = 0;

    if (!cb)
        return NP_ERR_FORMAT;

    if (np_read_exact(fd, hdr, sizeof(hdr), &got) != 0)
        return NP_ERR_READ;
    if (got < sizeof(hdr))
        return NP_ERR_FORMAT;

    /* Classic pcap magics, compared as raw file bytes. */
    if (hdr[0] == 0xd4 && hdr[1] == 0xc3 && hdr[2] == 0xb2 && hdr[3] == 0xa1) {
        big_endian = 0;
        nanosec = 0;
    } else if (hdr[0] == 0xa1 && hdr[1] == 0xb2 &&
               hdr[2] == 0xc3 && hdr[3] == 0xd4) {
        big_endian = 1;
        nanosec = 0;
    } else if (hdr[0] == 0x4d && hdr[1] == 0x3c &&
               hdr[2] == 0xb2 && hdr[3] == 0xa1) {
        big_endian = 0;
        nanosec = 1;
    } else if (hdr[0] == 0xa1 && hdr[1] == 0xb2 &&
               hdr[2] == 0x3c && hdr[3] == 0x4d) {
        big_endian = 1;
        nanosec = 1;
    } else {
        return NP_ERR_FORMAT;
    }

    linktype = big_endian ? np_be32(hdr + 20) : np_le32(hdr + 20);
    linktype &= 0x0fffffffu;
    if (np_capture_check_linktype(linktype) != 0)
        return NP_ERR_LINKTYPE;

    for (;;) {
        uint32_t ts_sec, ts_frac, incl_len, orig_len;
        uint64_t ts_ns;
        np_packet_t pkt;
        int pr;

        if (np_read_exact(fd, rec, sizeof(rec), &got) != 0)
            return NP_ERR_READ;
        if (got == 0)
            return delivered; /* clean EOF at a record boundary */
        if (got < sizeof(rec))
            return NP_ERR_FORMAT; /* truncated record header */

        if (big_endian) {
            ts_sec = np_be32(rec);
            ts_frac = np_be32(rec + 4);
            incl_len = np_be32(rec + 8);
            orig_len = np_be32(rec + 12);
        } else {
            ts_sec = np_le32(rec);
            ts_frac = np_le32(rec + 4);
            incl_len = np_le32(rec + 8);
            orig_len = np_le32(rec + 12);
        }
        if (incl_len > NP_MAX_PCAP_RECORD)
            return NP_ERR_FORMAT;

        if (np_read_exact(fd, pktbuf, incl_len, &got) != 0)
            return NP_ERR_READ;
        if (got < incl_len)
            return NP_ERR_FORMAT; /* mid-record EOF */

        ts_ns = (uint64_t)ts_sec * 1000000000ull;
        ts_ns += nanosec ? (uint64_t)ts_frac
                         : (uint64_t)ts_frac * 1000ull;

        pr = np_parse_linktype(linktype, pktbuf, incl_len, ts_ns, &pkt);
        if (pr <= 0)
            continue;
        pkt.caplen = incl_len;
        pkt.wirelen = orig_len;
        delivered++;
        if (cb(&pkt, user) != 0)
            return delivered;
    }
}

/* ------------------------------------------------------------------------- */
/* pcapng reader (Enhanced Packet Blocks / Simple Packet Blocks)             */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t linktype;
    uint8_t tsresol;
} np_ng_iface;

static uint64_t np_ng_ts_ns(uint64_t ts, uint8_t resol)
{
    unsigned exp;
    uint64_t mul = 1;
    unsigned i;

    if (resol & 0x80u) {
        unsigned __int128 ns;
        exp = resol & 0x7fu;
        if (exp >= 64u)
            return UINT64_MAX;
        ns = ((unsigned __int128)ts * 1000000000ull) >> exp;
        return ns > UINT64_MAX ? UINT64_MAX : (uint64_t)ns;
    }
    if (resol < 9u) {
        for (i = resol; i < 9u; i++) {
            if (mul > UINT64_MAX / 10ull)
                return UINT64_MAX;
            mul *= 10ull;
        }
        if (ts > UINT64_MAX / mul)
            return UINT64_MAX;
        return ts * mul;
    }
    if (resol == 9u)
        return ts;
    for (i = 9u; i < resol; i++) {
        if (mul > UINT64_MAX / 10ull)
            return 0;
        mul *= 10ull;
    }
    return ts / mul;
}

static int64_t np_capture_pcapng(int fd, np_packet_cb cb, void *user)
{
    uint8_t pre[12];
    size_t got = 0;
    int be;
    uint32_t first_len;
    uint8_t *buf = NULL;
    size_t buf_cap = 0;
    np_ng_iface ifaces[32];
    uint32_t iface_count = 0;
    int64_t delivered = 0;

    memset(ifaces, 0, sizeof(ifaces));
    if (np_read_exact(fd, pre, sizeof(pre), &got) != 0)
        return NP_ERR_READ;
    if (got < sizeof(pre))
        return NP_ERR_FORMAT;
    if (!(pre[0] == 0x0a && pre[1] == 0x0d && pre[2] == 0x0d && pre[3] == 0x0a))
        return NP_ERR_FORMAT;
    if (pre[8] == 0x4d && pre[9] == 0x3c && pre[10] == 0x2b && pre[11] == 0x1a)
        be = 0;
    else if (pre[8] == 0x1a && pre[9] == 0x2b && pre[10] == 0x3c && pre[11] == 0x4d)
        be = 1;
    else
        return NP_ERR_FORMAT;
    first_len = be ? np_be32(pre + 4) : np_le32(pre + 4);
    if (first_len < 28u || (first_len & 3u) != 0u || first_len > (16u << 20))
        return NP_ERR_FORMAT;

    /* Consume the rest of the Section Header Block. */
    {
        size_t rest = (size_t)first_len - sizeof(pre);
        uint8_t *tmp = (uint8_t *)malloc(rest);
        if (!tmp)
            return NP_ERR_NOMEM;
        if (np_read_exact(fd, tmp, rest, &got) != 0) {
            free(tmp);
            return NP_ERR_READ;
        }
        if (got < rest) {
            free(tmp);
            return NP_ERR_FORMAT;
        }
        if ((be ? np_be32(tmp + rest - 4) : np_le32(tmp + rest - 4)) != first_len) {
            free(tmp);
            return NP_ERR_FORMAT;
        }
        free(tmp);
    }

    for (;;) {
        uint8_t hdr[8];
        uint32_t btype, blen, clen;

        if (np_read_exact(fd, hdr, sizeof(hdr), &got) != 0) {
            free(buf);
            return NP_ERR_READ;
        }
        if (got == 0) {
            free(buf);
            return delivered;
        }
        if (got < sizeof(hdr)) {
            free(buf);
            return NP_ERR_FORMAT;
        }
        btype = be ? np_be32(hdr) : np_le32(hdr);
        blen = be ? np_be32(hdr + 4) : np_le32(hdr + 4);
        if (hdr[0] == 0x0a && hdr[1] == 0x0d && hdr[2] == 0x0d &&
            hdr[3] == 0x0a) {
            /* Section Header Block: read its Byte-Order Magic sequentially
             * (nonseekable pipes included) before decoding any field, consume
             * the rest of the block, then continue with the next block. */
            uint8_t bom[4];
            uint8_t *rest;
            uint32_t rlen, i;
            if (np_read_exact(fd, bom, sizeof(bom), &got) != 0) {
                free(buf);
                return NP_ERR_READ;
            }
            if (got < sizeof(bom)) {
                free(buf);
                return NP_ERR_FORMAT;
            }
            if (bom[0] == 0x4d && bom[1] == 0x3c && bom[2] == 0x2b &&
                bom[3] == 0x1a)
                be = 0;
            else if (bom[0] == 0x1a && bom[1] == 0x2b && bom[2] == 0x3c &&
                     bom[3] == 0x4d)
                be = 1;
            else {
                free(buf);
                return NP_ERR_FORMAT;
            }
            blen = be ? np_be32(hdr + 4) : np_le32(hdr + 4);
            if (blen < 28u || (blen & 3u) != 0u || blen > (16u << 20)) {
                free(buf);
                return NP_ERR_FORMAT;
            }
            rlen = blen - 12u; /* bytes after type+length+BOM already read */
            rest = (uint8_t *)malloc(rlen ? rlen : 1u);
            if (!rest) {
                free(buf);
                return NP_ERR_NOMEM;
            }
            if (rlen > 0u &&
                np_read_exact(fd, rest, rlen, &got) != 0) {
                free(rest);
                free(buf);
                return NP_ERR_READ;
            }
            if (rlen > 0u && got < rlen) {
                free(rest);
                free(buf);
                return NP_ERR_FORMAT;
            }
            if ((be ? np_be32(rest + rlen - 4u) : np_le32(rest + rlen - 4u)) !=
                blen) {
                free(rest);
                free(buf);
                return NP_ERR_FORMAT;
            }
            for (i = 0; i < 32u; i++)
                memset(&ifaces[i], 0, sizeof(ifaces[i]));
            iface_count = 0u;
            free(rest);
            continue;
        }
        if (blen < 12u || (blen & 3u) != 0u || blen > (16u << 20)) {
            free(buf);
            return NP_ERR_FORMAT;
        }
        clen = blen - 12u;
        if ((size_t)clen + 4u > buf_cap) {
            size_t need = (size_t)clen + 4u;
            uint8_t *nb = (uint8_t *)realloc(buf, need);
            if (!nb) {
                free(buf);
                return NP_ERR_NOMEM;
            }
            buf = nb;
            buf_cap = need;
        }
        if (clen > 0 && np_read_exact(fd, buf, clen, &got) != 0) {
            free(buf);
            return NP_ERR_READ;
        }
        if (got < clen) {
            free(buf);
            return NP_ERR_FORMAT;
        }
        if (np_read_exact(fd, buf + clen, 4u, &got) != 0) {
            free(buf);
            return NP_ERR_READ;
        }
        if (got < 4u) {
            free(buf);
            return NP_ERR_FORMAT;
        }
        if ((be ? np_be32(buf + clen) : np_le32(buf + clen)) != blen) {
            free(buf);
            return NP_ERR_FORMAT;
        }

        if (btype == 1u) { /* Interface Description Block */
            uint32_t linktype;
            uint8_t resol = 6;
            size_t off;
            if (clen < 8u)
                continue;
            linktype = be ? (uint32_t)np_be16(buf) : (uint32_t)(buf[0] | (buf[1] << 8));
            off = 8;
            while (off + 4u <= clen) {
                uint16_t code = be ? np_be16(buf + off)
                                   : (uint16_t)(buf[off] | (buf[off + 1] << 8));
                uint16_t len = be ? np_be16(buf + off + 2)
                                  : (uint16_t)(buf[off + 2] | (buf[off + 3] << 8));
                if (code == 0)
                    break;
                if (off + 4u + len > clen)
                    break;
                if (code == 9u && len >= 1u)
                    resol = buf[off + 4u];
                off += 4u + ((size_t)(len + 3u) & ~(size_t)3u);
            }
            if (iface_count < (uint32_t)(sizeof(ifaces) / sizeof(ifaces[0]))) {
                ifaces[iface_count].linktype = linktype & 0x0fffffffu;
                ifaces[iface_count].tsresol = resol;
                iface_count++;
            }
        } else if (btype == 6u) { /* Enhanced Packet Block */
            uint32_t ifid, tsh, tsl, caplen, origlen, linktype;
            uint8_t resol;
            uint64_t ts;
            np_packet_t pkt;
            int pr;
            if (clen < 20u) {
                free(buf);
                return NP_ERR_FORMAT;
            }
            ifid = be ? np_be32(buf) : np_le32(buf);
            tsh = be ? np_be32(buf + 4) : np_le32(buf + 4);
            tsl = be ? np_be32(buf + 8) : np_le32(buf + 8);
            caplen = be ? np_be32(buf + 12) : np_le32(buf + 12);
            origlen = be ? np_be32(buf + 16) : np_le32(buf + 16);
            if (ifid >= iface_count || caplen > NP_MAX_PCAP_RECORD ||
                (uint64_t)caplen + 20ull > (uint64_t)clen) {
                free(buf);
                return NP_ERR_FORMAT;
            }
            linktype = ifaces[ifid].linktype;
            resol = ifaces[ifid].tsresol;
            if (np_capture_check_linktype(linktype) != 0)
                continue;
            ts = np_ng_ts_ns(((uint64_t)tsh << 32) | (uint64_t)tsl, resol);
            pr = np_parse_linktype(linktype, buf + 20, caplen, ts, &pkt);
            if (pr <= 0)
                continue;
            pkt.caplen = caplen;
            pkt.wirelen = origlen;
            delivered++;
            if (cb(&pkt, user) != 0) {
                free(buf);
                return delivered;
            }
        } else if (btype == 3u) { /* Simple Packet Block */
            uint32_t origlen, caplen, linktype;
            np_packet_t pkt;
            int pr;
            if (clen < 4u || iface_count == 0u)
                continue;
            origlen = be ? np_be32(buf) : np_le32(buf);
            caplen = clen - 4u;
            if (origlen < caplen)
                caplen = origlen;
            if (caplen > NP_MAX_PCAP_RECORD)
                continue;
            linktype = ifaces[0].linktype;
            if (np_capture_check_linktype(linktype) != 0)
                continue;
            pr = np_parse_linktype(linktype, buf + 4, caplen, 0, &pkt);
            if (pr <= 0)
                continue;
            pkt.caplen = caplen;
            pkt.wirelen = origlen;
            delivered++;
            if (cb(&pkt, user) != 0) {
                free(buf);
                return delivered;
            }
        } else {
            /* Name Resolution, Interface Statistics and custom blocks are skipped. */
        }
    }
}

int64_t np_capture_file(const char *path, np_packet_cb cb, void *user)
{
    int fd;
    int64_t r;
    uint8_t peek[4];
    ssize_t n;

    if (!path)
        return NP_ERR_OPEN;
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return NP_ERR_OPEN;
    n = pread(fd, peek, sizeof(peek), 0);
    if (n == (ssize_t)sizeof(peek) && peek[0] == 0x0a && peek[1] == 0x0d &&
        peek[2] == 0x0d && peek[3] == 0x0a)
        r = np_capture_pcapng(fd, cb, user);
    else
        r = np_capture_stream_fd(fd, cb, user);
    close(fd);
    return r;
}

/* ------------------------------------------------------------------------- */
/* Live AF_PACKET capture                                                    */
/* ------------------------------------------------------------------------- */

int64_t np_capture_live_afpacket_stoppable(const char *iface, int stop_fd,
                                           np_packet_cb cb, void *user)
{
    int fd;
    unsigned int ifindex;
    struct sockaddr_ll sll;
    uint8_t *buf;
    ssize_t wire_full = 0;
    int64_t delivered = 0;

    if (!cb || !iface)
        return NP_ERR_IFACE;

    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (fd < 0) {
        if (errno == EPERM || errno == EACCES)
            return NP_ERR_PERM;
        return NP_ERR_READ;
    }
    ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        close(fd);
        return NP_ERR_IFACE;
    }
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int e = errno;
        close(fd);
        if (e == EPERM || e == EACCES)
            return NP_ERR_PERM;
        if (e == ENODEV)
            return NP_ERR_IFACE;
        return NP_ERR_READ;
    }

    buf = malloc(NP_MAX_PCAP_RECORD);
    if (!buf) {
        close(fd);
        return NP_ERR_NOMEM;
    }

    for (;;) {
        ssize_t n;
        struct timespec ts;
        uint64_t ts_ns;
        np_packet_t pkt;
        int pr;
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        int timeout_ms = 250;
        int ready;

        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        if (stop_fd >= 0) {
            pfds[1].fd = stop_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
            timeout_ms = -1;
        }
        ready = poll(pfds, nfds, timeout_ms);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return NP_ERR_READ;
        }
        if (ready == 0)
            continue;
        if (stop_fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
        {
            free(buf);
            close(fd);
            return delivered;
        }
        if (pfds[0].revents & (POLLERR | POLLNVAL)) {
            free(buf);
            close(fd);
            return NP_ERR_READ;
        }
        if (!(pfds[0].revents & POLLIN))
            continue;

        {
            struct iovec iov;
            struct msghdr msg;
            ssize_t orig;
            memset(&msg, 0, sizeof(msg));
            iov.iov_base = buf;
            iov.iov_len = NP_MAX_PCAP_RECORD;
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            n = recvmsg(fd, &msg, MSG_TRUNC | MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                    continue;
                free(buf);
                close(fd);
                return NP_ERR_READ;
            }
            if (n == 0)
                continue;
            /* With MSG_TRUNC the return value is the full frame length; the
             * copy is bounded by the buffer. Parse only what was copied. */
            orig = n;
            if (orig > (ssize_t)NP_MAX_PCAP_RECORD)
                n = (ssize_t)NP_MAX_PCAP_RECORD;
            else
                n = orig;
            wire_full = orig;
        }
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
            ts_ns = 0;
        else
            ts_ns = (uint64_t)ts.tv_sec * 1000000000ull +
                    (uint64_t)ts.tv_nsec;
        pr = np_parse_linktype(1, buf, (uint32_t)n, ts_ns, &pkt);
        if (pr <= 0)
            continue;
        pkt.caplen = (uint32_t)n;
        pkt.wirelen = (uint64_t)wire_full > (uint64_t)UINT32_MAX
                          ? UINT32_MAX
                          : (uint32_t)wire_full;
        delivered++;
        if (cb(&pkt, user) != 0) {
            free(buf);
            close(fd);
            return delivered;
        }
    }
}

int64_t np_capture_live_afpacket(const char *iface, np_packet_cb cb, void *user)
{
    return np_capture_live_afpacket_stoppable(iface, -1, cb, user);
}
