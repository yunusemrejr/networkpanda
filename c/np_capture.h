/*
 * networkpanda - C capture & packet parsing library
 *
 * Fast, dependency-free pcap stream reader and L2-L7 packet parser.
 * Compiled into the Rust core via build.rs.
 *
 * Design:
 *   - np_capture_stream_fd() reads a classic pcap stream from any fd (pipe, socket, file).
 *   - np_capture_file() is a convenience wrapper.
 *   - np_capture_live_afpacket() captures directly from an interface via AF_PACKET
 *     (needs CAP_NET_RAW; unprivileged runs fall back to dumpcap in Rust).
 *   - np_parse_ethernet() / np_parse_linktype() parse one raw frame; exposed for tests.
 *
 * The parser is allocation-free, does no logging, and never reads past `len`.
 */
#ifndef NP_CAPTURE_H
#define NP_CAPTURE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Negative return codes from the capture functions. */
#define NP_ERR_READ      (-1)  /* I/O error reading the stream */
#define NP_ERR_FORMAT    (-2)  /* bad/unsupported pcap header or record */
#define NP_ERR_OPEN      (-3)  /* file could not be opened */
#define NP_ERR_PERM      (-4)  /* no permission for live capture */
#define NP_ERR_IFACE     (-5)  /* interface not found */
#define NP_ERR_LINKTYPE  (-6)  /* unsupported pcap linktype */
#define NP_ERR_NOMEM     (-7)  /* allocation failure */

/* TCP flag bits in np_packet_t.tcp_flags */
#define NP_TCP_FIN 0x01
#define NP_TCP_SYN 0x02
#define NP_TCP_RST 0x04
#define NP_TCP_PSH 0x08
#define NP_TCP_ACK 0x10
#define NP_TCP_URG 0x20

/* Application-layer hints in np_packet_t.app_kind.
 * app_data / app_extra are always NUL-terminated ASCII (possibly empty). */
#define NP_APP_NONE        0
#define NP_APP_DNS_QUERY   1  /* app_data = qname lowercase, dots kept, no trailing dot;
                                  dns_qtype = query type (1 A, 28 AAAA, 16 TXT, 12 PTR, 33 SRV ...) */
#define NP_APP_TLS_SNI     2  /* app_data = SNI hostname lowercase; tls_version = ClientHello legacy_version */
#define NP_APP_HTTP_HOST   3  /* app_data = Host header lowercase, port stripped; app_extra = User-Agent */
#define NP_APP_HTTP_SERVER 4  /* app_data = Server header (original case); app_extra = X-Powered-By */
#define NP_APP_DHCP        5  /* app_data = option 12 hostname; app_extra = option 60 vendor class */
#define NP_APP_SSDP        6  /* app_data = SERVER header; app_extra = USN header (responses/notifies only) */
#define NP_APP_SSH_BANNER  7  /* app_data = "SSH-..." banner, CR/LF stripped */
#define NP_APP_RTSP_SERVER 8  /* app_data = Server header from RTSP response */
#define NP_APP_MDNS        9  /* best effort: app_data = PTR service type (lowercase, e.g. _googlecast._tcp.local);
                                  app_extra = first SRV target hostname (lowercase) */

/*
 * Parsed packet. All multi-byte integer fields are in host byte order.
 * IPv4 addresses are stored in the first 4 bytes of src_ip/dst_ip (network order),
 * remaining bytes zeroed. IPv6 uses all 16 bytes.
 */
typedef struct np_packet {
    uint64_t ts_ns;        /* capture timestamp, nanoseconds since Unix epoch */
    uint32_t caplen;       /* bytes captured */
    uint32_t wirelen;      /* original wire length */
    uint32_t payload_len;  /* L4 payload length on the wire */
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint16_t src_port;     /* host order, 0 if not TCP/UDP */
    uint16_t dst_port;
    uint16_t eth_type;     /* after VLAN unwrap: 0x0800 IPv4, 0x86dd IPv6, 0x0806 ARP */
    uint16_t tcp_window;
    uint16_t tls_version;  /* ClientHello legacy_version (e.g. 0x0303 = TLS 1.2), else 0 */
    uint16_t dns_qtype;    /* 0 if not a DNS query */
    uint8_t  ip_version;   /* 0 (non-IP), 4 or 6 */
    uint8_t  l4_proto;     /* 6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6, 0 otherwise */
    uint8_t  tcp_flags;    /* NP_TCP_* */
    uint8_t  ttl;          /* IPv4 TTL / IPv6 hop limit */
    uint8_t  src_mac[6];
    uint8_t  dst_mac[6];
    uint8_t  src_ip[16];
    uint8_t  dst_ip[16];
    uint8_t  arp_op;          /* 0 not ARP, 1 request, 2 reply */
    uint8_t  is_broadcast;    /* broadcast MAC or IPv4 255.255.255.255 */
    uint8_t  is_multicast;    /* multicast MAC (01:00:5e:.. / 33:33:..) or IP multicast */
    uint8_t  dns_is_response;    /* 1 if the DNS packet is a response */
    uint8_t  app_kind;           /* NP_APP_* */
    uint8_t  dns_rcode;          /* DNS RCODE (0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, 5 REFUSED) */
    uint16_t dns_txid;           /* DNS transaction ID (host order) */
    uint16_t tls_cipher;         /* Selected TLS ServerHello cipher suite, else 0 */
    uint8_t  tls_handshake_type; /* 0 none, 1 ClientHello, 2 ServerHello */
    uint8_t  _pad[5];
    char     app_data[128];
    char     app_extra[96];
} np_packet_t;

/* ABI guard: the Rust mirror in crates/np-core/src/ffi.rs must stay byte-compatible. */
#define NP_PACKET_BYTES 328

/* Called once per parsed packet. Return 0 to continue, non-zero to stop reading. */
typedef int (*np_packet_cb)(const np_packet_t *pkt, void *user);

/*
 * Read a classic pcap stream from `fd` (blocking, loopback/pipe/file/socket).
 * Supports microsecond and nanosecond pcap, both endiannesses, linktypes 1 (Ethernet),
 * 101 (raw IP), 113 (Linux SLL) and 276 (Linux SLL2). Non-IP and unsupported
 * packet types are skipped silently (not counted).
 * Returns: number of packets delivered to cb (>= 0), or negative NP_ERR_* value.
 */
int64_t np_capture_stream_fd(int fd, np_packet_cb cb, void *user);

/* Open and read a pcap file. Returns packets delivered or negative NP_ERR_*. */
int64_t np_capture_file(const char *path, np_packet_cb cb, void *user);

/*
 * Live capture from `iface` with AF_PACKET/SOCK_RAW (needs CAP_NET_RAW or root).
 * Loopback frames are delivered with the Linux fake Ethernet header, same as tcpdump.
 * Blocks until cb returns non-zero or a read error occurs.
 * Returns: packets delivered (>= 0) or negative NP_ERR_*.
 */
int64_t np_capture_live_afpacket(const char *iface, np_packet_cb cb, void *user);

/*
 * Stoppable live AF_PACKET capture: waits with poll() on both the packet
 * socket and `stop_fd` (when >= 0), returning cleanly as soon as `stop_fd`
 * becomes readable or closed (0% idle CPU on quiet links).
 */
int64_t np_capture_live_afpacket_stoppable(const char *iface, int stop_fd,
                                           np_packet_cb cb, void *user);

/*
 * Parse a single raw Ethernet frame (no FCS) into `out`. `out` is fully zeroed first.
 * Returns 1 if a packet was produced (Ethernet/ARP/IP), 0 if it should be skipped
 * (truncated, unsupported ethertype, non-first IP fragment still produced with
 * l4_proto=0? -> see below), negative on invalid arguments.
 * Non-first IPv4/IPv6 fragments are produced with l4_proto=0 and ports 0.
 * Truncated L2/L3 headers return 0. `ts_ns` is copied to out->ts_ns.
 */
int np_parse_ethernet(const uint8_t *buf, uint32_t len, uint64_t ts_ns, np_packet_t *out);

/* Same as np_parse_ethernet but for a given pcap linktype (1, 101, 113, 276). */
int np_parse_linktype(uint32_t linktype, const uint8_t *buf, uint32_t len,
                      uint64_t ts_ns, np_packet_t *out);

/* Returns 0 if the linktype is supported by this library, -1 otherwise. */
int np_capture_check_linktype(uint32_t linktype);

#ifdef __cplusplus
}
#endif

#endif /* NP_CAPTURE_H */
