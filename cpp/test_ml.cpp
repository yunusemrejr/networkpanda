#include "np_ml.h"

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { std::printf("FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); g_fail++; } \
} while (0)

static bool near(float a, float b, float eps = 1e-4f) {
    return std::fabs(a - b) <= eps;
}

static void set_str(char* dst, size_t n, const char* s) {
    std::snprintf(dst, n, "%s", s);
}

static np_device_obs_t make_obs(const char* vendor, const char* host, const char* services,
                                std::initializer_list<int> ports, uint8_t ttl = 64,
                                uint8_t randmac = 0, uint8_t have_traffic = 0) {
    np_device_obs_t o;
    std::memset(&o, 0, sizeof(o));
    set_str(o.vendor, sizeof(o.vendor), vendor);
    set_str(o.hostname, sizeof(o.hostname), host);
    set_str(o.services, sizeof(o.services), services);
    int k = 0;
    for (int p : ports) {
        if (k < 32) o.open_ports[k++] = (uint16_t)p;
    }
    o.n_open_ports = (uint8_t)k;
    o.ttl = ttl;
    o.is_random_mac = randmac;
    o.have_traffic = have_traffic;
    return o;
}

static np_flow_features_t base_flow() {
    np_flow_features_t f;
    std::memset(&f, 0, sizeof(f));
    f.l4_proto = 6;
    f.client_port = 45000;
    f.server_port = 443;
    f.pkt_count = 10;
    f.bytes_total = 2000;
    f.pkts_fwd = 5;
    f.pkts_rev = 5;
    f.bytes_fwd = 600;
    f.bytes_rev = 1400;
    f.payload_bytes = 1600;
    f.duration_s = 1.0f;
    f.pkts_per_s = 10.0f;
    f.bytes_per_s = 2000.0f;
    f.avg_pkt_size = 200.0f;
    f.fwd_rev_ratio = 600.0f / 1400.0f;
    f.payload_ratio = 0.8f;
    f.ia_cv = 0.5f;
    f.handshake_complete = 1;
    return f;
}

int main() {
    std::printf("version: %s\n", np_ml_version());
    CHECK(std::string(np_ml_version()) == "np-ml 1.0", "version string");
    CHECK(std::string(np_ml_flow_class_name(NP_FLOW_WEB)) == "web (https)", "flow name web");
    CHECK(std::string(np_ml_flow_class_name(999)) == "unknown", "flow name oob");
    CHECK(std::string(np_ml_device_class_name(NP_DEV_NAS_SERVER)) == "nas/server", "dev name nas");
    CHECK(std::string(np_ml_device_class_name(-5)) == "unknown", "dev name oob");

    uint64_t t0 = std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count();
    np_ml_engine_t* e = np_ml_new(42);
    uint64_t t1 = std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::steady_clock::now().time_since_epoch()).count();
    std::printf("engine startup: %.3f ms\n", (double)(t1 - t0) / 1000.0);
    CHECK(e != nullptr, "engine new");
    if (!e) return 1;

    np_ml_stats_t st;
    np_ml_stats(e, &st);
#if defined(__AVX2__)
    CHECK(st.simd_enabled == 1, "simd_enabled with AVX2");
#else
    CHECK(st.simd_enabled == 0, "simd_enabled scalar");
#endif
    CHECK(st.flow_trees == 56, "flow tree count");
    CHECK(st.device_trees == 112, "device tree count");
    CHECK(st.forest_nodes > 0, "forest nodes");
    CHECK(st.flow_train_acc >= 0.85f, "stored flow accuracy");
    CHECK(st.device_train_acc >= 0.85f, "stored device accuracy");
    std::printf("stored acc: flow=%.4f device=%.4f nodes=%llu\n",
                (double)st.flow_train_acc, (double)st.device_train_acc,
                (unsigned long long)st.forest_nodes);

    /* self test */
    np_ml_bench_t b;
    int rc = np_ml_self_test(&b);
    std::printf("self_test rc=%d\n", rc);
    std::printf("  flow_train_acc=%.4f device_train_acc=%.4f\n",
                (double)b.flow_train_acc, (double)b.device_train_acc);
    std::printf("  flow_ops=%.0f (%.1f ns/op) batch_flow_ops=%.0f device_ops=%.0f\n",
                b.flow_ops_per_sec, b.flow_ns_per_op, b.batch_flow_ops_per_sec, b.device_ops_per_sec);
    std::printf("  anomaly_ops=%.0f anomaly_score_ops=%.0f\n",
                b.anomaly_ops_per_sec, b.anomaly_score_ops_per_sec);
    std::printf("  anomaly normal=%.4f attack=%.4f\n",
                (double)b.anomaly_normal_score, (double)b.anomaly_attack_score);
    std::printf("  simd_enabled=%d simd_speedup=%.3f batch_matches=%d\n",
                b.simd_enabled, b.simd_speedup, b.flow_batch_matches_scalar);
    CHECK(rc == 0, "self_test pass");
    CHECK(b.flow_batch_matches_scalar == 1, "batch matches scalar");
    CHECK(b.flow_train_acc >= 0.85f, "bench flow acc");
    CHECK(b.device_train_acc >= 0.85f, "bench device acc");
    CHECK(b.flow_ops_per_sec > 1000.0, "flow throughput sanity");
    CHECK(b.device_ops_per_sec > 1000.0, "device throughput sanity");
    CHECK(b.anomaly_normal_score < 0.5f, "anomaly normal");
    CHECK(b.anomaly_attack_score > 0.75f, "anomaly attack");

    /* weak labels */
    {
        float conf = 0.0f;
        np_flow_features_t f = base_flow();
        f.has_dns = 1;
        f.server_port = 53;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_DNS && near(conf, 0.97f), "weak dns");
        f = base_flow();
        f.has_tls_sni = 1;
        f.server_port = 443;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_WEB && near(conf, 0.95f), "weak web 443");
        f = base_flow();
        f.has_http_host = 1;
        f.server_port = 8080;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_HTTP, "weak http");
        f = base_flow();
        f.ssh_banner = 1;
        f.server_port = 2222;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_SSH, "weak ssh banner");
        f = base_flow();
        f.server_port = 3389;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_REMOTE_ACCESS, "weak rdp");
        f = base_flow();
        f.server_port = 445;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_FILE_TRANSFER, "weak smb");
        f = base_flow();
        f.server_port = 1883;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_IOT, "weak mqtt");
        f = base_flow();
        f.server_port = 554;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_STREAMING, "weak rtsp");
        f = base_flow();
        f.server_port = 993;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_EMAIL, "weak imaps");
        f = base_flow();
        f.server_port = 3478;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_VOIP, "weak stun");
        f = base_flow();
        f.server_port = 6881;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_P2P, "weak bittorrent");
        f = base_flow();
        f.server_port = 3074;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_GAMING, "weak gaming port");
        f = base_flow();
        f.has_syn_only = 1;
        f.handshake_complete = 0;
        f.pkt_count = 1;
        f.bytes_total = 60;
        f.server_port = 22;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_SCANNING, "weak scanning");
        f = base_flow();
        f.app_known_chat = 1;
        CHECK(np_ml_weak_flow_label(&f, &conf) == NP_FLOW_CHAT, "weak chat app");
        f = base_flow();
        f.server_port = 12345;
        f.has_app_name = 1;
        CHECK(np_ml_weak_flow_label(&f, &conf) == -1 && conf == 0.0f, "weak unsure");
    }

    /* online observe + fusion sanity */
    {
        np_flow_features_t f = base_flow();
        f.has_dns = 1;
        f.server_port = 53;
        f.l4_proto = 17;
        f.handshake_complete = 0;
        f.bytes_total = 180;
        f.pkt_count = 2;
        f.duration_s = 0.05f;
        f.pkts_per_s = 40.0f;
        f.bytes_per_s = 3600.0f;
        f.avg_pkt_size = 90.0f;
        f.payload_bytes = 120;
        f.payload_ratio = 0.66f;
        f.dns_name_len = 25;
        f.dns_name_entropy = 45;
        f.dns_query_count = 1;
        float p[NP_FLOW_PROBS_LEN];
        for (int i = 0; i < 450; ++i) np_ml_observe_flow(e, &f, NP_FLOW_DNS, 0.8f);
        np_ml_observe_flow(e, &f, 999, 1.0f);
        np_ml_observe_flow(e, &f, NP_FLOW_DNS, 0.0f);
        np_ml_stats(e, &st);
        CHECK(st.flow_online_updates == 450, "online update count");
        int lab = np_ml_classify_flow(e, &f, p);
        CHECK(lab == NP_FLOW_DNS, "online adapted label");
        float sum = 0.0f;
        for (int c = 0; c < NP_FLOW_PROBS_LEN; ++c) {
            CHECK(std::isfinite(p[c]) && p[c] >= 0.0f, "online prob finite");
            sum += p[c];
        }
        CHECK(near(sum, 1.0f, 1e-3f), "online probs sum");
    }

    /* batch arg validation */
    {
        np_flow_features_t f = base_flow();
        int lab = -1;
        float prob[NP_FLOW_PROBS_LEN];
        CHECK(np_ml_classify_flows_batch(e, &f, 0, &lab, prob) == 0, "batch n=0");
        CHECK(np_ml_classify_flows_batch(nullptr, &f, 1, &lab, prob) == -1, "batch null engine");
        CHECK(np_ml_classify_flows_batch(e, &f, -1, &lab, prob) == -1, "batch n<0");
        CHECK(np_ml_classify_flows_batch(e, &f, 1, nullptr, prob) == -1, "batch null labels");
    }

    /* device real-world sanity */
    {
        float p[NP_DEV_PROBS_LEN];
        np_device_obs_t o = make_obs("TP-Link", "RTK_GW", "", {80, 443, 53}, 64, 0, 1);
        o.traffic_profile[0] = 0.4f; o.traffic_profile[1] = 0.55f;
        o.traffic_profile[2] = 0.35f; o.traffic_profile[5] = 12.0f;
        int c = np_ml_classify_device(e, &o, p);
        std::printf("router sample -> %s (%.2f)\n", np_ml_device_class_name(c), (double)p[c]);
        CHECK(c == NP_DEV_ROUTER, "device router example");

        o = make_obs("Apple", "iPhone", "", {62078, 443, 5353}, 64, 1, 1);
        o.traffic_profile[1] = 0.45f; o.traffic_profile[3] = 0.25f; o.traffic_profile[5] = 6.0f;
        c = np_ml_classify_device(e, &o, p);
        std::printf("phone sample -> %s (%.2f)\n", np_ml_device_class_name(c), (double)p[c]);
        CHECK(c == NP_DEV_PHONE, "device phone example");

        o = make_obs("Espressif", "esp32-kitchen", "", {1883, 80, 5353}, 64, 0, 0);
        c = np_ml_classify_device(e, &o, p);
        std::printf("iot sample -> %s (%.2f)\n", np_ml_device_class_name(c), (double)p[c]);
        CHECK(c == NP_DEV_IOT, "device iot example");

        o = make_obs("Hikvision", "IPCAM-01", "rtsp:Server=Hikvision;onvif", {554, 80, 8000}, 64, 0, 1);
        o.traffic_profile[0] = 0.6f; o.traffic_profile[1] = 0.8f; o.traffic_profile[5] = 5.0f;
        c = np_ml_classify_device(e, &o, p);
        std::printf("camera sample -> %s (%.2f)\n", np_ml_device_class_name(c), (double)p[c]);
        CHECK(c == NP_DEV_CAMERA, "device camera example");

        o = make_obs("HP", "HP-LaserJet", "http:Server=HP-Chai;ipp;printer", {9100, 631, 80}, 64, 0, 0);
        c = np_ml_classify_device(e, &o, p);
        std::printf("printer sample -> %s (%.2f)\n", np_ml_device_class_name(c), (double)p[c]);
        CHECK(c == NP_DEV_PRINTER, "device printer example");

        o = make_obs("Synology", "DiskStation", "smb:Synology;afp;nfs", {5000, 445, 22}, 64, 0, 1);
        o.traffic_profile[0] = 0.5f; o.traffic_profile[1] = 0.82f; o.traffic_profile[5] = 20.0f;
        c = np_ml_classify_device(e, &o, p);
        std::printf("nas sample -> %s (%.2f)\n", np_ml_device_class_name(c), (double)p[c]);
        CHECK(c == NP_DEV_NAS_SERVER, "device nas example");
    }

    /* anomaly API behavior */
    {
        CHECK(np_anomaly_new(0, 1) == nullptr, "anomaly dims 0 rejected");
        CHECK(np_anomaly_new(33, 1) == nullptr, "anomaly dims 33 rejected");
        np_ml_stats(e, &st);
        uint32_t before = st.anomaly_detectors;
        np_anomaly_t* a = np_anomaly_new(8, 7);
        CHECK(a != nullptr, "anomaly new");
        if (a) {
            np_ml_stats(e, &st);
            CHECK(st.anomaly_detectors == before + 1, "anomaly live count increment");
            float x[8] = {0.2f, 0.15f, 0.3f, 0.25f, 0.05f, 0.1f, 0.4f, 0.2f};
            for (int i = 0; i < 20; ++i) {
                float s = np_anomaly_update(a, x);
                CHECK(std::isfinite(s) && s >= 0.0f && s <= 0.45f, "anomaly cold start clamp");
            }
            for (int i = 0; i < 220; ++i) {
                x[0] = 0.2f + 0.01f * (float)((i % 5) - 2);
                float s = np_anomaly_update(a, x);
                CHECK(std::isfinite(s) && s <= 1.0f, "anomaly finite");
            }
            float xin[8] = {0.2f, 0.15f, 0.3f, 0.25f, 0.05f, 0.1f, 0.4f, 0.2f};
            float s1 = np_anomaly_score_only(a, xin);
            float s2 = np_anomaly_score_only(a, xin);
            CHECK(s1 == s2, "score_only deterministic/no mutation");
            CHECK(s1 < 0.5f, "normal steady score low");
            float xatk[8] = {4.0f, 1.2f, 1.5f, 1.25f, 0.35f, 0.5f, 0.4f, 1.0f};
            float sa = np_anomaly_update(a, xatk);
            CHECK(sa > 0.75f, "anomaly sudden shift high");
            np_anomaly_free(a);
            np_ml_stats(e, &st);
            CHECK(st.anomaly_detectors == before, "anomaly live count decrement");
            CHECK(st.anomaly_updates >= 241, "anomaly updates counter");
        }
        /* constant zero vector stays finite and low */
        np_anomaly_t* z = np_anomaly_new(8, 5);
        CHECK(z != nullptr, "anomaly zero new");
        if (z) {
            float zx[8] = {0, 0, 0, 0, 0, 0, 0, 0};
            float maxs = 0.0f;
            for (int i = 0; i < 300; ++i) {
                float s = np_anomaly_update(z, zx);
                CHECK(std::isfinite(s), "zero vector finite");
                if (i >= 20 && s > maxs) maxs = s;
            }
            float sc = np_anomaly_score_only(z, zx);
            CHECK(std::isfinite(sc) && sc < 0.5f, "zero vector low score");
            CHECK(maxs < 0.5f, "zero vector max score low");
            np_anomaly_free(z);
        }
        /* dims 1 and 16 */
        np_anomaly_t* a1 = np_anomaly_new(1, 3);
        np_anomaly_t* a16 = np_anomaly_new(16, 4);
        CHECK(a1 && a16, "anomaly dims 1 and 16");
        if (a1) {
            float v[1] = {0.5f};
            for (int i = 0; i < 80; ++i) CHECK(std::isfinite(np_anomaly_update(a1, v)), "dims1 finite");
        }
        if (a16) {
            float v[16];
            for (int i = 0; i < 16; ++i) v[i] = 0.1f + 0.01f * (float)i;
            for (int i = 0; i < 80; ++i) CHECK(std::isfinite(np_anomaly_update(a16, v)), "dims16 finite");
        }
        np_anomaly_free(a1);
        np_anomaly_free(a16);
    }

    np_ml_free(e);
    if (g_fail) {
        std::printf("%d test(s) failed\n", g_fail);
        return 1;
    }
    std::printf("all tests passed\n");
    return 0;
}
