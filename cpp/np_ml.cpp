/*
 * networkpanda - built-in ML engine (C++17, no external deps).
 *
 * Contents:
 *   - deterministic splitmix64 PRNG
 *   - histogram-split CART-style random forest (flat nodes, threaded training)
 *   - AVX2 8-sample batch forest inference with scalar fallback
 *   - synthetic-prior flow classifier + online softmax regression head
 *   - heuristic weak labeller for flow self-training
 *   - synthetic-prior device fingerprint classifier
 *   - streaming anomaly detector (EWMA z-score + half-space trees)
 */
#include "np_ml.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <thread>
#include <vector>

#if defined(__x86_64__) && defined(__GNUC__)
#include <immintrin.h>
#endif

/* Runtime AVX2 detection so one portable binary serves AVX2 and scalar hosts. */
static bool avx2_supported(void) {
#if defined(__x86_64__) && defined(__GNUC__)
    static const bool cached = __builtin_cpu_supports("avx2") ? true : false;
    return cached;
#else
    return false;
#endif
}

int np_ml_avx2_supported(void) { return avx2_supported() ? 1 : 0; }

#if defined(__x86_64__) && defined(__GNUC__)
#define NP_AVX2_TARGET __attribute__((target("avx2")))
#else
#define NP_AVX2_TARGET
#endif

namespace {

/* ------------------------------- utilities -------------------------------- */

static inline uint64_t now_ns() {
    using namespace std::chrono;
    return (uint64_t)duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed = 1) : s(seed ? seed : 0x9e3779b97f4a7c15ULL) {}
    uint64_t next_u64() {
        uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    uint32_t next_u32() { return (uint32_t)(next_u64() >> 32); }
    float next_f() { return (float)(next_u64() >> 40) * (1.0f / 16777216.0f); }
    int next_int(int n) {
        if (n <= 1) return 0;
        return (int)(next_u64() % (uint64_t)n);
    }
    float uniform(float a, float b) { return a + (b - a) * next_f(); }
    float normal() {
        float u1 = next_f();
        if (u1 < 1e-7f) u1 = 1e-7f;
        float u2 = next_f();
        return std::sqrt(-2.0f * std::log(u1)) * std::cos(6.28318530718f * u2);
    }
    float lognormal(float mu, float sigma) { return std::exp(mu + sigma * normal()); }
};

static inline float clampf(float v, float lo, float hi) {
    if (!(v == v)) return lo;
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static inline bool finite_f(float v) { return std::isfinite(v) != 0; }

static inline float finite_or(float v, float def) { return finite_f(v) ? v : def; }

static inline int32_t float_to_bits(float f) {
    int32_t b;
    std::memcpy(&b, &f, sizeof(b));
    return b;
}
static inline float bits_to_float(int32_t b) {
    float f;
    std::memcpy(&f, &b, sizeof(f));
    return f;
}

static inline int32_t quantize_bf16_bits(float f) {
    uint32_t b;
    std::memcpy(&b, &f, sizeof(b));
    b += 0x7FFFu + ((b >> 16) & 1u);
    b &= 0xFFFF0000u;
    int32_t out;
    std::memcpy(&out, &b, sizeof(out));
    return out;
}

/* ------------------------------ random forest ------------------------------ */

struct RFNode {
    int32_t left;          /* >=0 internal child index, -1 leaf */
    int32_t right;         /* internal child index, or leaf prob offset */
    int32_t thresh_bits;   /* float bits of threshold */
    int32_t feat;          /* split feature (0 for leaves) */
};
static_assert(sizeof(RFNode) == 16, "RFNode must stay 16 bytes for SIMD gather");

struct RandomForest {
    int C = 0;
    int D = 0;
    uint32_t n_trees = 0;
    std::vector<int32_t> tree_off; /* n_trees + 1 offsets into nodes */
    std::vector<RFNode> nodes;
    std::vector<float> leaf_probs; /* leaf-right offset into this array */
    int simd_depth = 0;
    int simd_nodes_per_tree = 0;
    int simd_leaf_per_tree = 0;
    std::vector<int32_t> simd_nodes;       /* packed feat | (bf16 thresh hi16) */
    std::vector<float> simd_leaf_probs;    /* [tree][leaf][16] padded */
};

struct ForestParams {
    int n_trees = 32;
    int max_depth = 10;
    int min_leaf = 2;
    int feat_per_split = 6;
    int bins = 24;
};

struct TreeBuildResult {
    std::vector<RFNode> nodes;
    std::vector<float> probs;
};

static int build_tree_node(const std::vector<float>& X,
                            const std::vector<int>& y,
                            const std::vector<uint8_t>& xbins,
                            const std::vector<std::vector<float>>& edges,
                            int D, int C, const ForestParams& P,
                            TreeBuildResult& res,
                            std::vector<int>& idx, int lo, int hi, int depth,
                            std::vector<int32_t>& hist, Rng& rng) {
    const int n = hi - lo;
    const int maxC = 32;
    int32_t counts[32];
    for (int c = 0; c < maxC; ++c) counts[c] = 0;
    for (int i = lo; i < hi; ++i) {
        int lab = y[(size_t)idx[(size_t)i]];
        if (lab >= 0 && lab < C && lab < maxC) counts[lab]++;
    }

    int nclasses = 0;
    for (int c = 0; c < C; ++c) if (counts[c] > 0) nclasses++;

    bool make_leaf = (n < 2 * P.min_leaf) || (depth >= P.max_depth) || (nclasses <= 1);
    int best_feat = -1, best_bin = -1;
    float best_thresh = 0.0f;

    if (!make_leaf) {
        const int m = std::min(P.feat_per_split, D);
        int sel[128];
        for (int k = 0; k < m; ++k) {
            int f = 0;
            for (int tries = 0; tries < 64; ++tries) {
                f = rng.next_int(D);
                bool dup = false;
                for (int j = 0; j < k; ++j) if (sel[j] == f) { dup = true; break; }
                if (!dup) break;
            }
            sel[k] = f;
        }
        const size_t hcount = (size_t)m * (size_t)P.bins * (size_t)C;
        std::memset(hist.data(), 0, hcount * sizeof(int32_t));
        for (int k = 0; k < m; ++k) {
            const int f = sel[k];
            const int32_t* hk = hist.data() + (size_t)k * (size_t)P.bins * (size_t)C;
            for (int i = lo; i < hi; ++i) {
                int id = idx[(size_t)i];
                int b = xbins[(size_t)id * (size_t)D + (size_t)f];
                int lab = y[(size_t)id];
                if (lab >= 0 && lab < C && b >= 0 && b < P.bins)
                    hist[((size_t)k * (size_t)P.bins + (size_t)b) * (size_t)C + (size_t)lab] =
                        hk[(size_t)b * (size_t)C + (size_t)lab] + 1;
            }
        }
        double best_score = -1.0;
        int32_t cum[32];
        for (int k = 0; k < m; ++k) {
            const int f = sel[k];
            const int E = (int)edges[(size_t)f].size();
            if (E <= 0) continue;
            for (int c = 0; c < C; ++c) cum[c] = 0;
            int cum_tot = 0;
            const int32_t* hk = hist.data() + (size_t)k * (size_t)P.bins * (size_t)C;
            const int maxb = std::min(E, P.bins - 1);
            for (int b = 0; b < maxb; ++b) {
                const int32_t* hb = hk + (size_t)b * (size_t)C;
                for (int c = 0; c < C; ++c) {
                    int add = hb[c];
                    cum[c] += add;
                    cum_tot += add;
                }
                if (cum_tot < P.min_leaf || (n - cum_tot) < P.min_leaf) continue;
                double sumL = 0.0, sumR = 0.0;
                for (int c = 0; c < C; ++c) {
                    double l = (double)cum[c];
                    double r = (double)(counts[c] - cum[c]);
                    sumL += l * l;
                    sumR += r * r;
                }
                double score = sumL / (double)cum_tot + sumR / (double)(n - cum_tot);
                if (score > best_score + 1e-12) {
                    best_score = score;
                    best_feat = f;
                    best_bin = b;
                    best_thresh = bits_to_float(quantize_bf16_bits(edges[(size_t)f][(size_t)b]));
                }
            }
        }
    }

    if (best_feat < 0) {
        int32_t off = (int32_t)res.probs.size();
        const float smooth = 0.05f;
        const float denom = (float)n + smooth * (float)C;
        for (int c = 0; c < C; ++c) {
            res.probs.push_back(((float)counts[c] + smooth) / denom);
        }
        int32_t node_idx = (int32_t)res.nodes.size();
        RFNode nd;
        nd.left = -1;
        nd.right = off;
        nd.thresh_bits = 0;
        nd.feat = 0;
        res.nodes.push_back(nd);
        return node_idx;
    }

    int32_t node_idx = (int32_t)res.nodes.size();
    RFNode nd;
    nd.left = 0;
    nd.right = 0;
    nd.thresh_bits = float_to_bits(best_thresh);
    nd.feat = best_feat;
    res.nodes.push_back(nd);

    auto midit = std::partition(idx.begin() + lo, idx.begin() + hi,
                                [&](int id) {
                                    return X[(size_t)id * (size_t)D + (size_t)best_feat] <= best_thresh;
                                });
    int mid = (int)(midit - idx.begin());
    if (mid <= lo || mid >= hi) {
        /* Degenerate: convert placeholder into a leaf. */
        int32_t off = (int32_t)res.probs.size();
        const float smooth = 0.05f;
        const float denom = (float)n + smooth * (float)C;
        for (int c = 0; c < C; ++c)
            res.probs.push_back(((float)counts[c] + smooth) / denom);
        res.nodes[(size_t)node_idx].left = -1;
        res.nodes[(size_t)node_idx].right = off;
        res.nodes[(size_t)node_idx].feat = 0;
        res.nodes[(size_t)node_idx].thresh_bits = 0;
        return node_idx;
    }

    int left_child = build_tree_node(X, y, xbins, edges, D, C, P, res, idx, lo, mid, depth + 1, hist, rng);
    int right_child = build_tree_node(X, y, xbins, edges, D, C, P, res, idx, mid, hi, depth + 1, hist, rng);
    res.nodes[(size_t)node_idx].left = left_child;
    res.nodes[(size_t)node_idx].right = right_child;
    (void)best_bin;
    return node_idx;
}

static std::vector<std::vector<float>> make_edges(const std::vector<float>& X, int n, int D, int bins) {
    std::vector<std::vector<float>> edges((size_t)D);
    const int max_samples = 2048;
    const int step = std::max(1, n / max_samples);
    std::vector<float> vals;
    vals.reserve((size_t)(n / step + 1));
    for (int d = 0; d < D; ++d) {
        vals.clear();
        for (int i = 0; i < n; i += step) vals.push_back(X[(size_t)i * (size_t)D + (size_t)d]);
        if (vals.empty()) continue;
        std::sort(vals.begin(), vals.end());
        int E = std::max(1, bins - 1);
        float prev = -std::numeric_limits<float>::infinity();
        for (int p = 1; p <= E; ++p) {
            size_t pos = (size_t)(((uint64_t)vals.size() * (uint64_t)p) / (uint64_t)bins);
            if (pos >= vals.size()) pos = vals.size() - 1;
            float v = vals[pos];
            if (edges[(size_t)d].empty() || v > prev + 1e-7f) {
                edges[(size_t)d].push_back(v);
                prev = v;
            }
        }
        if (edges[(size_t)d].size() > (size_t)(bins - 1))
            edges[(size_t)d].resize((size_t)(bins - 1));
    }
    return edges;
}

static RandomForest train_forest(const std::vector<float>& X,
                                 const std::vector<int>& y,
                                 int n, int D, int C,
                                 const ForestParams& P,
                                 uint64_t seed,
                                 int n_threads) {
    RandomForest rf;
    rf.C = C;
    rf.D = D;
    rf.n_trees = (uint32_t)std::max(1, P.n_trees);
    rf.tree_off.resize((size_t)rf.n_trees + 1);
    if (n <= 0 || D <= 0 || C <= 0) {
        rf.n_trees = 0;
        rf.tree_off.assign(1, 0);
        return rf;
    }

    std::vector<std::vector<float>> edges = make_edges(X, n, D, P.bins);
    std::vector<uint8_t> xbins((size_t)n * (size_t)D);
    for (int i = 0; i < n; ++i) {
        for (int d = 0; d < D; ++d) {
            float v = X[(size_t)i * (size_t)D + (size_t)d];
            const auto& e = edges[(size_t)d];
            int b = (int)(std::lower_bound(e.begin(), e.end(), v) - e.begin());
            if (b < 0) b = 0;
            if (b >= P.bins) b = P.bins - 1;
            xbins[(size_t)i * (size_t)D + (size_t)d] = (uint8_t)b;
        }
    }

    std::vector<TreeBuildResult> results((size_t)rf.n_trees);
    const int m = std::min(P.feat_per_split, D);
    int nt = std::max(1, std::min(n_threads, P.n_trees));
    if (nt > 12) nt = 12;

    auto build_range = [&](int start, int end) {
        for (int t = start; t < end; ++t) {
            Rng rng(seed + (uint64_t)t * 0x9e3779b97f4a7c15ULL + 0x1234567ULL);
            TreeBuildResult res;
            res.nodes.reserve(2048);
            res.probs.reserve(512 * (size_t)C);
            std::vector<int> idx((size_t)n);
            for (int i = 0; i < n; ++i) idx[(size_t)i] = rng.next_int(n);
            std::vector<int32_t> hist((size_t)m * (size_t)P.bins * (size_t)C + 4, 0);
            build_tree_node(X, y, xbins, edges, D, C, P, res, idx, 0, n, 0, hist, rng);
            results[(size_t)t] = std::move(res);
        }
    };

    if (nt <= 1) {
        build_range(0, (int)rf.n_trees);
    } else {
        std::vector<std::thread> threads;
        threads.reserve((size_t)nt);
        int per = ((int)rf.n_trees + nt - 1) / nt;
        int start = 0;
        int spawned = 0;
        while (start < (int)rf.n_trees) {
            int end = std::min((int)rf.n_trees, start + per);
            if (spawned == nt - 1) {
                build_range(start, end); /* run last chunk on caller thread */
            } else {
                threads.emplace_back(build_range, start, end);
                spawned++;
            }
            start = end;
        }
        for (auto& th : threads) th.join();
    }

    size_t total_nodes = 0, total_probs = 0;
    for (int t = 0; t < (int)rf.n_trees; ++t) {
        total_nodes += results[(size_t)t].nodes.size();
        total_probs += results[(size_t)t].probs.size();
    }
    rf.nodes.reserve(total_nodes);
    rf.leaf_probs.reserve(total_probs);
    for (int t = 0; t < (int)rf.n_trees; ++t) {
        int32_t nbase = (int32_t)rf.nodes.size();
        rf.tree_off[(size_t)t] = nbase;
        int32_t pbase = (int32_t)rf.leaf_probs.size();
        TreeBuildResult& res = results[(size_t)t];
        for (RFNode nd : res.nodes) {
            if (nd.left < 0) {
                nd.right += pbase;
            } else {
                nd.left += nbase;
                nd.right += nbase;
            }
            rf.nodes.push_back(nd);
        }
        rf.leaf_probs.insert(rf.leaf_probs.end(), res.probs.begin(), res.probs.end());
    }
    rf.tree_off[(size_t)rf.n_trees] = (int32_t)rf.nodes.size();

if (avx2_supported()) {
    rf.simd_depth = P.max_depth;
    rf.simd_leaf_per_tree = 1 << P.max_depth;
    rf.simd_nodes_per_tree = (1 << (P.max_depth + 1)) - 1;
    const int leaf_start = rf.simd_leaf_per_tree - 1;
    const int npt = rf.simd_nodes_per_tree;
    const int lpt = rf.simd_leaf_per_tree;
    const int leaf_stride = 16;
    rf.simd_nodes.assign((size_t)rf.n_trees * (size_t)npt, 0);
    rf.simd_leaf_probs.assign((size_t)rf.n_trees * (size_t)lpt * (size_t)leaf_stride, 0.0f);
    struct HFrame { int32_t orig; int32_t heap; int depth; };
    std::vector<HFrame> stack;
    stack.reserve(256);
    for (uint32_t t = 0; t < rf.n_trees; ++t) {
        const int32_t tbase = (int32_t)t * npt;
        const size_t lbase = (size_t)t * (size_t)lpt * (size_t)leaf_stride;
        stack.clear();
        stack.push_back({rf.tree_off[(size_t)t], 0, 0});
        while (!stack.empty()) {
            HFrame fr = stack.back();
            stack.pop_back();
            const RFNode& on = rf.nodes[(size_t)fr.orig];
            if (fr.depth >= P.max_depth) {
                int slot = fr.heap - leaf_start;
                if (slot >= 0 && slot < lpt && on.left < 0) {
                    const float* src = rf.leaf_probs.data() + on.right;
                    float* dst = rf.simd_leaf_probs.data() + lbase +
                                 (size_t)slot * (size_t)leaf_stride;
                    for (int c = 0; c < C; ++c) dst[c] = src[c];
                }
            } else if (on.left < 0) {
                int hi = fr.heap;
                int dep = fr.depth;
                while (dep < P.max_depth) {
                    /* dummy split: feature 0, threshold +inf -> always goes left */
                    rf.simd_nodes[(size_t)tbase + (size_t)hi] = (int32_t)0x7f800000;
                    hi = hi * 2 + 1;
                    dep++;
                }
                int slot = hi - leaf_start;
                if (slot >= 0 && slot < lpt) {
                    const float* src = rf.leaf_probs.data() + on.right;
                    float* dst = rf.simd_leaf_probs.data() + lbase +
                                 (size_t)slot * (size_t)leaf_stride;
                    for (int c = 0; c < C; ++c) dst[c] = src[c];
                }
            } else {
                int32_t packed = (on.thresh_bits & (int32_t)0xFFFF0000) |
                                 (on.feat & 0xFFFF);
                rf.simd_nodes[(size_t)tbase + (size_t)fr.heap] = packed;
                stack.push_back({on.right, fr.heap * 2 + 2, fr.depth + 1});
                stack.push_back({on.left, fr.heap * 2 + 1, fr.depth + 1});
            }
        }
    }
    }
    return rf;
}

static inline void forest_predict_probs(const RandomForest& rf, const float* x, float* out) {
    const int C = rf.C;
    for (int c = 0; c < C; ++c) out[c] = 0.0f;
    const int32_t nt = (int32_t)rf.n_trees;
    const RFNode* nodes = rf.nodes.data();
    const float* lp = rf.leaf_probs.data();
    for (int32_t t = 0; t < nt; ++t) {
        int32_t idx = rf.tree_off[(size_t)t];
        while (true) {
            const RFNode& nd = nodes[(size_t)idx];
            if (nd.left < 0) {
                const float* p = lp + nd.right;
                for (int c = 0; c < C; ++c) out[c] += p[c];
                break;
            }
            float th = bits_to_float(nd.thresh_bits);
            idx = (x[(size_t)nd.feat] <= th) ? nd.left : nd.right;
        }
    }
    const float inv = 1.0f / (float)nt;
    for (int c = 0; c < C; ++c) out[c] *= inv;
}

static inline int argmax_f(const float* p, int n) {
    int best = 0;
    float bv = p[0];
    for (int i = 1; i < n; ++i) {
        if (p[i] > bv) { bv = p[i]; best = i; }
    }
    return best;
}

#if defined(__x86_64__) && defined(__GNUC__)
/* Evaluate the forest for 8 samples in parallel using fixed-depth packed heap
 * trees and AVX2 gathers (2 gathers/level: packed node, feature value).
 * Compiled for AVX2 via target attribute; dispatched only on AVX2 hosts. */
NP_AVX2_TARGET
static void forest_predict_batch8(const RandomForest& rf, const float* Xbuf, float* out) {
    const int C = rf.C;
    const int D = rf.D;
    const int32_t nt = (int32_t)rf.n_trees;
    const int depth = rf.simd_depth;
    const int npt = rf.simd_nodes_per_tree;
    const int lpt = rf.simd_leaf_per_tree;
    const int leaf_start = lpt - 1;
    const int stride = 16;
    const __m256i vbase = _mm256_setr_epi32(0, D, 2 * D, 3 * D, 4 * D, 5 * D, 6 * D, 7 * D);
    const __m256i vone = _mm256_set1_epi32(1);
    const __m256i vlow = _mm256_set1_epi32(0xFFFF);
    const __m256i vhi = _mm256_set1_epi32((int32_t)0xFFFF0000);
    alignas(32) float acc[8][16];
    std::memset(acc, 0, sizeof(acc));
    const int32_t* heap = rf.simd_nodes.data();
    const float* lp = rf.simd_leaf_probs.data();
    alignas(32) int32_t lane_nodes[8];

    for (int32_t t = 0; t < nt; ++t) {
        const int32_t* tbase = heap + (size_t)t * (size_t)npt;
        const float* lbase = lp + (size_t)t * (size_t)lpt * (size_t)stride;
        __m256i vnode = _mm256_setzero_si256();
        for (int lvl = 0; lvl < depth; ++lvl) {
            __m256i packed = _mm256_i32gather_epi32(tbase, vnode, 4);
            __m256i feat = _mm256_and_si256(packed, vlow);
            __m256 th = _mm256_castsi256_ps(_mm256_and_si256(packed, vhi));
            __m256i vidx = _mm256_add_epi32(vbase, feat);
            __m256 vx = _mm256_i32gather_ps(Xbuf, vidx, 4);
            __m256i gt = _mm256_castps_si256(_mm256_cmp_ps(vx, th, _CMP_GT_OQ));
            __m256i rbit = _mm256_and_si256(gt, vone);
            vnode = _mm256_add_epi32(_mm256_add_epi32(_mm256_slli_epi32(vnode, 1), vone), rbit);
        }
        _mm256_store_si256(reinterpret_cast<__m256i*>(lane_nodes), vnode);
        for (int lane = 0; lane < 8; ++lane) {
            int slot = lane_nodes[lane] - leaf_start;
            if (slot < 0) slot = 0;
            if (slot >= lpt) slot = lpt - 1;
            const float* p = lbase + (size_t)slot * (size_t)stride;
            __m256 a0 = _mm256_load_ps(&acc[lane][0]);
            __m256 a1 = _mm256_load_ps(&acc[lane][8]);
            a0 = _mm256_add_ps(a0, _mm256_loadu_ps(p));
            a1 = _mm256_add_ps(a1, _mm256_loadu_ps(p + 8));
            _mm256_store_ps(&acc[lane][0], a0);
            _mm256_store_ps(&acc[lane][8], a1);
        }
    }
    const float inv = 1.0f / (float)nt;
    for (int lane = 0; lane < 8; ++lane) {
        float* dst = out + (size_t)lane * (size_t)C;
        for (int c = 0; c < C; ++c) dst[c] = acc[lane][c] * inv;
    }
}

/* Same as batch8 but two independent 8-lane groups interleaved to hide gather
 * latency (16 samples). */
NP_AVX2_TARGET
static void forest_predict_batch16(const RandomForest& rf, const float* Xbuf, float* out) {
    const int C = rf.C;
    const int D = rf.D;
    const int32_t nt = (int32_t)rf.n_trees;
    const int depth = rf.simd_depth;
    const int npt = rf.simd_nodes_per_tree;
    const int lpt = rf.simd_leaf_per_tree;
    const int leaf_start = lpt - 1;
    const int stride = 16;
    const __m256i vbase0 = _mm256_setr_epi32(0, D, 2 * D, 3 * D, 4 * D, 5 * D, 6 * D, 7 * D);
    const __m256i vbase1 = _mm256_setr_epi32(8 * D, 9 * D, 10 * D, 11 * D,
                                             12 * D, 13 * D, 14 * D, 15 * D);
    const __m256i vone = _mm256_set1_epi32(1);
    const __m256i vlow = _mm256_set1_epi32(0xFFFF);
    const __m256i vhi = _mm256_set1_epi32((int32_t)0xFFFF0000);
    alignas(32) float acc0[8][16];
    alignas(32) float acc1[8][16];
    std::memset(acc0, 0, sizeof(acc0));
    std::memset(acc1, 0, sizeof(acc1));
    const int32_t* heap = rf.simd_nodes.data();
    const float* lp = rf.simd_leaf_probs.data();
    alignas(32) int32_t ln0[8];
    alignas(32) int32_t ln1[8];

    for (int32_t t = 0; t < nt; ++t) {
        const int32_t* tbase = heap + (size_t)t * (size_t)npt;
        const float* lbase = lp + (size_t)t * (size_t)lpt * (size_t)stride;
        __m256i vn0 = _mm256_setzero_si256();
        __m256i vn1 = _mm256_setzero_si256();
        for (int lvl = 0; lvl < depth; ++lvl) {
            __m256i pk0 = _mm256_i32gather_epi32(tbase, vn0, 4);
            __m256i pk1 = _mm256_i32gather_epi32(tbase, vn1, 4);
            __m256i f0 = _mm256_and_si256(pk0, vlow);
            __m256i f1 = _mm256_and_si256(pk1, vlow);
            __m256 th0 = _mm256_castsi256_ps(_mm256_and_si256(pk0, vhi));
            __m256 th1 = _mm256_castsi256_ps(_mm256_and_si256(pk1, vhi));
            __m256 x0 = _mm256_i32gather_ps(Xbuf, _mm256_add_epi32(vbase0, f0), 4);
            __m256 x1 = _mm256_i32gather_ps(Xbuf, _mm256_add_epi32(vbase1, f1), 4);
            __m256i gt0 = _mm256_castps_si256(_mm256_cmp_ps(x0, th0, _CMP_GT_OQ));
            __m256i gt1 = _mm256_castps_si256(_mm256_cmp_ps(x1, th1, _CMP_GT_OQ));
            __m256i rb0 = _mm256_and_si256(gt0, vone);
            __m256i rb1 = _mm256_and_si256(gt1, vone);
            vn0 = _mm256_add_epi32(_mm256_add_epi32(_mm256_slli_epi32(vn0, 1), vone), rb0);
            vn1 = _mm256_add_epi32(_mm256_add_epi32(_mm256_slli_epi32(vn1, 1), vone), rb1);
        }
        _mm256_store_si256(reinterpret_cast<__m256i*>(ln0), vn0);
        _mm256_store_si256(reinterpret_cast<__m256i*>(ln1), vn1);
        for (int lane = 0; lane < 8; ++lane) {
            int s0 = ln0[lane] - leaf_start;
            if (s0 < 0) s0 = 0;
            if (s0 >= lpt) s0 = lpt - 1;
            const float* p0 = lbase + (size_t)s0 * (size_t)stride;
            __m256 a0 = _mm256_load_ps(&acc0[lane][0]);
            __m256 a1 = _mm256_load_ps(&acc0[lane][8]);
            a0 = _mm256_add_ps(a0, _mm256_loadu_ps(p0));
            a1 = _mm256_add_ps(a1, _mm256_loadu_ps(p0 + 8));
            _mm256_store_ps(&acc0[lane][0], a0);
            _mm256_store_ps(&acc0[lane][8], a1);

            int s1 = ln1[lane] - leaf_start;
            if (s1 < 0) s1 = 0;
            if (s1 >= lpt) s1 = lpt - 1;
            const float* p1 = lbase + (size_t)s1 * (size_t)stride;
            __m256 b0 = _mm256_load_ps(&acc1[lane][0]);
            __m256 b1 = _mm256_load_ps(&acc1[lane][8]);
            b0 = _mm256_add_ps(b0, _mm256_loadu_ps(p1));
            b1 = _mm256_add_ps(b1, _mm256_loadu_ps(p1 + 8));
            _mm256_store_ps(&acc1[lane][0], b0);
            _mm256_store_ps(&acc1[lane][8], b1);
        }
    }
    const float inv = 1.0f / (float)nt;
    for (int lane = 0; lane < 8; ++lane) {
        float* dst0 = out + (size_t)lane * (size_t)C;
        float* dst1 = out + (size_t)(lane + 8) * (size_t)C;
        for (int c = 0; c < C; ++c) {
            dst0[c] = acc0[lane][c] * inv;
            dst1[c] = acc1[lane][c] * inv;
        }
    }
}

#endif /* x86 SIMD kernels */


#if !(defined(__x86_64__) && defined(__GNUC__))
/* Portable stubs: scalar fallback lanes so non-x86 builds link the dispatch. */
static void forest_predict_batch8(const RandomForest& rf, const float* Xbuf, float* out) {
    for (int lane = 0; lane < 8; ++lane)
        forest_predict_probs(rf, Xbuf + (size_t)lane * (size_t)rf.D, out + (size_t)lane * (size_t)rf.C);
}
static void forest_predict_batch16(const RandomForest& rf, const float* Xbuf, float* out) {
    for (int lane = 0; lane < 16; ++lane)
        forest_predict_probs(rf, Xbuf + (size_t)lane * (size_t)rf.D, out + (size_t)lane * (size_t)rf.C);
}
#endif

/* --------------------------------- flow ML -------------------------------- */

static const int FLOW_D = 40;
static const int FLOW_C = NP_FLOW_CLASS_COUNT;

static inline bool port_in(uint16_t p, int a, int b) {
    return (int)p >= a && (int)p <= b;
}

static void flow_features(const np_flow_features_t& f, float* out) {
    out[0] = (f.l4_proto == 6) ? 1.0f : 0.0f;
    out[1] = (f.l4_proto == 17) ? 1.0f : 0.0f;
    out[2] = (f.l4_proto != 6 && f.l4_proto != 17) ? 1.0f : 0.0f;
    out[3] = f.has_tls_sni ? 1.0f : 0.0f;
    out[4] = f.has_http_host ? 1.0f : 0.0f;
    out[5] = f.has_dns ? 1.0f : 0.0f;
    out[6] = f.ssh_banner ? 1.0f : 0.0f;
    out[7] = f.has_app_name ? 1.0f : 0.0f;
    out[8] = f.handshake_complete ? 1.0f : 0.0f;
    out[9] = f.rst_seen ? 1.0f : 0.0f;
    out[10] = f.has_syn_only ? 1.0f : 0.0f;

    const uint16_t sp = f.server_port;
    out[11] = (sp == 443) ? 1.0f : 0.0f;
    out[12] = (sp == 80) ? 1.0f : 0.0f;
    out[13] = (sp == 53) ? 1.0f : 0.0f;
    out[14] = (sp == 22) ? 1.0f : 0.0f;
    out[15] = (sp == 23 || sp == 3389 || sp == 5900 || sp == 5901 || sp == 5985 || sp == 5986) ? 1.0f : 0.0f;
    out[16] = (sp == 445 || sp == 139 || sp == 21 || sp == 2049 || sp == 873 || sp == 3260) ? 1.0f : 0.0f;
    out[17] = (sp == 554 || sp == 8554 || sp == 1935) ? 1.0f : 0.0f;
    out[18] = (sp == 25 || sp == 465 || sp == 587 || sp == 993 || sp == 995 || sp == 110 || sp == 143) ? 1.0f : 0.0f;
    out[19] = (sp == 1883 || sp == 8883 || sp == 5683 || sp == 1900 || sp == 5353 || sp == 67 || sp == 68 || sp == 8887) ? 1.0f : 0.0f;
    out[20] = (sp == 5060 || sp == 5061 || sp == 3478 || sp == 5349 || sp == 1194) ? 1.0f : 0.0f;
    out[21] = (sp == 6667 || port_in(sp, 6881, 6889) || sp == 51413) ? 1.0f : 0.0f;
    out[22] = (sp == 3074 || sp == 3479 || sp == 3075 || sp == 9307 || sp == 9295 || port_in(sp, 27015, 27030)) ? 1.0f : 0.0f;
    out[23] = (f.client_port >= 1024) ? 1.0f : 0.0f;

    out[24] = clampf(std::log1p((float)f.bytes_total) / 20.0f, 0.0f, 1.5f);
    out[25] = clampf(std::log1p((float)f.pkt_count) / 10.0f, 0.0f, 1.5f);
    out[26] = clampf(std::log1p(std::max(0.0f, finite_or(f.duration_s, 0.0f))) / 10.0f, 0.0f, 1.5f);
    out[27] = clampf(std::log1p(std::max(0.0f, finite_or(f.bytes_per_s, 0.0f))) / 18.0f, 0.0f, 1.5f);
    out[28] = clampf(finite_or(f.avg_pkt_size, 0.0f) / 1500.0f, 0.0f, 2.0f);
    out[29] = clampf(finite_or(f.fwd_rev_ratio, 0.0f) / 4.0f, 0.0f, 1.0f);
    out[30] = clampf(finite_or(f.payload_ratio, 0.0f), 0.0f, 1.0f);
    out[31] = clampf(finite_or(f.ia_cv, 0.0f) / 3.0f, 0.0f, 1.0f);
    out[32] = clampf(finite_or(f.tls_version, 0.0f) / 4.0f, 0.0f, 1.0f);
    out[33] = clampf((float)f.dns_name_len / 32.0f, 0.0f, 1.0f);
    out[34] = clampf((float)f.dns_name_entropy / 80.0f, 0.0f, 1.0f);
    out[35] = clampf((float)f.dns_query_count / 10.0f, 0.0f, 1.0f);
    out[36] = f.app_known_iot ? 1.0f : 0.0f;
    out[37] = f.app_known_streaming ? 1.0f : 0.0f;
    out[38] = f.app_known_chat ? 1.0f : 0.0f;
    float pr = (float)f.pkts_fwd / (float)std::max<uint32_t>(1u, f.pkts_rev);
    out[39] = clampf(pr / 4.0f, 0.0f, 1.0f);
}

static inline bool port_any(uint16_t p, const uint16_t* arr, int n) {
    for (int i = 0; i < n; ++i) if (arr[i] == p) return true;
    return false;
}

static void finish_flow(np_flow_features_t& f, double bytes_want, double dur, double avg_pkt,
                        double payload_frac, double fr_ratio, double ia_cv, double fwd_pkt_frac) {
    if (!(dur > 0.0001)) dur = 0.0001;
    if (avg_pkt < 20.0) avg_pkt = 20.0;
    if (avg_pkt > 1490.0) avg_pkt = 1490.0;
    double max_bytes = 65535.0 * avg_pkt;
    if (bytes_want > max_bytes) bytes_want = max_bytes;
    if (bytes_want < avg_pkt) bytes_want = avg_pkt;
    int pkts = (int)std::llround(bytes_want / avg_pkt);
    if (pkts < 1) pkts = 1;
    if (pkts > 65535) pkts = 65535;
    double bytes = (double)pkts * avg_pkt;
    if (bytes > 4.0e9) bytes = 4.0e9;
    f.pkt_count = (uint16_t)pkts;
    f.bytes_total = (uint32_t)std::llround(bytes);
    f.duration_s = (float)dur;
    f.avg_pkt_size = (float)((double)f.bytes_total / (double)pkts);
    f.pkts_per_s = (float)((double)pkts / dur);
    f.bytes_per_s = (float)((double)f.bytes_total / dur);
    int pf = (int)std::llround((double)pkts * fwd_pkt_frac);
    if (pf < 0) pf = 0;
    if (pf > pkts) pf = pkts;
    f.pkts_fwd = (uint32_t)pf;
    f.pkts_rev = (uint32_t)(pkts - pf);
    double fr = fr_ratio;
    if (fr < 0.001) fr = 0.001;
    if (fr > 1000.0) fr = 1000.0;
    double bf = (double)f.bytes_total * (fr / (1.0 + fr));
    if (bf < 0.0) bf = 0.0;
    if (bf > (double)f.bytes_total) bf = (double)f.bytes_total;
    f.bytes_fwd = (uint32_t)std::llround(bf);
    f.bytes_rev = f.bytes_total - f.bytes_fwd;
    f.fwd_rev_ratio = (float)((double)f.bytes_fwd / (double)std::max<uint32_t>(1u, f.bytes_rev));
    f.payload_ratio = (float)payload_frac;
    f.payload_bytes = (uint32_t)std::min<double>((double)f.bytes_total * payload_frac, (double)f.bytes_total);
    f.ia_cv = (float)ia_cv;
}

static np_flow_features_t gen_flow_sample(int cls, Rng& rng) {
    np_flow_features_t f;
    std::memset(&f, 0, sizeof(f));
    f.client_port = (uint16_t)(1024 + rng.next_int(60000));
    f.duration_s = 0.0f;

    auto choose_port = [&](std::initializer_list<uint16_t> ports) -> uint16_t {
        int n = (int)ports.size();
        int k = rng.next_int(n);
        auto it = ports.begin();
        for (int i = 0; i < k; ++i) ++it;
        return *it;
    };

    switch (cls) {
        case NP_FLOW_WEB: {
            f.l4_proto = 6;
            float r = rng.next_f();
            if (r < 0.68f) f.server_port = 443;
            else if (r < 0.84f) f.server_port = 8443;
            else f.server_port = (uint16_t)choose_port({443, 8443, 9443, 4443, 10443});
            if (rng.next_f() < 0.88f) {
                f.has_tls_sni = 1;
                f.has_app_name = 1;
                f.tls_version = (rng.next_f() < 0.8f) ? 3.3f : 3.1f;
            }
            if (rng.next_f() < 0.07f) f.has_http_host = 1;
            f.handshake_complete = 1;
            f.rst_seen = (rng.next_f() < 0.05f) ? 1 : 0;
            double bytes = rng.lognormal(10.6f, 1.25f);
            double dur = rng.lognormal(1.0f, 0.95f);
            double avg = rng.uniform(300.0f, 1200.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.75f, 0.95f),
                        rng.uniform(0.05f, 0.6f), rng.uniform(0.35f, 1.3f), 0.35);
            break;
        }
        case NP_FLOW_HTTP: {
            f.l4_proto = 6;
            f.server_port = choose_port({80, 80, 80, 8080, 8000, 8081, 3128});
            if (rng.next_f() < 0.90f) { f.has_http_host = 1; f.has_app_name = 1; }
            f.handshake_complete = 1;
            f.rst_seen = (rng.next_f() < 0.06f) ? 1 : 0;
            double bytes = rng.lognormal(9.6f, 1.2f);
            double dur = rng.lognormal(0.35f, 0.95f);
            double avg = rng.uniform(250.0f, 1000.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.70f, 0.95f),
                        rng.uniform(0.05f, 0.6f), rng.uniform(0.4f, 1.4f), 0.30);
            break;
        }
        case NP_FLOW_DNS: {
            f.l4_proto = (rng.next_f() < 0.90f) ? 17 : 6;
            f.server_port = (rng.next_f() < 0.93f) ? 53 : 53;
            f.has_dns = 1;
            f.has_app_name = 1;
            f.tcp_flags_seen = 0;
            f.handshake_complete = (f.l4_proto == 6 && rng.next_f() < 0.8f) ? 1 : 0;
            if (f.l4_proto == 6) f.tcp_flags_seen = 0x12;
            int pkts = 1 + rng.next_int(4);
            double avg = rng.uniform(70.0f, 280.0f);
            double bytes = (double)pkts * avg;
            double dur = rng.uniform(0.005f, 0.45f);
            if (rng.next_f() < 0.12f) dur = rng.uniform(0.5f, 2.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.55f, 0.85f), 1.0, rng.uniform(0.2f, 1.0f), 0.5);
            static const uint16_t qtypes[5] = {1, 28, 16, 65, 255};
            f.dns_qtype = qtypes[rng.next_int(5)];
            f.dns_query_count = (uint8_t)(1 + rng.next_int(3));
            f.dns_name_len = (uint8_t)(10 + rng.next_int(45));
            f.dns_name_entropy = (uint8_t)(25 + rng.next_int(48));
            break;
        }
        case NP_FLOW_SSH: {
            f.l4_proto = 6;
            f.server_port = (rng.next_f() < 0.88f) ? 22 : choose_port({22, 2222, 2200, 2022});
            f.ssh_banner = (rng.next_f() < 0.86f) ? 1 : 0;
            f.handshake_complete = 1;
            f.has_app_name = rng.next_f() < 0.4f ? 1 : 0;
            double bytes = rng.lognormal(9.6f, 1.35f);
            double dur = rng.lognormal(1.25f, 1.05f);
            double avg = rng.uniform(120.0f, 1000.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.70f, 0.95f),
                        rng.uniform(0.20f, 2.0f), rng.uniform(0.5f, 2.0f), rng.uniform(0.3f, 0.6f));
            break;
        }
        case NP_FLOW_REMOTE_ACCESS: {
            f.l4_proto = 6;
            f.server_port = choose_port({3389, 3389, 5900, 5901, 23, 5985, 5986, 3389, 5900});
            f.handshake_complete = 1;
            f.has_app_name = rng.next_f() < 0.3f ? 1 : 0;
            if (f.server_port == 23 && rng.next_f() < 0.2f) f.ssh_banner = 1;
            double bytes = rng.lognormal(10.4f, 1.4f);
            double dur = rng.lognormal(1.5f, 1.0f);
            double avg = rng.uniform(120.0f, 1150.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.60f, 0.95f),
                        rng.uniform(0.05f, 1.2f), rng.uniform(0.4f, 1.8f), 0.35);
            break;
        }
        case NP_FLOW_FILE_TRANSFER: {
            f.l4_proto = (rng.next_f() < 0.92f) ? 6 : 17;
            f.server_port = choose_port({445, 445, 139, 21, 2049, 2049, 873, 3260});
            if (f.l4_proto == 6) f.handshake_complete = 1;
            double bytes = rng.lognormal(12.0f, 1.5f);
            double dur = rng.lognormal(1.7f, 1.3f);
            double avg = rng.uniform(420.0f, 1400.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.85f, 0.99f),
                        rng.uniform(0.05f, 3.0f), rng.uniform(0.2f, 1.2f), 0.35);
            break;
        }
        case NP_FLOW_STREAMING: {
            f.l4_proto = (rng.next_f() < 0.90f) ? 6 : 17;
            float r = rng.next_f();
            if (r < 0.48f) f.server_port = 443;
            else if (r < 0.62f) f.server_port = 80;
            else if (r < 0.74f) f.server_port = 554;
            else if (r < 0.82f) f.server_port = 8554;
            else if (r < 0.90f) f.server_port = 1935;
            else f.server_port = (uint16_t)(1024 + rng.next_int(60000));
            if (f.server_port == 443 && rng.next_f() < 0.72f) {
                f.has_tls_sni = 1;
                f.has_app_name = 1;
                f.tls_version = 3.3f;
            }
            f.app_known_streaming = (rng.next_f() < 0.72f) ? 1 : 0;
            if (f.l4_proto == 6) f.handshake_complete = 1;
            double dur = rng.uniform(4.0f, 55.0f);
            double bps = rng.uniform(300000.0f, 1500000.0f);
            double avg = rng.uniform(700.0f, 1450.0f);
            double bytes = bps * dur;
            finish_flow(f, bytes, dur, avg, rng.uniform(0.90f, 0.99f),
                        rng.uniform(0.005f, 0.15f), rng.uniform(0.12f, 0.8f), 0.06);
            break;
        }
        case NP_FLOW_VOIP: {
            f.l4_proto = (rng.next_f() < 0.86f) ? 17 : 6;
            float r = rng.next_f();
            if (r < 0.24f) f.server_port = 5060;
            else if (r < 0.34f) f.server_port = 3478;
            else if (r < 0.42f) f.server_port = 5061;
            else if (r < 0.50f) f.server_port = 5349;
            else if (r < 0.56f) f.server_port = 1194;
            else f.server_port = (uint16_t)(1024 + rng.next_int(60000));
            if (f.l4_proto == 6) f.handshake_complete = 1;
            double avg = rng.uniform(80.0f, 350.0f);
            double rate = rng.uniform(15.0f, 160.0f);
            double dur = rng.uniform(3.0f, 180.0f);
            double pkts_d = rate * dur;
            if (pkts_d > 3000.0) { pkts_d = 3000.0; dur = pkts_d / rate; }
            if (pkts_d < 20.0) { pkts_d = 20.0; }
            finish_flow(f, pkts_d * avg, dur, avg, rng.uniform(0.70f, 0.95f),
                        rng.uniform(0.5f, 2.0f), rng.uniform(0.1f, 0.8f), 0.5);
            break;
        }
        case NP_FLOW_GAMING: {
            f.l4_proto = (rng.next_f() < 0.80f) ? 17 : 6;
            float r = rng.next_f();
            if (r < 0.16f) f.server_port = 3074;
            else if (r < 0.22f) f.server_port = 3479;
            else if (r < 0.28f) f.server_port = 3075;
            else if (r < 0.32f) f.server_port = 9307;
            else if (r < 0.36f) f.server_port = 9295;
            else if (r < 0.60f) f.server_port = (uint16_t)(27015 + rng.next_int(16));
            else f.server_port = (uint16_t)(1024 + rng.next_int(60000));
            if (f.l4_proto == 6) f.handshake_complete = 1;
            double avg = rng.uniform(100.0f, 550.0f);
            double rate = rng.uniform(25.0f, 320.0f);
            double dur = rng.uniform(6.0f, 160.0f);
            double pkts_d = rate * dur;
            if (pkts_d > 60000.0) { pkts_d = 60000.0; dur = pkts_d / rate; }
            finish_flow(f, pkts_d * avg, dur, avg, rng.uniform(0.60f, 0.90f),
                        rng.uniform(0.5f, 1.8f), rng.uniform(0.05f, 0.5f), 0.5);
            break;
        }
        case NP_FLOW_CHAT: {
            f.l4_proto = 6;
            float r = rng.next_f();
            if (r < 0.80f) f.server_port = 443;
            else if (r < 0.86f) f.server_port = 5222;
            else if (r < 0.91f) f.server_port = 5223;
            else f.server_port = (uint16_t)choose_port({443, 5222, 5223, 8443, 8080});
            f.app_known_chat = (rng.next_f() < 0.88f) ? 1 : 0;
            if (f.server_port == 443 && rng.next_f() < 0.80f) {
                f.has_tls_sni = 1;
                f.has_app_name = 1;
                f.tls_version = 3.3f;
            }
            f.handshake_complete = 1;
            double bytes = rng.lognormal(7.6f, 0.85f);
            double dur = rng.lognormal(0.25f, 0.9f);
            double avg = rng.uniform(140.0f, 650.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.65f, 0.95f),
                        rng.uniform(0.25f, 1.5f), rng.uniform(0.3f, 1.5f), 0.45);
            break;
        }
        case NP_FLOW_P2P: {
            f.l4_proto = (rng.next_f() < 0.85f) ? 6 : 17;
            float r = rng.next_f();
            if (r < 0.35f) f.server_port = (uint16_t)(6881 + rng.next_int(9));
            else if (r < 0.50f) f.server_port = 51413;
            else if (r < 0.56f) f.server_port = 6667;
            else f.server_port = (uint16_t)(1024 + rng.next_int(60000));
            if (f.l4_proto == 6) f.handshake_complete = 1;
            double bytes = rng.lognormal(12.2f, 1.6f);
            double dur = rng.lognormal(2.0f, 1.4f);
            double avg = rng.uniform(420.0f, 1400.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.85f, 0.99f),
                        rng.uniform(0.15f, 3.0f), rng.uniform(0.5f, 2.2f), 0.5);
            break;
        }
        case NP_FLOW_SCANNING: {
            f.l4_proto = 6;
            f.has_syn_only = 1;
            f.handshake_complete = 0;
            f.rst_seen = (rng.next_f() < 0.30f) ? 1 : 0;
            static const uint16_t probe_ports[] = {22, 80, 443, 23, 3389, 445, 139, 53, 8080, 5900, 25, 110, 143, 0};
            if (rng.next_f() < 0.75f) {
                f.server_port = probe_ports[rng.next_int((int)(sizeof(probe_ports) / sizeof(probe_ports[0])))];
            } else {
                f.server_port = (uint16_t)(1 + rng.next_int(65000));
            }
            int pkts = 1 + rng.next_int(3);
            double bytes = rng.uniform(42.0f, 560.0f);
            double dur = rng.uniform(0.0005f, 0.45f);
            double avg = bytes / (double)pkts;
            if (avg < 20.0) avg = 20.0;
            finish_flow(f, (double)pkts * avg, dur, avg, 0.0, 1000.0, 0.0, 1.0);
            f.pkts_fwd = (uint32_t)pkts;
            f.pkts_rev = 0;
            f.bytes_rev = 0;
            f.bytes_fwd = f.bytes_total;
            f.fwd_rev_ratio = (float)f.bytes_total;
            f.payload_bytes = 0;
            f.payload_ratio = 0.0f;
            break;
        }
        case NP_FLOW_IOT: {
            f.l4_proto = (rng.next_f() < 0.65f) ? 17 : 6;
            f.server_port = choose_port({1883, 8883, 5683, 1900, 5353, 5353, 1883, 5683, 80, 443,
                                         8887, 67, 68,
                                         (uint16_t)(1024 + rng.next_int(60000))});
            f.app_known_iot = (rng.next_f() < 0.68f) ? 1 : 0;
            if (f.server_port == 8883 && rng.next_f() < 0.4f) { f.has_tls_sni = 1; f.tls_version = 3.3f; }
            if (f.l4_proto == 6) f.handshake_complete = 1;
            double bytes = rng.lognormal(7.0f, 1.25f);
            double dur = rng.lognormal(1.0f, 1.4f);
            double avg = rng.uniform(75.0f, 420.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.40f, 0.85f),
                        rng.uniform(0.3f, 1.5f), rng.uniform(0.3f, 2.5f), 0.5);
            break;
        }
        case NP_FLOW_EMAIL: {
            f.l4_proto = 6;
            f.server_port = choose_port({25, 465, 587, 993, 995, 110, 143, 25, 587, 993});
            if ((f.server_port == 465 || f.server_port == 993) && rng.next_f() < 0.55f) {
                f.has_tls_sni = 1;
                f.tls_version = 3.3f;
            }
            f.handshake_complete = 1;
            double bytes = rng.lognormal(9.4f, 1.4f);
            double dur = rng.lognormal(0.9f, 1.1f);
            double avg = rng.uniform(120.0f, 1150.0f);
            finish_flow(f, bytes, dur, avg, rng.uniform(0.60f, 0.95f),
                        rng.uniform(0.1f, 2.0f), rng.uniform(0.3f, 1.5f), 0.4);
            break;
        }
        default: {
            f.l4_proto = 6;
            f.server_port = 443;
            f.handshake_complete = 1;
            finish_flow(f, 2000.0, 1.0, 500.0, 0.7, 0.3, 0.5, 0.4);
            break;
        }
    }
    if (f.tcp_flags_seen == 0 && f.l4_proto == 6) {
        uint8_t flags = 0x10;
        if (f.handshake_complete) flags |= 0x02;
        if (f.has_syn_only) flags |= 0x02;
        if (f.rst_seen) flags |= 0x04;
        f.tcp_flags_seen = flags;
    }
    return f;
}

static void generate_flow_dataset(uint32_t seed, int n_total, int n_classes,
                                  std::vector<float>& X, std::vector<int>& y) {
    Rng rng((uint64_t)seed * 0x9e3779b97f4a7c15ULL + 0x51ed270b7ULL);
    X.resize((size_t)n_total * FLOW_D);
    y.resize((size_t)n_total);
    int per = n_total / n_classes;
    int extra = n_total - per * n_classes;
    int row = 0;
    for (int ci = 0; ci < n_classes; ++ci) {
        int cls = ci + 1;
        int cnt = per + (ci < extra ? 1 : 0);
        for (int k = 0; k < cnt; ++k) {
            np_flow_features_t f = gen_flow_sample(cls, rng);
            flow_features(f, X.data() + (size_t)row * FLOW_D);
            y[(size_t)row] = cls;
            row++;
        }
    }
}

/* ------------------------------ weak labeller ------------------------------ */

static int weak_label_impl(const np_flow_features_t* f, float* conf) {
    auto ret = [&](int cls, float c) -> int {
        if (conf) *conf = c;
        return cls;
    };
    if (conf) *conf = 0.0f;
    if (!f) return -1;
    const uint16_t sp = f->server_port;
    const float bps = finite_or(f->bytes_per_s, 0.0f);
    const float dur = finite_or(f->duration_s, 0.0f);
    const float avg = finite_or(f->avg_pkt_size, 0.0f);
    const float ratio = finite_or(f->fwd_rev_ratio, 0.0f);
    const float pps = finite_or(f->pkts_per_s, 0.0f);

    if (f->has_dns && sp == 53) return ret(NP_FLOW_DNS, 0.97f);
    if (f->app_known_chat) return ret(NP_FLOW_CHAT, 0.85f);
    if (f->app_known_streaming) return ret(NP_FLOW_STREAMING, 0.85f);
    if (f->app_known_iot) return ret(NP_FLOW_IOT, 0.85f);
    if (f->has_syn_only && f->pkt_count <= 3 && f->bytes_total < 600 && !f->handshake_complete)
        return ret(NP_FLOW_SCANNING, 0.80f);

    if (f->has_tls_sni && (sp == 443 || sp == 8443)) return ret(NP_FLOW_WEB, 0.95f);
    if (f->has_tls_sni) return ret(NP_FLOW_WEB, 0.70f);
    if (f->has_http_host) return ret(NP_FLOW_HTTP, 0.95f);
    if (f->ssh_banner || sp == 22) return ret(NP_FLOW_SSH, 0.92f);
    if (sp == 23 || sp == 3389 || sp == 5900 || sp == 5901 || sp == 5985 || sp == 5986)
        return ret(NP_FLOW_REMOTE_ACCESS, 0.90f);
    if (sp == 21 || sp == 445 || sp == 139 || sp == 2049 || sp == 873 || sp == 3260)
        return ret(NP_FLOW_FILE_TRANSFER, 0.88f);
    if (sp == 67 || sp == 68 || sp == 1900 || sp == 5353 || sp == 1883 || sp == 8883 ||
        sp == 5683 || sp == 8887)
        return ret(NP_FLOW_IOT, 0.85f);
    if (sp == 554 || sp == 8554 || sp == 1935) return ret(NP_FLOW_STREAMING, 0.85f);
    if (sp == 25 || sp == 465 || sp == 587 || sp == 993 || sp == 995 || sp == 110 || sp == 143)
        return ret(NP_FLOW_EMAIL, 0.90f);
    if (sp == 1194 || sp == 5060 || sp == 5061 || sp == 3478 || sp == 5349)
        return ret(NP_FLOW_VOIP, 0.80f);
    if (sp == 6667 || port_in(sp, 6881, 6889) || sp == 51413) return ret(NP_FLOW_P2P, 0.85f);
    if (sp == 3074 || sp == 3075 || sp == 3479 || sp == 9307 || sp == 9295 || port_in(sp, 27015, 27030))
        return ret(NP_FLOW_GAMING, 0.80f);

    if (f->l4_proto == 6 && bps > 150000.0f && dur > 3.0f && avg > 600.0f)
        return ret(NP_FLOW_STREAMING, 0.65f);
    if (f->l4_proto == 17 && !f->has_dns && avg >= 60.0f && avg <= 400.0f && dur > 2.0f &&
        f->pkt_count >= 20 && f->pkt_count <= 3000 && pps >= 10.0f && pps <= 200.0f)
        return ret(NP_FLOW_VOIP, 0.60f);
    if (f->l4_proto == 17 && !f->has_dns && pps >= 20.0f && pps <= 400.0f &&
        avg >= 80.0f && avg <= 600.0f && dur > 5.0f && ratio >= 0.5f && ratio <= 2.0f)
        return ret(NP_FLOW_GAMING, 0.50f);
    return -1;
}

/* --------------------------------- device ML ------------------------------- */

static const int DEV_D = 72;
static const int DEV_C = NP_DEV_CLASS_COUNT;

/* Lexicons: '|' separated lowercase tokens. Each matched token adds 1 to the
 * per-source evidence feature (clamped to 4). */
static const char* const LEX_V[11] = {
    "",
    "tp-link|tplink|netgear|asus|d-link|dlink|cisco|ubiquiti|mikrotik|huawei|zte|fritz|avm|arris|linksys|tenda|mercusys|edimax|buffalo|ruckus|aruba|fortinet|actiontec|sercomm|router|gateway|wireless",
    "apple|samsung|xiaomi|oppo|vivo|oneplus|motorola|google|sony|lg|huawei|honor|realme|nokia|htc|zte|infinix|tecno|blackberry|pixel",
    "apple|dell|lenovo|hp|hewlett|intel|asustek|asus|microsoft|toshiba|acer|msi|gigabyte|razer|samsung|lg|sony|fujitsu|framework|system76|thinkpad|surface",
    "apple|samsung|lg|sony|vizio|roku|google|amazon|xiaomi|hisense|tcl|philips|panasonic|sharp|nvidia|shield|sonos|bose|harman|jbl|chromecast|firetv|denon|yamaha|marantz|webos|bravia",
    "espressif|tuya|shelly|sonoff|itead|zigbee|z-wave|silicon labs|nordic|realtek|philips|hue|signify|lifx|wemo|belkin|aqara|smartthings|ecobee|nest|ring|wyze|meross|gosund|kasa|august|schlage|ikea|tradfri|raspberry|esphome",
    "hikvision|dahua|axis|foscam|amcrest|reolink|wyze|ring|nest|arlo|eufy|uniview|hanwha|bosch|pelco|vivotek|geovision|acti|swann|lorex|annke|ezviz|imou|d-link|tp-link",
    "hp|hewlett|epson|brother|canon|lexmark|xerox|ricoh|kyocera|konica|samsung|sharp|zebra|dymo|oki|marvell|citizen|pantum|risograph|laserjet",
    "synology|qnap|western digital|seagate|asustor|terramaster|buffalo|hp|dell|supermicro|lenovo|drobo|zyxel|thecus|infortrend|raspberry|netgear",
    "sony|microsoft|nintendo|valve|nvidia|oculus|meta|htc|razer|logitech|steelseries|corsair|8bitdo|gpd|ayaneo|anbernic|retroid|playstation|xbox",
    "garmin|fitbit|apple|samsung|huawei|xiaomi|amazfit|withings|polar|suunto|coros|whoop|oura|google|fossil|ticwatch|noise|boat|honor|realme|pebble|jawbone"
};

static const char* const LEX_H[11] = {
    "",
    "router|gateway|gw|openwrt|dd-wrt|fritz|rtk|rt-|rt_|archer|rt-ac|rt-ax|modem|dsl|mesh|deco|orbi|eero|ap-|accesspoint|home-gw|wan-gw|edge-router|myrouter",
    "iphone|android|galaxy|pixel|redmi|mi-|xiaomi|oneplus|poco|moto|sm-|huawei|honor|oppo|vivo|phone|ipad|tablet|redmi-note|galaxy-s|galaxy-a",
    "laptop|desktop|pc|macbook|imac|thinkpad|ideapad|elitebook|probook|surface|xps|inspiron|latitude|legion|predator|nitro|workstation|ubuntu|fedora|arch|debian|windows|win-|linux|dev|desktop-|laptop-|pc-|macbook-",
    "tv|bravia|roku|chromecast|firetv|firestick|appletv|apple-tv|sonos|speaker|soundbar|shield|androidtv|googletv|smarttv|samsungtv|lgwebostv|webos|tizen|vizio|philips|hisense|tcl|media|player|box|bravia-4k|media-box",
    "esp|esp32|esp8266|tuya|shelly|sonoff|tasmota|esphome|plug|bulb|light|lamp|switch|sensor|thermostat|door|lock|hub|bridge|zigbee|z-wave|iot|smart|hue|tradfri|aqara|mijia|wemo|kasa|meross|gosund|feeder|vacuum|roborock|roomba|pico|arduino|smart-plug",
    "cam|camera|ipcam|ipc|doorbell|nvr|dvr|webcam|hikvision|dahua|reolink|axis|foscam|amcrest|eufy|arlo|ring|wyze|frontdoor|garage|backyard|driveway|baby|babycam|cam-|cam_|ipcam-|camera-|cam0|cam1",
    "printer|print|laserjet|officejet|deskjet|envy|pixma|epson|brother|canon|mfc|dcp|hl-|xerox|lexmark|printserver|mfp|scanner|prn|hp-|epson-|brother-|canon-|laserjet-",
    "nas|synology|diskstation|qnap|ts-|terramaster|asustor|plex|emby|jellyfin|server|srv|storage|fileserver|backup|media-server|nextcloud|owncloud|truenas|freenas|unraid|openmediavault|omv|proxmox|esxi|docker|vault|homelab|nas-|srv-",
    "playstation|ps4|ps5|ps3|xbox|nintendo|switch|wii|steamdeck|steam-deck|steam|valve|oculus|quest|vive|index|game|console|handheld|rogally|ally|retroid|anbernic|moonlight|gamestream",
    "watch|smartwatch|band|fitbit|garmin|vivo|amazfit|miband|mi-band|polar|withings|wearable|fit|tracker|forerunner|fenix|venu|vivoactive|charge|versa|ionic|inspire|luxe|sense|watch-|watch_|garmin-|fitbit-|apple-watch|galaxy-watch"
};

static const char* const LEX_S[11] = {
    "",
    "internetgatewaydevice|wanipconnection|wancommoninterfaceconfig|lanhostconfigmanagement|upnp:rootdevice|ssdp:all|uhttpd|router|gateway",
    "dials|airplay|raop|googlecast|android|mobile|phone|presence|spotify",
    "_workstation|workstation|_ssh._tcp|ssh|_smb|smb|_afp|afp|_rdp|rdp|ms-wbt-server|msrpc|netbios-ssn|microsoft-iis|openssh|linux|ubuntu",
    "googlecast|airplay|raop|dials|mediarenderer|mediaserver|upnp:mediarenderer|avtransport|renderingcontrol|connectionmanager|sonos|spotify|roku|youtube|netflix|firetv|samsungtv|webostv|dlna|ssdp",
    "hue|hap|matter|homekit|mqtt|coap|_hap._tcp|_matter._tcp|_mqtt._tcp|_coap._udp|_hue._tcp|tuya|shelly|tasmota|esphome|_esphome._tcp|smart-plug|zigbee|aqara",
    "rtsp|onvif|_rtsp._tcp|_onvif._tcp|h264|mjpeg|camera|webcam|nvr|dvr|dahua|hikvision|motion|ptz|app-webs|boa|ipcam|reolink|eufy|arlo|ring",
    "ipp|ipps|printer|lpd|pdl-datastream|hp-chai|jetdirect|9100|_ipp._tcp|_pdl-datastream._tcp|_printer._tcp|cups|mfp|scanner|epson|brother|canon|laserjet|officejet|pixma|snmp",
    "smb|cifs|afp|nfs|_smb._tcp|_afp._tcp|_nfs._tcp|_ssh._tcp|ssh|nginx|plex|emby|jellyfin|synology|diskstation|webdav|upnp:mediaserver|mediaserver|dlna|_workstation|workstation|openmediavault|nextcloud",
    "playstation|xbox|nintendo|steam|steamlink|xboxlive|live|psn|remoteplay|gamestream|moonlight|_xbox._tcp|_playstation._tcp|xboxsm|switch",
    "garmin|fitbit|wearable|_garmin|_fitbit|watch|ble|bluetooth|gatt|huawei|amazfit|withings|polar|pebble|apple-mobdev|_apple-mobdev._tcp|band|smartwatch"
};

static const char* lex_get(int cls, int src) {
    if (cls < 1 || cls >= 11) return "";
    if (src == 0) return LEX_V[cls];
    if (src == 1) return LEX_H[cls];
    return LEX_S[cls];
}

static void to_lower_copy(char* dst, const char* src, size_t max_src_len) {
    size_t i = 0;
    for (; i < max_src_len && src[i]; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        dst[i] = (char)c;
    }
    dst[i] = '\0';
}

/* Aho-Corasick automaton over each lexicon source (vendor/hostname/services).
 * A terminal carries a 10-bit class mask, so one pass over each haystack yields
 * evidence for all device classes. */
struct LexAutomaton {
    struct Node {
        int32_t next[128];
        int32_t link;
        int32_t out;
        uint16_t mask;
        uint8_t plen;
        uint8_t pad;
        Node() : link(0), out(0), mask(0), plen(0), pad(0) {
            for (int i = 0; i < 128; ++i) next[i] = -1;
        }
    };
    std::vector<Node> nodes;
    LexAutomaton() : nodes(1) {}

    void insert(const char* tok, uint16_t bit) {
        int st = 0;
        int len = 0;
        for (const char* p = tok; *p; ++p, ++len) {
            unsigned char c = (unsigned char)*p;
            if (c >= 128) continue;
            int32_t nx = nodes[(size_t)st].next[c];
            if (nx < 0) {
                nx = (int32_t)nodes.size();
                nodes[(size_t)st].next[c] = nx;
                nodes.emplace_back();
            }
            st = nx;
        }
        if (len > 0 && st != 0) {
            nodes[(size_t)st].mask = (uint16_t)(nodes[(size_t)st].mask | bit);
            nodes[(size_t)st].plen = (uint8_t)(len > 255 ? 255 : len);
        }
    }

    void build() {
        std::vector<int32_t> q;
        q.reserve(nodes.size());
        for (int c = 0; c < 128; ++c) {
            int32_t nx = nodes[0].next[c];
            if (nx < 0) {
                nodes[0].next[c] = 0;
            } else {
                nodes[(size_t)nx].link = 0;
                nodes[(size_t)nx].out = 0;
                q.push_back(nx);
            }
        }
        size_t head = 0;
        while (head < q.size()) {
            int32_t v = q[head++];
            int32_t lk = nodes[(size_t)v].link;
            nodes[(size_t)v].out = nodes[(size_t)lk].mask ? lk : nodes[(size_t)lk].out;
            for (int c = 0; c < 128; ++c) {
                int32_t nx = nodes[(size_t)v].next[c];
                if (nx < 0) {
                    nodes[(size_t)v].next[c] = nodes[(size_t)lk].next[c];
                } else {
                    nodes[(size_t)nx].link = nodes[(size_t)lk].next[c];
                    q.push_back(nx);
                }
            }
        }
    }

    static inline bool is_alnum_ascii(char c) {
        unsigned char u = (unsigned char)c;
        return (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9');
    }

    void scan(const char* hay, int* ev /* 10 */) const {
        for (int i = 0; i < 10; ++i) ev[i] = 0;
        if (!hay) return;
        int32_t st = 0;
        int pos = 0;
        for (const char* p = hay; *p; ++p, ++pos) {
            unsigned char c = (unsigned char)*p;
            int idx = (c < 128) ? (int)c : 0;
            st = nodes[(size_t)st].next[idx];
            int32_t s = st;
            while (s != 0) {
                const Node& nd = nodes[(size_t)s];
                if (nd.mask) {
                    bool ok = true;
                    if (nd.plen <= 2) {
                        int start = pos - (int)nd.plen + 1;
                        if (start > 0 && is_alnum_ascii(hay[start - 1])) ok = false;
                        if (hay[pos + 1] && is_alnum_ascii(hay[pos + 1])) ok = false;
                    }
                    if (ok) {
                        uint16_t m = nd.mask;
                        for (int b = 0; b < 10; ++b) {
                            if (m & (uint16_t)(1u << b)) ev[b]++;
                        }
                    }
                }
                s = nd.out;
            }
        }
    }
};

struct LexAutomata {
    LexAutomaton ac[3];
    LexAutomata() {
        for (int cls = 1; cls <= 10; ++cls) {
            uint16_t bit = (uint16_t)(1u << (cls - 1));
            for (int src = 0; src < 3; ++src) {
                const char* p = lex_get(cls, src);
                while (p && *p) {
                    const char* bar = std::strchr(p, '|');
                    size_t len = bar ? (size_t)(bar - p) : std::strlen(p);
                    if (len > 0) {
                        char tok[64];
                        if (len >= sizeof(tok)) len = sizeof(tok) - 1;
                        std::memcpy(tok, p, len);
                        tok[len] = '\0';
                        ac[src].insert(tok, bit);
                    }
                    if (!bar) break;
                    p = bar + 1;
                }
            }
        }
        for (int src = 0; src < 3; ++src) ac[src].build();
    }
};

static const LexAutomata& get_lex_automata() {
    static const LexAutomata inst;
    return inst;
}

static const uint16_t DEV_PORTS[28] = {
    22, 23, 53, 80, 139, 443, 445, 515, 554, 631, 1400, 1883, 2049, 3389,
    5000, 5353, 5683, 7547, 8000, 8008, 8060, 8080, 8443, 8554, 9100,
    32400, 37777, 62078
};

static void device_features(const np_device_obs_t& obs, float* out) {
    char vlow[49], hlow[81], slow[193];
    to_lower_copy(vlow, obs.vendor, sizeof(obs.vendor));
    to_lower_copy(hlow, obs.hostname, sizeof(obs.hostname));
    to_lower_copy(slow, obs.services, sizeof(obs.services));
    const LexAutomata& la = get_lex_automata();
    int ev[3][10];
    la.ac[0].scan(vlow, ev[0]);
    la.ac[1].scan(hlow, ev[1]);
    la.ac[2].scan(slow, ev[2]);
    int idx = 0;
    for (int cls = 0; cls < 10; ++cls) {
        for (int src = 0; src < 3; ++src) {
            int c = ev[src][cls];
            out[idx++] = (c > 4) ? 4.0f : (float)c;
        }
    }
    for (int p = 0; p < 28; ++p) {
        bool found = false;
        int n = obs.n_open_ports;
        if (n > 32) n = 32;
        for (int k = 0; k < n; ++k) {
            if (obs.open_ports[k] == DEV_PORTS[p]) { found = true; break; }
        }
        out[idx++] = found ? 1.0f : 0.0f;
    }
    out[idx++] = (obs.ttl == 64) ? 1.0f : 0.0f;
    out[idx++] = (obs.ttl == 128) ? 1.0f : 0.0f;
    out[idx++] = (obs.ttl == 255) ? 1.0f : 0.0f;
    out[idx++] = (obs.ttl == 0) ? 1.0f : 0.0f;
    out[idx++] = obs.is_random_mac ? 1.0f : 0.0f;
    out[idx++] = obs.have_traffic ? 1.0f : 0.0f;
    for (int k = 0; k < 8; ++k) {
        float v = obs.have_traffic ? finite_or(obs.traffic_profile[k], 0.0f) : 0.0f;
        out[idx++] = clampf(v, 0.0f, 120.0f);
    }
}

static void lex_tokens(const char* s, std::vector<std::string>& out) {
    out.clear();
    if (!s) return;
    const char* p = s;
    while (*p) {
        const char* bar = std::strchr(p, '|');
        size_t len = bar ? (size_t)(bar - p) : std::strlen(p);
        if (len > 0) out.emplace_back(p, len);
        if (!bar) break;
        p = bar + 1;
    }
}

static const uint16_t DEV_PRIMARY_PORTS[11][12] = {
    {0},
    {80, 443, 53, 8080, 8443, 7547, 22, 23, 0, 0, 0, 0},
    {62078, 443, 80, 5353, 53, 8080, 8008, 0, 0, 0, 0, 0},
    {22, 445, 139, 3389, 80, 443, 5900, 631, 8080, 5353, 0, 0},
    {8060, 8008, 1400, 80, 443, 5353, 8000, 8080, 0, 0, 0, 0},
    {1883, 8883, 5683, 1900, 5353, 80, 443, 8080, 0, 0, 0, 0},
    {554, 8554, 80, 443, 8080, 8000, 37777, 5000, 0, 0, 0, 0},
    {9100, 631, 515, 80, 443, 8080, 8000, 139, 0, 0, 0, 0},
    {5000, 445, 139, 22, 80, 443, 2049, 8000, 8080, 32400, 5353, 0},
    {80, 443, 8080, 5353, 8000, 8008, 0, 0, 0, 0, 0, 0},
    {80, 443, 53, 5353, 8080, 0, 0, 0, 0, 0, 0, 0}
};

static const uint8_t DEV_TTL_VALS[11][3] = {
    {64, 128, 255},
    {64, 255, 128},
    {64, 128, 255},
    {64, 128, 255},
    {64, 128, 255},
    {64, 255, 128},
    {64, 128, 255},
    {64, 255, 128},
    {64, 128, 255},
    {128, 64, 255},
    {64, 255, 128}
};
static const float DEV_TTL_PROBS[11][3] = {
    {0.0f, 0.0f, 0.0f},
    {0.75f, 0.15f, 0.10f},
    {0.80f, 0.15f, 0.05f},
    {0.65f, 0.30f, 0.05f},
    {0.80f, 0.15f, 0.05f},
    {0.45f, 0.40f, 0.15f},
    {0.75f, 0.15f, 0.10f},
    {0.60f, 0.25f, 0.15f},
    {0.80f, 0.15f, 0.05f},
    {0.40f, 0.55f, 0.05f},
    {0.55f, 0.35f, 0.10f}
};

static const float DEV_RANDMAC[11] = {
    0.0f, 0.05f, 0.65f, 0.25f, 0.15f, 0.25f, 0.20f, 0.10f, 0.05f, 0.10f, 0.70f
};

static const float DEV_PROFILE[11][8] = {
    {0, 0, 0, 0, 0, 0, 0, 0},
    {0.40f, 0.55f, 0.35f, 0.10f, 0.12f, 12.0f, 0.55f, 0.50f}, /* router */
    {0.20f, 0.45f, 0.18f, 0.25f, 0.04f, 6.0f, 0.35f, 0.55f},  /* phone */
    {0.30f, 0.55f, 0.15f, 0.20f, 0.04f, 8.0f, 0.45f, 0.60f},  /* laptop */
    {0.03f, 0.88f, 0.05f, 0.75f, 0.02f, 45.0f, 0.12f, 0.06f}, /* tv */
    {0.35f, 0.18f, 0.10f, 0.01f, 0.55f, 0.4f, 0.18f, 0.20f},  /* iot */
    {0.62f, 0.80f, 0.03f, 0.35f, 0.18f, 5.0f, 0.12f, 0.06f},  /* camera */
    {0.45f, 0.50f, 0.06f, 0.00f, 0.12f, 0.8f, 0.15f, 0.06f},  /* printer */
    {0.50f, 0.82f, 0.10f, 0.25f, 0.05f, 20.0f, 0.45f, 0.38f}, /* nas */
    {0.15f, 0.60f, 0.08f, 0.30f, 0.02f, 25.0f, 0.28f, 0.30f}, /* console */
    {0.30f, 0.16f, 0.06f, 0.02f, 0.12f, 0.08f, 0.10f, 0.12f}  /* wearable */
};

static void set_str(char* dst, size_t n, const std::string& s) {
    if (n == 0) return;
    size_t len = s.size();
    if (len >= n) len = n - 1;
    if (len) std::memcpy(dst, s.data(), len);
    dst[len] = '\0';
}

static np_device_obs_t gen_device_sample(int cls, Rng& rng) {
    np_device_obs_t obs;
    std::memset(&obs, 0, sizeof(obs));

    std::vector<std::string> vt, ht, st;
    lex_tokens(lex_get(cls, 0), vt);
    lex_tokens(lex_get(cls, 1), ht);
    lex_tokens(lex_get(cls, 2), st);

    /* vendor */
    if (!vt.empty() && rng.next_f() < 0.82f) {
        std::string v = vt[(size_t)rng.next_int((int)vt.size())];
        if (v.size() && v[0] >= 'a' && v[0] <= 'z') v[0] = (char)(v[0] - 'a' + 'A');
        set_str(obs.vendor, sizeof(obs.vendor), v);
    } else if (rng.next_f() < 0.45f) {
        int other = 1 + rng.next_int(10);
        std::vector<std::string> ot;
        lex_tokens(lex_get(other, 0), ot);
        if (!ot.empty()) {
            std::string v = ot[(size_t)rng.next_int((int)ot.size())];
            if (v.size() && v[0] >= 'a' && v[0] <= 'z') v[0] = (char)(v[0] - 'a' + 'A');
            set_str(obs.vendor, sizeof(obs.vendor), v);
        }
    }

    /* hostname */
    if (!ht.empty() && rng.next_f() < 0.78f) {
        std::string h = ht[(size_t)rng.next_int((int)ht.size())];
        if (rng.next_f() < 0.45f && ht.size() > 1) {
            std::string h2 = ht[(size_t)rng.next_int((int)ht.size())];
            h += "-";
            h += h2;
        }
        if (rng.next_f() < 0.55f) {
            char suffix[16];
            std::snprintf(suffix, sizeof(suffix), "%d", rng.next_int(100));
            h += suffix;
        }
        set_str(obs.hostname, sizeof(obs.hostname), h);
    } else if (rng.next_f() < 0.25f) {
        int other = 1 + rng.next_int(10);
        std::vector<std::string> ot;
        lex_tokens(lex_get(other, 1), ot);
        if (!ot.empty()) {
            std::string h = ot[(size_t)rng.next_int((int)ot.size())];
            char suffix[16];
            std::snprintf(suffix, sizeof(suffix), "%d", rng.next_int(100));
            h += "-";
            h += suffix;
            set_str(obs.hostname, sizeof(obs.hostname), h);
        }
    }

    /* services */
    if (!st.empty() && rng.next_f() < 0.74f) {
        int cnt = 1 + rng.next_int(3);
        std::string sv;
        for (int i = 0; i < cnt; ++i) {
            const std::string& tok = st[(size_t)rng.next_int((int)st.size())];
            std::string item;
            int fmt = rng.next_int(5);
            if (fmt == 0) item = "mdns:_" + tok + "._tcp.local";
            else if (fmt == 1) item = "ssdp:SERVER=" + tok + " UPnP/1.0";
            else if (fmt == 2) item = "http:Server=" + tok;
            else if (fmt == 3) item = "upnp:" + tok;
            else item = tok;
            if (i) sv += ";";
            sv += item;
        }
        set_str(obs.services, sizeof(obs.services), sv);
    } else if (rng.next_f() < 0.28f) {
        int other = 1 + rng.next_int(10);
        std::vector<std::string> ot;
        lex_tokens(lex_get(other, 2), ot);
        if (!ot.empty()) {
            std::string sv = "mdns:_" + ot[(size_t)rng.next_int((int)ot.size())] + "._tcp.local";
            set_str(obs.services, sizeof(obs.services), sv);
        }
    }

    /* ports */
    std::vector<uint16_t> ports;
    const uint16_t* prim = DEV_PRIMARY_PORTS[cls];
    int prim_n = 0;
    while (prim_n < 12 && prim[prim_n] != 0) prim_n++;
    int want = std::min(prim_n, 1 + rng.next_int(4));
    for (int i = 0; i < want; ++i) {
        uint16_t p = prim[(size_t)rng.next_int(prim_n)];
        if (std::find(ports.begin(), ports.end(), p) == ports.end()) ports.push_back(p);
    }
    int extras = rng.next_int(3);
    for (int i = 0; i < extras; ++i) {
        uint16_t p = DEV_PORTS[(size_t)rng.next_int(28)];
        if (std::find(ports.begin(), ports.end(), p) == ports.end()) ports.push_back(p);
    }
    int np = std::min((int)ports.size(), 32);
    obs.n_open_ports = (uint8_t)np;
    for (int i = 0; i < np; ++i) obs.open_ports[i] = ports[(size_t)i];

    /* ttl */
    if (rng.next_f() < 0.92f) {
        float u = rng.next_f();
        int k = 0;
        float acc = DEV_TTL_PROBS[cls][0];
        if (u > acc) { k = 1; acc += DEV_TTL_PROBS[cls][1]; }
        if (u > acc) k = 2;
        obs.ttl = DEV_TTL_VALS[cls][k];
    } else {
        obs.ttl = 0;
    }
    obs.is_random_mac = (rng.next_f() < DEV_RANDMAC[cls]) ? 1 : 0;
    obs.have_traffic = (rng.next_f() < 0.72f) ? 1 : 0;
    if (obs.have_traffic) {
        for (int k = 0; k < 8; ++k) {
            float mean = DEV_PROFILE[cls][k];
            float noise;
            if (k == 5) noise = rng.normal() * (0.35f * mean + 0.08f);
            else noise = rng.normal() * (0.16f * mean + 0.02f);
            float v = mean + noise;
            if (k == 5) v = clampf(v, 0.0f, 110.0f);
            else v = clampf(v, 0.0f, 1.0f);
            obs.traffic_profile[k] = v;
        }
    }
    return obs;
}

static void generate_device_dataset(uint32_t seed, int n_total,
                                    std::vector<float>& X, std::vector<int>& y) {
    Rng rng((uint64_t)seed * 0xd6e8feb86659fd93ULL + 0x2545f4914f6cdd1dULL);
    X.resize((size_t)n_total * DEV_D);
    y.resize((size_t)n_total);
    const int n_classes = 10;
    int per = n_total / n_classes;
    int extra = n_total - per * n_classes;
    int row = 0;
    for (int ci = 0; ci < n_classes; ++ci) {
        int cls = ci + 1;
        int cnt = per + (ci < extra ? 1 : 0);
        for (int k = 0; k < cnt; ++k) {
            np_device_obs_t obs = gen_device_sample(cls, rng);
            device_features(obs, X.data() + (size_t)row * DEV_D);
            y[(size_t)row] = cls;
            row++;
        }
    }
}

/* ------------------------------ anomaly detector --------------------------- */

static const int HST_TREES = 24;
static const int HST_DEPTH = 8;
static const int HST_PSI = 64;
static const int HST_NODES_PER_TREE = (1 << (HST_DEPTH + 1)) - 1;

struct HstNode {
    int16_t feat;
    int16_t pad;
    float thresh;
    float mass;
};

struct AnomalyDetector {
    int dims = 8;
    uint32_t seed = 1;
    uint64_t count = 0;

    std::vector<float> mean;
    std::vector<float> var;

    bool hst_built = false;
    std::vector<HstNode> trees; /* HST_TREES * HST_NODES_PER_TREE */
    std::vector<float> ref_buf; /* HST_PSI * dims */
    int ref_count = 0;
    float ref_raw = 0.0f;
    float c_psi = 1.0f;
    Rng rng;

    AnomalyDetector(int d, uint32_t s)
        : dims(d), seed(s), mean((size_t)d, 0.0f), var((size_t)d, 0.0f),
          ref_buf((size_t)HST_PSI * (size_t)d, 0.0f), rng((uint64_t)s * 0x9e3779b97f4a7c15ULL + 7ULL) {}
};

static float harmonic_f(int n) {
    float h = 0.0f;
    for (int i = 1; i <= n; ++i) h += 1.0f / (float)i;
    return h;
}

static float c_n(int n) {
    if (n <= 1) return 0.0f;
    return 2.0f * harmonic_f(n - 1) - 2.0f * (float)(n - 1) / (float)n;
}

static void hst_build_rec(AnomalyDetector* a, int tree_base, int node_idx, int depth,
                          const std::vector<int>& ids) {
    HstNode& nd = a->trees[(size_t)tree_base + (size_t)node_idx];
    nd.pad = 0;
    nd.mass = (float)ids.size() / (float)HST_PSI;
    if (depth >= HST_DEPTH) {
        nd.feat = 0;
        nd.thresh = 0.0f;
        return;
    }
    int feat = a->rng.next_int(a->dims);
    float lo = std::numeric_limits<float>::infinity();
    float hi = -std::numeric_limits<float>::infinity();
    for (int id : ids) {
        float v = a->ref_buf[(size_t)id * (size_t)a->dims + (size_t)feat];
        if (v < lo) lo = v;
        if (v > hi) hi = v;
    }
    float thresh;
    if (ids.empty() || !(hi > lo + 1e-7f)) {
        thresh = a->rng.next_f();
    } else {
        thresh = lo + (hi - lo) * a->rng.uniform(0.15f, 0.85f);
    }
    nd.feat = (int16_t)feat;
    nd.thresh = thresh;
    std::vector<int> left, right;
    left.reserve(ids.size());
    right.reserve(ids.size());
    for (int id : ids) {
        float v = a->ref_buf[(size_t)id * (size_t)a->dims + (size_t)feat];
        if (v <= thresh) left.push_back(id);
        else right.push_back(id);
    }
    hst_build_rec(a, tree_base, node_idx * 2 + 1, depth + 1, left);
    hst_build_rec(a, tree_base, node_idx * 2 + 2, depth + 1, right);
}

/* Traverses HST ensemble. If path_out is non-null it receives the global node
 * slots visited (HST_TREES * (HST_DEPTH + 1) entries) for reuse by the update. */
static float hst_path_sum(const AnomalyDetector* a, const float* x, int32_t* path_out) {
    if (!a->hst_built || a->trees.empty()) return 0.0f;
    float total = 0.0f;
    int ppos = 0;
    for (int t = 0; t < HST_TREES; ++t) {
        const size_t base = (size_t)t * (size_t)HST_NODES_PER_TREE;
        const HstNode* tr = a->trees.data() + base;
        int idx = 0;
        float ps = 0.0f;
        for (int d = 0; d < HST_DEPTH; ++d) {
            if (path_out) path_out[ppos++] = (int32_t)(base + (size_t)idx);
            const HstNode& nd = tr[(size_t)idx];
            ps += clampf(nd.mass, 0.0f, 1.0f);
            int f = nd.feat;
            if (f < 0 || f >= a->dims) f = 0;
            idx = idx * 2 + 1 + (int)(x[(size_t)f] > nd.thresh);
        }
        if (path_out) path_out[ppos++] = (int32_t)(base + (size_t)idx);
        const HstNode& leaf = tr[(size_t)idx];
        ps += clampf(leaf.mass, 0.0f, 1.0f);
        total += ps;
    }
    return total / (float)HST_TREES;
}

static void hst_build(AnomalyDetector* a) {
    a->trees.assign((size_t)HST_TREES * (size_t)HST_NODES_PER_TREE, HstNode{0, 0, 0.0f, 0.0f});
    std::vector<int> ids((size_t)HST_PSI);
    for (int i = 0; i < HST_PSI; ++i) ids[(size_t)i] = i;
    for (int t = 0; t < HST_TREES; ++t) {
        hst_build_rec(a, t * HST_NODES_PER_TREE, 0, 0, ids);
    }
    a->hst_built = true;
    /* Reference average path length gives the calibration baseline. */
    double sum_raw = 0.0;
    for (int i = 0; i < HST_PSI; ++i) {
        const float* x = a->ref_buf.data() + (size_t)i * (size_t)a->dims;
        float ps = hst_path_sum(a, x, nullptr);
        float raw = std::exp2(-ps / a->c_psi);
        sum_raw += (double)raw;
    }
    a->ref_raw = (float)(sum_raw / (double)HST_PSI);
    if (!(a->ref_raw >= 0.0f && a->ref_raw < 0.999f)) a->ref_raw = 0.80f;
}

static inline void hst_update_path_nodes(AnomalyDetector* a, const int32_t* path, float lr) {
    const int n = HST_TREES * (HST_DEPTH + 1);
    for (int i = 0; i < n; ++i) {
        HstNode& nd = a->trees[(size_t)path[i]];
        float m = nd.mass + lr * (1.0f - nd.mass);
        nd.mass = (m < 0.0f) ? 0.0f : (m > 1.0f ? 1.0f : m);
    }
}

static float ewma_component(const AnomalyDetector* a, const float* x) {
    if (a->count == 0 || a->mean.empty()) return 0.0f;
    float mx = 0.0f;
    float sum = 0.0f;
    const int d = a->dims;
    for (int i = 0; i < d; ++i) {
        float xi = finite_or(x[i], a->mean[(size_t)i]);
        float diff = xi - a->mean[(size_t)i];
        float m = a->mean[(size_t)i];
        float floor_var = 1e-4f + 1e-4f * m * m;
        float v = std::max(a->var[(size_t)i], 0.0f) + floor_var;
        float sd = std::sqrt(v);
        float z = (sd > 1e-9f) ? std::fabs(diff) / sd : 0.0f;
        if (!finite_f(z)) z = 1e3f;
        if (z > 1e3f) z = 1e3f;
        float z2 = z * z;
        float s = z2 / (z2 + 4.0f);
        if (s > mx) mx = s;
        sum += s;
    }
    return 0.85f * mx + 0.15f * (sum / (float)d);
}

static inline float hst_component_from_path_sum(const AnomalyDetector* a, float ps) {
    if (!a->hst_built) return 0.0f;
    float raw = std::exp2(-ps / a->c_psi);
    float denom = 1.0f - a->ref_raw;
    if (!(denom > 0.02f)) denom = 0.02f;
    float norm = (raw - a->ref_raw) / denom;
    norm = clampf(norm, 0.0f, 1.0f);
    if (!finite_f(norm)) norm = 0.0f;
    return std::sqrt(norm);
}

static float anomaly_score_raw(const AnomalyDetector* a, const float* x) {
    float e = ewma_component(a, x);
    float ps = hst_path_sum(a, x, nullptr);
    float h = hst_component_from_path_sum(a, ps);
    float fused = 0.85f * e + 0.15f * h;
    fused = clampf(fused, 0.0f, 1.0f);
    return fused;
}

static void anomaly_update_stats(AnomalyDetector* a, const float* x, float score) {
    const int d = a->dims;
    if (a->count == 0) {
        for (int i = 0; i < d; ++i) {
            a->mean[(size_t)i] = finite_or(x[i], 0.0f);
            a->var[(size_t)i] = 0.0f;
        }
        a->count = 1;
        return;
    }
    float xv[32];
    for (int i = 0; i < d; ++i) xv[i] = finite_or(x[i], 0.0f);
    if (a->count < 64) {
        if (a->count >= 20 && score > 0.55f) { a->count++; return; }
        float n_new = (float)(a->count + 1);
        for (int i = 0; i < d; ++i) {
            float old_mean = a->mean[(size_t)i];
            float old_var = a->var[(size_t)i];
            float old_m2 = old_var * (float)a->count;
            float delta = xv[i] - old_mean;
            float new_mean = old_mean + delta / n_new;
            float new_m2 = old_m2 + delta * (xv[i] - new_mean);
            a->mean[(size_t)i] = new_mean;
            a->var[(size_t)i] = new_m2 / n_new;
        }
        a->count++;
    } else {
        float alpha = 0.005f;
        if (score > 0.55f) alpha = 0.0f;       /* keep the baseline stable during attacks */
        else if (score > 0.40f) alpha *= 0.2f; /* cautious on borderline points */
        if (alpha > 0.0f) {
            for (int i = 0; i < d; ++i) {
                float diff = xv[i] - a->mean[(size_t)i];
                a->mean[(size_t)i] += alpha * diff;
                a->var[(size_t)i] += alpha * (diff * diff - a->var[(size_t)i]);
                if (a->var[(size_t)i] < 0.0f) a->var[(size_t)i] = 0.0f;
            }
        }
        a->count++;
    }
}

} /* namespace */

/* ============================== C ABI implementation ======================= */

struct np_ml_engine {
    uint64_t seed = 1;
    RandomForest flow_forest;
    RandomForest device_forest;
    std::vector<float> online_w; /* C * FLOW_D */
    std::vector<float> online_b; /* C */
    uint64_t online_updates = 0;
    uint64_t flow_infer_ns = 0;
    uint64_t flow_infer_count = 0;
    uint64_t flow_last_ns = 0;
    uint64_t flow_batch_calls = 0;
    uint64_t flow_batch_last_ns = 0;
    uint64_t device_infer_ns = 0;
    uint64_t device_infer_count = 0;
    uint64_t device_last_ns = 0;
    float flow_train_acc = 0.0f;
    float device_train_acc = 0.0f;
};

struct np_anomaly {
    AnomalyDetector det;
    explicit np_anomaly(int dims, uint32_t seed) : det(dims, seed) {}
};

static std::atomic<uint64_t> g_anomaly_updates{0};
static std::atomic<uint32_t> g_anomaly_detectors{0};

static void online_softmax(const np_ml_engine* e, const float* x, float* probs) {
    const int C = FLOW_C;
    const int D = FLOW_D;
    float logits[NP_FLOW_CLASS_COUNT];
    float mx = -1e30f;
    for (int c = 0; c < C; ++c) {
        float s = e->online_b[(size_t)c];
        const float* w = e->online_w.data() + (size_t)c * (size_t)D;
        for (int d = 0; d < D; ++d) s += w[d] * x[d];
        if (!finite_f(s)) s = 0.0f;
        if (s > 20.0f) s = 20.0f;
        if (s < -20.0f) s = -20.0f;
        logits[c] = s;
        if (s > mx) mx = s;
    }
    float sum = 0.0f;
    for (int c = 0; c < C; ++c) {
        float v = std::exp(logits[c] - mx);
        if (!finite_f(v)) v = 0.0f;
        probs[c] = v;
        sum += v;
    }
    if (!(sum > 1e-12f)) {
        for (int c = 0; c < C; ++c) probs[c] = 1.0f / (float)C;
        return;
    }
    float inv = 1.0f / sum;
    for (int c = 0; c < C; ++c) probs[c] *= inv;
}

static void fuse_online(const np_ml_engine* e, const float* x, float* probs) {
    if (e->online_updates == 0) return;
    const int C = FLOW_C;
    float op[NP_FLOW_CLASS_COUNT];
    online_softmax(e, x, op);
    float ul = e->online_updates > 400 ? 400.0f : (float)e->online_updates;
    float alpha = (ul / 400.0f) * 0.65f;
    float sum = 0.0f;
    for (int c = 0; c < C; ++c) {
        float v = (1.0f - alpha) * probs[c] + alpha * op[c];
        if (!finite_f(v) || v < 0.0f) v = 0.0f;
        probs[c] = v;
        sum += v;
    }
    if (!(sum > 1e-12f)) {
        for (int c = 0; c < C; ++c) probs[c] = 1.0f / (float)C;
    } else {
        float inv = 1.0f / sum;
        for (int c = 0; c < C; ++c) probs[c] *= inv;
    }
}

static const float DEV_CONF_THRESHOLD = 0.28f;

static int device_predict_raw(const RandomForest& rf, const np_device_obs_t& obs, float* probs_out) {
    float x[DEV_D];
    device_features(obs, x);
    float p[NP_DEV_PROBS_LEN];
    forest_predict_probs(rf, x, p);
    int mk = argmax_f(p, DEV_C);
    int ret = mk;
    if (p[mk] < DEV_CONF_THRESHOLD) ret = NP_DEV_UNKNOWN;
    if (probs_out) {
        for (int c = 0; c < DEV_C; ++c) probs_out[c] = p[c];
    }
    return ret;
}

extern "C" {

np_ml_engine_t *np_ml_new(uint32_t seed) {
    try {
        np_ml_engine* e = new np_ml_engine();
        uint64_t s = seed ? (uint64_t)seed : 0x1234567ULL;
        e->seed = s;

        std::vector<float> flow_x, dev_x;
        std::vector<int> flow_y, dev_y;
        std::vector<float> flow_xt, dev_xt;
        std::vector<int> flow_yt, dev_yt;

        const int flow_train_n = 8000;
        const int flow_test_n = 1500;
        const int dev_train_n = 8000;
        const int dev_test_n = 1500;

        generate_flow_dataset((uint32_t)(s ^ 0xa5a5a5a5ULL), flow_train_n, 14, flow_x, flow_y);
        generate_flow_dataset((uint32_t)(s ^ 0x3c3c3c3cULL), flow_test_n, 14, flow_xt, flow_yt);

        ForestParams fp;
        fp.n_trees = 56;
        fp.max_depth = 11;
        fp.min_leaf = 2;
        fp.feat_per_split = 7;
        fp.bins = 24;
        int hw = (int)std::thread::hardware_concurrency();
        if (hw <= 0) hw = 4;
        e->flow_forest = train_forest(flow_x, flow_y, flow_train_n, FLOW_D, FLOW_C,
                                      fp, s ^ 0x11111111ULL, hw);
        {
            int correct = 0;
            float probs[NP_FLOW_PROBS_LEN];
            for (int i = 0; i < flow_test_n; ++i) {
                const float* xp = flow_xt.data() + (size_t)i * FLOW_D;
                forest_predict_probs(e->flow_forest, xp, probs);
                int pred = argmax_f(probs, FLOW_C);
                if (pred == flow_yt[(size_t)i]) correct++;
            }
            e->flow_train_acc = (float)correct / (float)flow_test_n;
        }

        generate_device_dataset((uint32_t)(s ^ 0x5a5a5a5aULL), dev_train_n, dev_x, dev_y);
        generate_device_dataset((uint32_t)(s ^ 0x6b6b6b6bULL), dev_test_n, dev_xt, dev_yt);
        ForestParams dp;
        dp.n_trees = 112;
        dp.max_depth = 12;
        dp.min_leaf = 2;
        dp.feat_per_split = 9;
        dp.bins = 24;
        e->device_forest = train_forest(dev_x, dev_y, dev_train_n, DEV_D, DEV_C,
                                        dp, s ^ 0x22222222ULL, hw);
        {
            int correct = 0;
            for (int i = 0; i < dev_test_n; ++i) {
                const float* xp = dev_xt.data() + (size_t)i * DEV_D;
                float probs[NP_DEV_PROBS_LEN];
                forest_predict_probs(e->device_forest, xp, probs);
                int pred = argmax_f(probs, DEV_C);
                if (probs[pred] < DEV_CONF_THRESHOLD) pred = NP_DEV_UNKNOWN;
                if (pred == dev_yt[(size_t)i]) correct++;
            }
            e->device_train_acc = (float)correct / (float)dev_test_n;
        }

        e->online_w.assign((size_t)FLOW_C * (size_t)FLOW_D, 0.0f);
        e->online_b.assign((size_t)FLOW_C, 0.0f);
        return e;
    } catch (...) {
        return nullptr;
    }
}

void np_ml_free(np_ml_engine_t *e) {
    delete e;
}

int np_ml_classify_flow(np_ml_engine_t *e, const np_flow_features_t *f, float *probs) {
    if (!e || !f) {
        if (probs) {
            for (int c = 0; c < FLOW_C; ++c) probs[c] = 0.0f;
        }
        return NP_FLOW_UNKNOWN;
    }
    /* clock_gettime is unexpectedly expensive on some virtualized/Linux setups;
     * sample every 64th call so stats stay accurate without crushing hot-path
     * throughput. */
    uint64_t call_idx = e->flow_infer_count;
    bool sample = ((call_idx & 63u) == 0u);
    uint64_t t0 = sample ? now_ns() : 0;
    float x[FLOW_D];
    flow_features(*f, x);
    float p[NP_FLOW_PROBS_LEN];
    forest_predict_probs(e->flow_forest, x, p);
    fuse_online(e, x, p);
    int lab = argmax_f(p, FLOW_C);
    if (probs) {
        for (int c = 0; c < FLOW_C; ++c) probs[c] = p[c];
    }
    if (sample) {
        uint64_t dt = now_ns() - t0;
        if (dt > 0) e->flow_last_ns = dt;
    }
    e->flow_infer_ns += e->flow_last_ns;
    e->flow_infer_count = call_idx + 1;
    return lab;
}

void np_ml_observe_flow(np_ml_engine_t *e, const np_flow_features_t *f, int label, float weight) {
    if (!e || !f) return;
    if (label < 0 || label >= FLOW_C) return;
    if (!(weight > 0.0f)) return;
    if (weight > 1.0f) weight = 1.0f;
    float x[FLOW_D];
    flow_features(*f, x);
    float p[NP_FLOW_PROBS_LEN];
    online_softmax(e, x, p);
    const float lr = 0.12f;
    const float l2 = 1e-4f;
    const int C = FLOW_C;
    const int D = FLOW_D;
    for (int c = 0; c < C; ++c) {
        float g = (p[c] - (c == label ? 1.0f : 0.0f)) * weight;
        float* w = e->online_w.data() + (size_t)c * (size_t)D;
        for (int d = 0; d < D; ++d) {
            float nw = w[d] - lr * (g * x[d] + l2 * w[d]);
            if (!finite_f(nw)) nw = 0.0f;
            w[d] = nw;
        }
        float nb = e->online_b[(size_t)c] - lr * g;
        if (!finite_f(nb)) nb = 0.0f;
        e->online_b[(size_t)c] = nb;
    }
    e->online_updates++;
}

int np_ml_weak_flow_label(const np_flow_features_t *f, float *conf) {
    return weak_label_impl(f, conf);
}

int np_ml_classify_flows_batch(np_ml_engine_t *e, const np_flow_features_t *f, int n,
                               int *out_labels, float *out_probs) {
    if (n < 0) return -1;
    if (n == 0) return 0;
    if (!e || !f || !out_labels) return -1;
    uint64_t bcall = e->flow_batch_calls;
    bool sample = ((bcall & 63u) == 0u);
    uint64_t t0 = sample ? now_ns() : 0;
    const int C = FLOW_C;
    const int D = FLOW_D;
    int i = 0;
    if (avx2_supported()) {
    while (i + 16 <= n) {
        alignas(32) float xb[16 * FLOW_D];
        float p[16 * NP_FLOW_PROBS_LEN];
        for (int lane = 0; lane < 16; ++lane)
            flow_features(f[i + lane], xb + (size_t)lane * (size_t)D);
        forest_predict_batch16(e->flow_forest, xb, p);
        for (int lane = 0; lane < 16; ++lane) {
            float* pl = p + (size_t)lane * (size_t)C;
            fuse_online(e, xb + (size_t)lane * (size_t)D, pl);
            int lab = argmax_f(pl, C);
            out_labels[i + lane] = lab;
            if (out_probs) {
                std::memcpy(out_probs + (size_t)(i + lane) * (size_t)C, pl,
                            (size_t)C * sizeof(float));
            }
        }
        i += 16;
    }
    }
    while (i < n) {
        int rem = n - i;
        int cnt = rem < 8 ? rem : 8;
        alignas(32) float xb[8 * FLOW_D];
        float p[8 * NP_FLOW_PROBS_LEN];
        for (int lane = 0; lane < 8; ++lane) {
            if (lane < cnt) flow_features(f[i + lane], xb + (size_t)lane * (size_t)D);
            else std::memset(xb + (size_t)lane * (size_t)D, 0, (size_t)D * sizeof(float));
        }
        if (avx2_supported()) {
            forest_predict_batch8(e->flow_forest, xb, p);
        } else {
            for (int lane = 0; lane < 8; ++lane) {
                forest_predict_probs(e->flow_forest, xb + (size_t)lane * (size_t)D,
                                     p + (size_t)lane * (size_t)C);
            }
        }
        for (int lane = 0; lane < cnt; ++lane) {
            float* pl = p + (size_t)lane * (size_t)C;
            fuse_online(e, xb + (size_t)lane * (size_t)D, pl);
            int lab = argmax_f(pl, C);
            out_labels[i + lane] = lab;
            if (out_probs) {
                std::memcpy(out_probs + (size_t)(i + lane) * (size_t)C, pl,
                            (size_t)C * sizeof(float));
            }
        }
        i += cnt;
    }
    if (sample) {
        uint64_t dt = now_ns() - t0;
        if (dt > 0) e->flow_batch_last_ns = dt / (uint64_t)n;
    }
    e->flow_infer_ns += e->flow_batch_last_ns * (uint64_t)n;
    e->flow_infer_count += (uint64_t)n;
    e->flow_batch_calls = bcall + 1;
    return 0;
}

int np_ml_classify_device(np_ml_engine_t *e, const np_device_obs_t *obs, float *probs) {
    if (!e || !obs) {
        if (probs) {
            for (int c = 0; c < DEV_C; ++c) probs[c] = 0.0f;
        }
        return NP_DEV_UNKNOWN;
    }
    uint64_t call_idx = e->device_infer_count;
    bool sample = ((call_idx & 63u) == 0u);
    uint64_t t0 = sample ? now_ns() : 0;
    float p[NP_DEV_PROBS_LEN];
    int ret = device_predict_raw(e->device_forest, *obs, p);
    if (probs) {
        for (int c = 0; c < DEV_C; ++c) probs[c] = p[c];
    }
    if (sample) {
        uint64_t dt = now_ns() - t0;
        if (dt > 0) e->device_last_ns = dt;
    }
    e->device_infer_ns += e->device_last_ns;
    e->device_infer_count = call_idx + 1;
    return ret;
}

np_anomaly_t *np_anomaly_new(int dims, uint32_t seed) {
    if (dims < 1 || dims > 32) return nullptr;
    try {
        np_anomaly* a = new np_anomaly(dims, seed);
        a->det.c_psi = c_n(HST_PSI);
        if (!(a->det.c_psi > 0.1f)) a->det.c_psi = 7.5f;
        g_anomaly_detectors.fetch_add(1, std::memory_order_relaxed);
        return a;
    } catch (...) {
        return nullptr;
    }
}

void np_anomaly_free(np_anomaly_t *a) {
    if (!a) return;
    g_anomaly_detectors.fetch_sub(1, std::memory_order_relaxed);
    delete a;
}

float np_anomaly_score_only(const np_anomaly_t *a, const float *x) {
    if (!a || !x) return 0.0f;
    const AnomalyDetector& d = a->det;
    float s = anomaly_score_raw(&d, x);
    if (d.count < 20) {
        if (s > 0.45f) s = 0.45f;
    }
    if (!finite_f(s)) s = 0.0f;
    return clampf(s, 0.0f, 1.0f);
}

float np_anomaly_update(np_anomaly_t *a, const float *x) {
    if (!a || !x) return 0.0f;
    AnomalyDetector* d = &a->det;
    /* Score both components in a single HST traversal, recording the path so
     * masses can be updated after scoring without walking the trees twice. */
    float e = ewma_component(d, x);
    int32_t path[HST_TREES * (HST_DEPTH + 1)];
    float ps = hst_path_sum(d, x, d->hst_built ? path : nullptr);
    float h = hst_component_from_path_sum(d, ps);
    float s = clampf(0.85f * e + 0.15f * h, 0.0f, 1.0f);
    if (d->count < 20) {
        if (s > 0.45f) s = 0.45f;
    }
    if (!finite_f(s)) s = 0.0f;
    s = clampf(s, 0.0f, 1.0f);

    /* Update detector state after scoring. */
    anomaly_update_stats(d, x, s);
    if (!d->hst_built) {
        if (d->ref_count < HST_PSI) {
            for (int i = 0; i < d->dims; ++i)
                d->ref_buf[(size_t)d->ref_count * (size_t)d->dims + (size_t)i] = finite_or(x[i], 0.0f);
            d->ref_count++;
            if (d->ref_count == HST_PSI) hst_build(d);
        }
    } else {
        float lr = 0.01f;
        if (s > 0.55f) lr *= 0.10f; /* slow adaptation while anomalous */
        hst_update_path_nodes(d, path, lr);
    }
    g_anomaly_updates.fetch_add(1, std::memory_order_relaxed);
    return s;
}

const char *np_ml_flow_class_name(int cls) {
    static const char* names[NP_FLOW_CLASS_COUNT] = {
        "unknown", "web (https)", "web (http)", "dns", "ssh", "remote access",
        "file transfer", "streaming", "voip", "gaming", "chat", "p2p",
        "scanning", "iot", "email"
    };
    if (cls < 0 || cls >= NP_FLOW_CLASS_COUNT) return "unknown";
    return names[cls];
}

const char *np_ml_device_class_name(int cls) {
    static const char* names[NP_DEV_CLASS_COUNT] = {
        "unknown", "router", "phone", "laptop/pc", "tv/media", "iot", "camera",
        "printer", "nas/server", "game console", "wearable"
    };
    if (cls < 0 || cls >= NP_DEV_CLASS_COUNT) return "unknown";
    return names[cls];
}

const char *np_ml_version(void) {
    return "np-ml 1.0";
}

void np_ml_stats(np_ml_engine_t *e, np_ml_stats_t *out) {
    if (!out) return;
    std::memset(out, 0, sizeof(*out));
    if (!e) return;
    out->flow_infer_ns = e->flow_infer_ns;
    out->flow_infer_count = e->flow_infer_count;
    out->device_infer_ns = e->device_infer_ns;
    out->device_infer_count = e->device_infer_count;
    out->anomaly_updates = g_anomaly_updates.load(std::memory_order_relaxed);
    out->flow_online_updates = e->online_updates;
    out->forest_nodes = (uint64_t)e->flow_forest.nodes.size() + (uint64_t)e->device_forest.nodes.size();
    out->flow_trees = e->flow_forest.n_trees;
    out->device_trees = e->device_forest.n_trees;
    out->flow_train_acc = e->flow_train_acc;
    out->device_train_acc = e->device_train_acc;
    out->simd_enabled = avx2_supported() ? 1 : 0;
    out->anomaly_detectors = g_anomaly_detectors.load(std::memory_order_relaxed);
}

/* --------------------------------- self test ------------------------------- */

int np_ml_self_test(np_ml_bench_t *out) {
    np_ml_bench_t bench;
    std::memset(&bench, 0, sizeof(bench));
    int failures = 0;

    uint64_t t_engine0 = now_ns();
    np_ml_engine_t* e = np_ml_new(42);
    uint64_t t_engine1 = now_ns();
    (void)t_engine0;
    (void)t_engine1;
    if (!e) return 1;

    /* Held-out accuracy verification via generators with the same seeds. */
    {
        std::vector<float> xt;
        std::vector<int> yt;
        generate_flow_dataset((uint32_t)(42ULL ^ 0x3c3c3c3cULL), 1500, 14, xt, yt);
        int correct = 0;
        for (int i = 0; i < 1500; ++i) {
            const float* xp = xt.data() + (size_t)i * FLOW_D;
            float p[NP_FLOW_PROBS_LEN];
            forest_predict_probs(e->flow_forest, xp, p);
            if (argmax_f(p, FLOW_C) == yt[(size_t)i]) correct++;
        }
        bench.flow_train_acc = (float)correct / 1500.0f;
        if (bench.flow_train_acc < 0.85f) failures++;

        std::vector<float> xd;
        std::vector<int> yd;
        generate_device_dataset((uint32_t)(42ULL ^ 0x6b6b6b6bULL), 1500, xd, yd);
        int dcorrect = 0;
        for (int i = 0; i < 1500; ++i) {
            const float* xp = xd.data() + (size_t)i * DEV_D;
            float p[NP_DEV_PROBS_LEN];
            forest_predict_probs(e->device_forest, xp, p);
            int pred = argmax_f(p, DEV_C);
            if (p[pred] < DEV_CONF_THRESHOLD) pred = NP_DEV_UNKNOWN;
            if (pred == yd[(size_t)i]) dcorrect++;
        }
        bench.device_train_acc = (float)dcorrect / 1500.0f;
        if (bench.device_train_acc < 0.85f) failures++;
    }

    /* SIMD vs scalar batch equivalence on 200 samples. */
    int batch_ok = 1;
    {
        std::vector<float> xt;
        std::vector<int> yt;
        generate_flow_dataset(999u, 200, 14, xt, yt);
        std::vector<np_flow_features_t> flows(200);
        Rng rng(0xabcdu);
        for (int i = 0; i < 200; ++i) {
            flows[(size_t)i] = gen_flow_sample(1 + (i % 14), rng);
        }
        std::vector<int> scalar_lab(200, 0), batch_lab(200, 0);
        std::vector<float> scalar_p(200 * FLOW_C, 0.0f), batch_p(200 * FLOW_C, 0.0f);
        for (int i = 0; i < 200; ++i) {
            scalar_lab[(size_t)i] = np_ml_classify_flow(e, &flows[(size_t)i],
                                                        scalar_p.data() + (size_t)i * FLOW_C);
        }
        if (np_ml_classify_flows_batch(e, flows.data(), 200, batch_lab.data(), batch_p.data()) != 0)
            batch_ok = 0;
        for (int i = 0; i < 200 && batch_ok; ++i) {
            if (scalar_lab[(size_t)i] != batch_lab[(size_t)i]) batch_ok = 0;
            for (int c = 0; c < FLOW_C; ++c) {
                float a = scalar_p[(size_t)i * FLOW_C + (size_t)c];
                float b = batch_p[(size_t)i * FLOW_C + (size_t)c];
                if (!finite_f(a) || !finite_f(b) || std::fabs(a - b) > 1e-4f) batch_ok = 0;
            }
        }
    }
    bench.flow_batch_matches_scalar = batch_ok;
    if (!batch_ok) failures++;

    /* Streaming anomaly detector checks. */
    {
        np_anomaly_t* a = np_anomaly_new(8, 42);
        if (!a) {
            failures++;
        } else {
            float base[8] = {0.20f, 0.15f, 0.30f, 0.25f, 0.05f, 0.10f, 0.40f, 0.20f};
            Rng arng(12345u);
            auto normal_vec = [&](float* x) {
                for (int d = 0; d < 8; ++d) {
                    float v = base[d] * (1.0f + 0.10f * arng.normal()) + 0.003f * arng.normal();
                    if (v < 0.0f) v = 0.0f;
                    x[d] = v;
                }
            };
            auto attack_vec = [&](float* x) {
                normal_vec(x);
                x[0] = 3.5f + 0.5f * arng.uniform(-1.0f, 1.0f);
                x[1] = 1.1f + 0.15f * arng.uniform(-1.0f, 1.0f);
                x[2] = 1.3f + 0.15f * arng.uniform(-1.0f, 1.0f);
                x[3] = 1.25f + 0.10f * arng.uniform(-1.0f, 1.0f);
                x[4] = 0.35f + 0.05f * arng.normal();
                x[7] = 1.0f + 0.1f * arng.uniform(-1.0f, 1.0f);
            };
            float x[8];
            for (int i = 0; i < 160; ++i) {
                normal_vec(x);
                float s = np_anomaly_update(a, x);
                if (!finite_f(s)) failures++;
            }
            double normal_sum = 0.0;
            for (int i = 0; i < 100; ++i) {
                normal_vec(x);
                float s = np_anomaly_update(a, x);
                if (!finite_f(s)) failures++;
                normal_sum += s;
            }
            double attack_sum = 0.0;
            for (int i = 0; i < 80; ++i) {
                attack_vec(x);
                float s = np_anomaly_update(a, x);
                if (!finite_f(s)) failures++;
                attack_sum += s;
            }
            float nm = (float)(normal_sum / 100.0);
            float am = (float)(attack_sum / 80.0);
            bench.anomaly_normal_score = nm;
            bench.anomaly_attack_score = am;
            if (!(nm < 0.5f) || !(am > 0.75f) || !(am > nm + 0.25f)) failures++;
            np_anomaly_free(a);
        }
    }

    /* Determinism: two engines with the same seed agree. */
    {
        np_ml_engine_t* e2 = np_ml_new(42);
        if (!e2) {
            failures++;
        } else {
            Rng rng(777u);
            int mismatch = 0;
            for (int i = 0; i < 100; ++i) {
                np_flow_features_t f = gen_flow_sample(1 + (i % 14), rng);
                float p1[NP_FLOW_PROBS_LEN], p2[NP_FLOW_PROBS_LEN];
                int l1 = np_ml_classify_flow(e, &f, p1);
                int l2 = np_ml_classify_flow(e2, &f, p2);
                if (l1 != l2) mismatch++;
                for (int c = 0; c < FLOW_C; ++c) {
                    if (std::fabs(p1[c] - p2[c]) > 1e-5f) { mismatch++; break; }
                }
                np_device_obs_t obs = gen_device_sample(1 + (i % 10), rng);
                float d1[NP_DEV_PROBS_LEN], d2[NP_DEV_PROBS_LEN];
                int dl1 = np_ml_classify_device(e, &obs, d1);
                int dl2 = np_ml_classify_device(e2, &obs, d2);
                if (dl1 != dl2) mismatch++;
                for (int c = 0; c < DEV_C; ++c) {
                    if (std::fabs(d1[c] - d2[c]) > 1e-5f) { mismatch++; break; }
                }
            }
            if (mismatch != 0) failures++;
            np_ml_free(e2);
        }
    }

    /* Throughput benchmarks. */
    {
        Rng rng(2468u);
        const int FLOW_N = 50000;
        std::vector<np_flow_features_t> flows((size_t)FLOW_N);
        for (int i = 0; i < FLOW_N; ++i) flows[(size_t)i] = gen_flow_sample(1 + (i % 14), rng);
        std::vector<int> labels((size_t)FLOW_N, 0);

        uint64_t t0 = now_ns();
        volatile int sink = 0;
        for (int i = 0; i < FLOW_N; ++i) {
            int l = np_ml_classify_flow(e, &flows[(size_t)i], nullptr);
            sink += l;
        }
        uint64_t t1 = now_ns();
        double scalar_sec = (double)(t1 - t0) / 1e9;
        if (scalar_sec < 1e-6) scalar_sec = 1e-6;
        bench.flow_ops_per_sec = (double)FLOW_N / scalar_sec;
        bench.flow_ns_per_op = (double)(t1 - t0) / (double)FLOW_N;

        uint64_t t2 = now_ns();
        if (np_ml_classify_flows_batch(e, flows.data(), FLOW_N, labels.data(), nullptr) != 0)
            failures++;
        uint64_t t3 = now_ns();
        double batch_sec = (double)(t3 - t2) / 1e9;
        if (batch_sec < 1e-6) batch_sec = 1e-6;
        const bool av2_enabled = avx2_supported();
        bench.batch_flow_ops_per_sec = (double)FLOW_N / batch_sec;
        bench.simd_enabled = av2_enabled ? 1 : 0;
        bench.simd_speedup = av2_enabled ? scalar_sec / batch_sec : 0.0;

        const int DEV_N = 20000;
        std::vector<np_device_obs_t> devs((size_t)DEV_N);
        for (int i = 0; i < DEV_N; ++i) devs[(size_t)i] = gen_device_sample(1 + (i % 10), rng);
        uint64_t t4 = now_ns();
        for (int i = 0; i < DEV_N; ++i) {
            int l = np_ml_classify_device(e, &devs[(size_t)i], nullptr);
            sink += l;
        }
        uint64_t t5 = now_ns();
        double dev_sec = (double)(t5 - t4) / 1e9;
        if (dev_sec < 1e-6) dev_sec = 1e-6;
        bench.device_ops_per_sec = (double)DEV_N / dev_sec;

        np_anomaly_t* an = np_anomaly_new(8, 99);
        if (!an) {
            failures++;
        } else {
            const int AN_N = 50000;
            float base[8] = {0.2f, 0.15f, 0.3f, 0.25f, 0.05f, 0.1f, 0.4f, 0.2f};
            std::vector<float> vecs((size_t)AN_N * 8);
            for (int i = 0; i < AN_N; ++i) {
                for (int d = 0; d < 8; ++d)
                    vecs[(size_t)i * 8 + (size_t)d] = base[d] * (1.0f + 0.1f * rng.uniform(-1.0f, 1.0f));
            }
            uint64_t t6 = now_ns();
            for (int i = 0; i < AN_N; ++i) {
                float s = np_anomaly_update(an, vecs.data() + (size_t)i * 8);
                if (!finite_f(s)) { failures++; break; }
            }
            uint64_t t7 = now_ns();
            double an_sec = (double)(t7 - t6) / 1e9;
            if (an_sec < 1e-6) an_sec = 1e-6;
            bench.anomaly_ops_per_sec = (double)AN_N / an_sec;

            uint64_t t8 = now_ns();
            for (int i = 0; i < AN_N; ++i) {
                float s = np_anomaly_score_only(an, vecs.data() + (size_t)i * 8);
                if (!finite_f(s)) { failures++; break; }
            }
            uint64_t t9 = now_ns();
            double so_sec = (double)(t9 - t8) / 1e9;
            if (so_sec < 1e-6) so_sec = 1e-6;
            bench.anomaly_score_ops_per_sec = (double)AN_N / so_sec;
            np_anomaly_free(an);
        }
        (void)sink;
    }

    np_ml_free(e);
    if (out) *out = bench;
    return failures ? 1 : 0;
}

} /* extern "C" */
