#pragma once
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>

enum SafetyState : uint32_t {
    SAFETY_NORMAL     = 0,
    SAFETY_LIMP_HOME  = 1,
    SAFETY_QUARANTINE = 2
};

struct CanTelemetryFrame {
    uint64_t timestamp_ns;
    uint32_t can_id;
    float speed_kmh;
    float rpm;
    float steering_deg;
    float bus_freq_hz;
    uint32_t injected_fault; // 0=normal, 1=spoof, 2=flood, 3=replay, 88=reset, 99=calibrate
};

struct AegisVerdict {
    uint64_t latency_ns;
    float anomaly_score;     // 0.0 (safe) -> 1.0 (critical anomaly)
    uint32_t threat_code;    // 0=NOMINAL, 1=SPOOF, 2=FLOOD, 3=REPLAY, 4=QUARANTINED
    uint32_t safety_state;   // SafetyState enum
    bool newly_quarantined;  // True on the exact frame that tripped fail-safe
    char label[32];
};

struct AegisTelemetryStats {
    uint64_t total_frames = 0;
    uint64_t nominal_count = 0;
    uint64_t spoof_count = 0;
    uint64_t flood_count = 0;
    uint64_t replay_count = 0;
    uint64_t dropped_frames = 0;
    uint64_t min_latency_ns = UINT64_MAX;
    uint64_t max_latency_ns = 0;
    uint64_t sum_latency_ns = 0;
    uint64_t actuation_latency_ns = 0;
    uint32_t safety_state = SAFETY_NORMAL;
    uint32_t quarantined_can_id = 0;
    AegisVerdict last_verdict{};
};

class EdgeVectorEngine {
public:
    static constexpr size_t DIM = 5;
    using Vec = std::array<float, DIM>;

    EdgeVectorEngine() {
        // 5D L2-normalized Physical-AI behavioral signatures:
        // [norm_speed, norm_rpm, norm_steer, norm_bus_freq, norm_kinematic_delta]
        normal_centroid_ = normalize({0.40f, 0.39f, 0.04f, 0.24f, 0.25f});
        spoof_centroid_  = normalize({0.89f, 0.00f, 0.84f, 0.25f, 0.85f});
        flood_centroid_  = normalize({0.34f, 0.35f, 0.04f, 0.96f, 0.50f});
        replay_centroid_ = normalize({0.40f, 0.39f, 0.04f, 0.24f, 0.00f});
    }

    AegisVerdict evaluate(const CanTelemetryFrame& f, uint64_t t_start_ns, uint64_t t_now_ns) {
        AegisVerdict out{};
        out.latency_ns = (t_now_ns >= t_start_ns) ? (t_now_ns - t_start_ns) : 0;

        // Mode 88: Operator reset of closed-loop fail-safe quarantine interlock
        if (f.injected_fault == 88) {
            reset_safety_interlock();
            out.threat_code = 0;
            out.safety_state = SAFETY_NORMAL;
            out.anomaly_score = 0.0f;
            std::strcpy(out.label, "SAFETY_RESET");
            record_stats(out);
            return out;
        }

        // Closed-loop hardware/software quarantine: drop frames from compromised ECU ID
        if (stats_.quarantined_can_id != 0 &&
            f.can_id == stats_.quarantined_can_id &&
            f.injected_fault != 99) {
            stats_.safety_state = SAFETY_QUARANTINE;
            out.threat_code = 4;
            out.safety_state = SAFETY_QUARANTINE;
            out.anomaly_score = 1.0f;
            std::strcpy(out.label, "ECU_QUARANTINED");
            record_stats(out);
            return out;
        }

        float ds = std::fabs(f.speed_kmh - prev_speed_);
        float dr = std::fabs(f.rpm - prev_rpm_);
        float dsteer = std::fabs(f.steering_deg - prev_steer_);

        float delta_var = 0.25f;
        if (has_prev_) {
            delta_var = std::min(1.0f, (ds / 10.0f) + (dr / 100.0f) + (dsteer / 5.0f));
            if (ds < 1e-3f && dr < 1e-2f && dsteer < 1e-3f) {
                stale_streak_++;
            } else {
                stale_streak_ = 0;
            }
        }

        Vec v = normalize({
            f.speed_kmh / 220.0f,
            f.rpm / 8000.0f,
            std::fabs(f.steering_deg) / 45.0f,
            f.bus_freq_hz / 1000.0f,
            delta_var
        });

        // Mode 99: Online EMA baseline calibration + interlock reset
        if (f.injected_fault == 99) {
            reset_safety_interlock();
            for (size_t i = 0; i < DIM; ++i) {
                normal_centroid_[i] = 0.85f * normal_centroid_[i] + 0.15f * v[i];
            }
            normal_centroid_ = normalize(normal_centroid_);
            prev_speed_ = f.speed_kmh;
            prev_rpm_ = f.rpm;
            prev_steer_ = f.steering_deg;
            has_prev_ = true;

            out.threat_code = 0;
            out.safety_state = SAFETY_NORMAL;
            out.anomaly_score = 0.0f;
            std::strcpy(out.label, "CALIBRATING");
            record_stats(out);
            return out;
        }

        float sim_normal = cosine(v, normal_centroid_);
        float sim_spoof  = cosine(v, spoof_centroid_);
        float sim_flood  = cosine(v, flood_centroid_);
        float sim_replay = cosine(v, replay_centroid_);

        out.anomaly_score = std::max(0.0f, 1.0f - sim_normal);

        if (sim_flood > 0.88f && sim_flood > sim_normal) {
            out.threat_code = 2;
            std::strcpy(out.label, "CAN_BUS_FLOOD");
        } else if (sim_spoof > 0.80f && sim_spoof > sim_normal) {
            out.threat_code = 1;
            std::strcpy(out.label, "ECU_SPOOF_ATTACK");
        } else if (stale_streak_ >= 2 && sim_replay > 0.95f) {
            out.threat_code = 3;
            out.anomaly_score = std::min(0.99f, 0.26f + 0.01f * static_cast<float>(stale_streak_));
            std::strcpy(out.label, "REPLAY_INJECTION");
        } else {
            out.threat_code = 0;
            std::strcpy(out.label, "NOMINAL");
        }

        if (out.threat_code != 0) {
            // Engage closed-loop fail-safe quarantine on the rogue ECU ID;
            // do NOT overwrite prev_* kinematic state with poisoned attack data.
            if (stats_.quarantined_can_id == 0) {
                stats_.quarantined_can_id = f.can_id;
                stats_.actuation_latency_ns = out.latency_ns;
                out.newly_quarantined = true;
            }
            stats_.safety_state = SAFETY_QUARANTINE;
            out.safety_state = SAFETY_QUARANTINE;
        } else {
            prev_speed_ = f.speed_kmh;
            prev_rpm_ = f.rpm;
            prev_steer_ = f.steering_deg;
            has_prev_ = true;

            // Healthy ECUs run in LIMP_HOME degraded mode while a rogue ECU is isolated
            stats_.safety_state = (stats_.quarantined_can_id != 0) ? SAFETY_LIMP_HOME : SAFETY_NORMAL;
            out.safety_state = stats_.safety_state;
        }

        record_stats(out);
        return out;
    }

    const AegisTelemetryStats& stats() const { return stats_; }

private:
    Vec normal_centroid_{};
    Vec spoof_centroid_{};
    Vec flood_centroid_{};
    Vec replay_centroid_{};
    AegisTelemetryStats stats_{};
    float prev_speed_ = 0.0f;
    float prev_rpm_ = 0.0f;
    float prev_steer_ = 0.0f;
    uint32_t stale_streak_ = 0;
    bool has_prev_ = false;

    void reset_safety_interlock() {
        stats_.safety_state = SAFETY_NORMAL;
        stats_.quarantined_can_id = 0;
        stats_.actuation_latency_ns = 0;
        stale_streak_ = 0;
        has_prev_ = false;
    }

    void record_stats(const AegisVerdict& v) {
        stats_.total_frames++;
        stats_.sum_latency_ns += v.latency_ns;
        if (v.latency_ns < stats_.min_latency_ns) stats_.min_latency_ns = v.latency_ns;
        if (v.latency_ns > stats_.max_latency_ns) stats_.max_latency_ns = v.latency_ns;

        if (v.threat_code == 1) stats_.spoof_count++;
        else if (v.threat_code == 2) stats_.flood_count++;
        else if (v.threat_code == 3) stats_.replay_count++;
        else if (v.threat_code == 4) stats_.dropped_frames++;
        else stats_.nominal_count++;

        stats_.last_verdict = v;
    }

    static Vec normalize(Vec v) {
        float norm = 0.0f;
        for (float x : v) norm += x * x;
        norm = std::sqrt(norm);
        if (norm > 1e-6f) {
            for (float& x : v) x /= norm;
        }
        return v;
    }

    static float cosine(const Vec& a, const Vec& b) {
        float dot = 0.0f;
        for (size_t i = 0; i < DIM; ++i) dot += a[i] * b[i];
        return dot;
    }
};