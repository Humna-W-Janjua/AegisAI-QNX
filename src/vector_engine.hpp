#pragma once
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>

struct CanTelemetryFrame {
    uint64_t timestamp_ns;
    uint32_t can_id;
    float speed_kmh;
    float rpm;
    float steering_deg;
    float bus_freq_hz;
    uint32_t injected_fault; // 0 = normal, 1 = spoof_spike, 2 = bus_flood
};

struct AegisVerdict {
    uint64_t latency_ns;
    float anomaly_score;     // 0.0 (safe) -> 1.0 (critical anomaly)
    uint32_t threat_code;    // 0 = SAFE, 1 = CAN_SPOOF, 2 = DOS_FLOOD
    char label[32];
};

class EdgeVectorEngine {
public:
    static constexpr size_t DIM = 4;
    using Vec = std::array<float, DIM>;

    EdgeVectorEngine() {
        // Pre-calibrated L2-normalized Physical-AI behavioral signatures
        // Features: [norm_speed, norm_rpm, norm_steer, norm_bus_freq]
        normal_centroid_ = normalize({0.55f, 0.50f, 0.15f, 0.30f});
        spoof_centroid_  = normalize({0.95f, 0.10f, 0.90f, 0.35f}); // High speed + zero RPM + sharp steer
        flood_centroid_  = normalize({0.40f, 0.40f, 0.10f, 0.98f}); // Abnormal CAN frame rate
    }

    AegisVerdict evaluate(const CanTelemetryFrame& f, uint64_t t_start_ns, uint64_t t_now_ns) const {
        Vec v = normalize({
            f.speed_kmh / 220.0f,
            f.rpm / 8000.0f,
            std::fabs(f.steering_deg) / 45.0f,
            f.bus_freq_hz / 1000.0f
        });

        float sim_normal = cosine(v, normal_centroid_);
        float sim_spoof  = cosine(v, spoof_centroid_);
        float sim_flood  = cosine(v, flood_centroid_);

        AegisVerdict out{};
        out.latency_ns = (t_now_ns >= t_start_ns) ? (t_now_ns - t_start_ns) : 0;
        out.anomaly_score = 1.0f - sim_normal;

        if (sim_flood > 0.92f && sim_flood > sim_normal) {
            out.threat_code = 2;
            std::strcpy(out.label, "CAN_BUS_FLOOD");
        } else if (sim_spoof > 0.88f && sim_spoof > sim_normal) {
            out.threat_code = 1;
            std::strcpy(out.label, "ECU_SPOOF_ATTACK");
        } else {
            out.threat_code = 0;
            std::strcpy(out.label, "NOMINAL");
        }
        return out;
    }

private:
    Vec normal_centroid_{};
    Vec spoof_centroid_{};
    Vec flood_centroid_{};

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