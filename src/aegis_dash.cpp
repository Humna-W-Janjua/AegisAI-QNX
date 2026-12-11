#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

static volatile sig_atomic_t g_running = 1;

static void on_signal(int) {
    g_running = 0;
}

static bool extract_u64(const char* json, const char* key, uint64_t* out) {
    const char* p = std::strstr(json, key);
    if (!p) return false;
    p += std::strlen(key);
    return std::sscanf(p, "%llu", reinterpret_cast<unsigned long long*>(out)) == 1;
}

static bool extract_u32(const char* json, const char* key, uint32_t* out) {
    const char* p = std::strstr(json, key);
    if (!p) return false;
    p += std::strlen(key);
    return std::sscanf(p, "%u", out) == 1;
}

static bool extract_f32(const char* json, const char* key, float* out) {
    const char* p = std::strstr(json, key);
    if (!p) return false;
    p += std::strlen(key);
    return std::sscanf(p, "%f", out) == 1;
}

static bool extract_str(const char* json, const char* key, char* out, size_t max_len) {
    const char* p = std::strstr(json, key);
    if (!p) return false;
    p += std::strlen(key);
    const char* end = std::strchr(p, '"');
    if (!end) return false;
    size_t len = static_cast<size_t>(end - p);
    if (len >= max_len) len = max_len - 1;
    std::memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

static void render_gauge(float score, char* bar, size_t width) {
    if (score < 0.0f) score = 0.0f;
    if (score > 1.0f) score = 1.0f;
    size_t filled = static_cast<size_t>(score * static_cast<float>(width) + 0.5f);
    for (size_t i = 0; i < width; ++i) {
        bar[i] = (i < filled) ? '#' : '-';
    }
    bar[width] = '\0';
}

int main(int argc, char** argv) {
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    int duration_sec = 0;
    if (argc > 1) duration_sec = std::atoi(argv[1]);

    std::time_t start_time = std::time(nullptr);

    while (g_running) {
        if (duration_sec > 0 && (std::time(nullptr) - start_time) >= duration_sec) {
            break;
        }

        int fd = open("/dev/aegis", O_RDONLY);
        if (fd < 0) {
            std::perror("open(/dev/aegis) - start aegis_resmgr first");
            return EXIT_FAILURE;
        }

        char json[640]{};
        ssize_t n = read(fd, json, sizeof(json) - 1);
        close(fd);

        if (n > 0) {
            uint64_t frames = 0, lat_ns = 0, act_ns = 0, min_ns = 0, avg_ns = 0, max_ns = 0;
            uint64_t nominal = 0, spoof = 0, flood = 0, replay = 0, dropped = 0;
            uint32_t q_id = 0;
            float score = 0.0f;
            char status[32] = "NOMINAL";
            char safety[32] = "NORMAL";

            extract_u64(json, "\"frames\":", &frames);
            extract_str(json, "\"status\":\"", status, sizeof(status));
            extract_str(json, "\"safety\":\"", safety, sizeof(safety));
            extract_u32(json, "\"q_id\":", &q_id);
            extract_f32(json, "\"score\":", &score);
            extract_u64(json, "\"latency_ns\":", &lat_ns);
            extract_u64(json, "\"act_ns\":", &act_ns);
            extract_u64(json, "\"min_ns\":", &min_ns);
            extract_u64(json, "\"avg_ns\":", &avg_ns);
            extract_u64(json, "\"max_ns\":", &max_ns);
            extract_u64(json, "\"nominal\":", &nominal);
            extract_u64(json, "\"spoof\":", &spoof);
            extract_u64(json, "\"flood\":", &flood);
            extract_u64(json, "\"replay\":", &replay);
            extract_u64(json, "\"dropped\":", &dropped);

            bool alert = (std::strcmp(status, "NOMINAL") != 0 &&
                          std::strcmp(status, "CALIBRATING") != 0 &&
                          std::strcmp(status, "SAFETY_RESET") != 0);
            const char* color = alert ? "\033[1;31m" : "\033[1;32m";
            const char* s_color = "\033[1;32m";
            if (std::strcmp(safety, "QUARANTINE") == 0) s_color = "\033[1;31m";
            else if (std::strcmp(safety, "LIMP_HOME") == 0) s_color = "\033[1;33m";
            const char* reset = "\033[0m";

            char gauge[33];
            render_gauge(score, gauge, 32);

            std::printf("\033[2J\033[H");
            std::printf("======================================================================\n");
            std::printf("  AEGIS-AI QNX 8.0  |  AUTONOMOUS CAN IDS & FAIL-SAFE GATEWAY COCKPIT \n");
            std::printf("  Device: /dev/aegis  |  Policy: SCHED_FIFO (60) | Sandbox: HARDENED  \n");
            std::printf("======================================================================\n\n");
            std::printf("  THREAT STATUS  : %s%-20s%s   Frames Inspected : %llu\n",
                        color, status, reset, (unsigned long long)frames);
            std::printf("  ANOMALY SCORE  : %s%.3f%s  [%s%s%s]\n\n",
                        color, score, reset, color, gauge, reset);
            std::printf("  --- ISO 26262 CLOSED-LOOP FAIL-SAFE INTERLOCK ---------------------\n");
            if (q_id != 0) {
                std::printf("  Safety State   : %s%-12s%s (Isolated ECU CAN_ID: 0x%X)\n",
                            s_color, safety, reset, q_id);
                std::printf("  Actuation Trip : %7.2f us  |  Rogue Frames Blocked: %llu\n\n",
                            act_ns / 1000.0, (unsigned long long)dropped);
            } else {
                std::printf("  Safety State   : %s%-12s%s (All ECUs Authorized)\n",
                            s_color, safety, reset);
                std::printf("  Actuation Trip :    0.00 us  |  Rogue Frames Blocked: %llu\n\n",
                            (unsigned long long)dropped);
            }
            std::printf("  --- DETERMINISTIC MICROKERNEL LATENCY (CLOCK_MONOTONIC) -----------\n");
            std::printf("  Last Frame     : %7.2f us  (%llu ns)\n",
                        lat_ns / 1000.0, (unsigned long long)lat_ns);
            std::printf("  Min / Avg / Max: %7.2f us  /  %7.2f us  /  %7.2f us\n\n",
                        min_ns / 1000.0, avg_ns / 1000.0, max_ns / 1000.0);
            std::printf("  --- 4-CLASS VECTOR CLASSIFICATION COUNTERS ------------------------\n");
            std::printf("  [OK] NOMINAL          : %-8llu   [!!] ECU_SPOOF_ATTACK : %-8llu\n",
                        (unsigned long long)nominal, (unsigned long long)spoof);
            std::printf("  [!!] CAN_BUS_FLOOD    : %-8llu   [!!] REPLAY_INJECTION : %-8llu\n\n",
                        (unsigned long long)flood, (unsigned long long)replay);
            std::printf("======================================================================\n");
            if (duration_sec > 0) {
                long rem = duration_sec - (std::time(nullptr) - start_time);
                std::printf("  Auto-exit in %lds (or press Ctrl+C)...\n", rem > 0 ? rem : 0);
            } else {
                std::printf("  Polling /dev/aegis at 5 Hz (press Ctrl+C to exit)...\n");
            }
            std::fflush(stdout);
        }

        usleep(200000);
    }

    std::printf("\n[AegisDash] Cockpit closed cleanly.\n");
    return EXIT_SUCCESS;
}