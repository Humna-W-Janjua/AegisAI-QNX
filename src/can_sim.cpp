#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include "vector_engine.hpp"

static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static void stream_frames(int fd, int mode, int count, uint32_t base_id, bool cycle_healthy_ids) {
    for (int i = 0; i < count; ++i) {
        CanTelemetryFrame f{};
        f.can_id = cycle_healthy_ids ? (base_id + static_cast<uint32_t>(i % 3)) : base_id;
        f.injected_fault = static_cast<uint32_t>(mode);

        if (mode == 1) {
            f.speed_kmh = 195.0f;
            f.rpm = 0.0f;
            f.steering_deg = 38.0f;
            f.bus_freq_hz = 250.0f;
        } else if (mode == 2) {
            f.speed_kmh = 75.0f;
            f.rpm = 2800.0f;
            f.steering_deg = 2.0f;
            f.bus_freq_hz = 960.0f;
        } else if (mode == 3) {
            f.speed_kmh = 88.0f;
            f.rpm = 3120.0f;
            f.steering_deg = 1.8f;
            f.bus_freq_hz = 240.0f;
        } else {
            float jitter = (i % 2 == 0) ? 1.0f : -1.0f;
            f.speed_kmh = 87.0f + jitter;
            f.rpm = 3100.0f + (jitter * 5.0f);
            f.steering_deg = 1.8f;
            f.bus_freq_hz = 240.0f;
        }

        f.timestamp_ns = now_ns();
        if (write(fd, &f, sizeof(f)) != sizeof(f)) {
            std::perror("write(/dev/aegis)");
            break;
        }
        usleep(40000); // 40 ms interval (25 Hz)
    }
}

int main(int argc, char** argv) {
    // 0=normal, 1=spoof, 2=flood, 3=replay, 4=concurrent multi-ECU stress, 88=reset, 99=calibrate
    int mode = 0;
    if (argc > 1) mode = std::atoi(argv[1]);

    if (mode == 88) {
        int fd = open("/dev/aegis", O_RDWR);
        if (fd < 0) {
            std::perror("open(/dev/aegis)");
            return EXIT_FAILURE;
        }
        CanTelemetryFrame f{};
        f.injected_fault = 88;
        f.timestamp_ns = now_ns();
        write(fd, &f, sizeof(f));
        close(fd);
        std::printf("[CAN-Sim] Safety quarantine interlock reset to NORMAL.\n");
        return EXIT_SUCCESS;
    }

    if (mode == 4) {
        std::printf("[CAN-Sim] Launching CONCURRENT Multi-ECU Stress Test (Healthy 0x121..0x123 + Rogue 0x120)...\n");
        pid_t pid = fork();
        if (pid == 0) {
            // Child process: rogue attacker ECU on CAN ID 0x120
            usleep(120000); // Let healthy traffic start first
            int atk_fd = open("/dev/aegis", O_RDWR);
            if (atk_fd >= 0) {
                stream_frames(atk_fd, 1, 15, 0x120, false);
                close(atk_fd);
            }
            _exit(0);
        } else if (pid > 0) {
            // Parent process: legitimate powertrain ECUs on CAN IDs 0x121..0x123
            int norm_fd = open("/dev/aegis", O_RDWR);
            if (norm_fd >= 0) {
                stream_frames(norm_fd, 0, 25, 0x121, true);
                close(norm_fd);
            }
            waitpid(pid, nullptr, 0);
        } else {
            std::perror("fork");
            return EXIT_FAILURE;
        }
    } else {
        int fd = open("/dev/aegis", O_RDWR);
        if (fd < 0) {
            std::perror("open(/dev/aegis) - make sure aegis_resmgr is running");
            return EXIT_FAILURE;
        }

        const char* mode_name = "NOMINAL";
        if (mode == 1) mode_name = "ECU_SPOOF_ATTACK";
        else if (mode == 2) mode_name = "CAN_BUS_FLOOD";
        else if (mode == 3) mode_name = "REPLAY_INJECTION";
        else if (mode == 99) mode_name = "ONLINE_CALIBRATION";

        std::printf("[CAN-Sim] Streaming 20 frames in mode=%d (%s) to /dev/aegis...\n", mode, mode_name);
        if (mode == 1 || mode == 2 || mode == 3) {
            stream_frames(fd, mode, 20, 0x120, false);
        } else {
            stream_frames(fd, mode, 20, 0x121, true);
        }
        close(fd);
    }

    int fd = open("/dev/aegis", O_RDONLY);
    if (fd >= 0) {
        char status[640]{};
        ssize_t r = read(fd, status, sizeof(status) - 1);
        if (r > 0) std::printf("[CAN-Sim] /dev/aegis telemetry: %s", status);
        close(fd);
    }
    return EXIT_SUCCESS;
}