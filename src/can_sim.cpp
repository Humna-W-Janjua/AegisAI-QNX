#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "vector_engine.hpp"

static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

int main(int argc, char** argv) {
    // 0 = normal, 1 = ECU spoof, 2 = CAN flood, 3 = replay injection, 99 = online calibration
    int mode = 0;
    if (argc > 1) mode = atoi(argv[1]);

    int fd = open("/dev/aegis", O_RDWR);
    if (fd < 0) {
        perror("open(/dev/aegis) - make sure aegis_resmgr is running");
        return EXIT_FAILURE;
    }

    const char* mode_name = "NOMINAL";
    if (mode == 1) mode_name = "ECU_SPOOF_ATTACK";
    else if (mode == 2) mode_name = "CAN_BUS_FLOOD";
    else if (mode == 3) mode_name = "REPLAY_INJECTION";
    else if (mode == 99) mode_name = "ONLINE_CALIBRATION";

    printf("[CAN-Sim] Streaming 20 frames in mode=%d (%s) to /dev/aegis...\n", mode, mode_name);
    for (int i = 0; i < 20; ++i) {
        CanTelemetryFrame f{};
        f.can_id = 0x120 + (i % 4);
        f.injected_fault = static_cast<uint32_t>(mode);

        if (mode == 1) {
            // Spoofed telemetry: 195 km/h speed with 0 RPM and violent steering angle
            f.speed_kmh = 195.0f;
            f.rpm = 0.0f;
            f.steering_deg = 38.0f;
            f.bus_freq_hz = 250.0f;
        } else if (mode == 2) {
            // CAN bus DoS flood: 960 Hz abnormal bus rate
            f.speed_kmh = 75.0f;
            f.rpm = 2800.0f;
            f.steering_deg = 2.0f;
            f.bus_freq_hz = 960.0f;
        } else if (mode == 3) {
            // Replay injection: captured legitimate packet replayed verbatim with zero kinematic delta
            f.can_id = 0x120;
            f.speed_kmh = 88.0f;
            f.rpm = 3120.0f;
            f.steering_deg = 1.8f;
            f.bus_freq_hz = 240.0f;
        } else {
            // Normal highway cruise / online calibration baseline (natural micro-oscillation)
            float jitter = (i % 2 == 0) ? 1.0f : -1.0f;
            f.speed_kmh = 87.0f + jitter;
            f.rpm = 3100.0f + (jitter * 5.0f);
            f.steering_deg = 1.8f;
            f.bus_freq_hz = 240.0f;
        }

        f.timestamp_ns = now_ns();
        if (write(fd, &f, sizeof(f)) != sizeof(f)) {
            perror("write(/dev/aegis)");
            break;
        }
        usleep(50000); // 50 ms interval (20 Hz)
    }

    close(fd);

    // Read full JSON telemetry stats back from /dev/aegis via POSIX read()
    fd = open("/dev/aegis", O_RDONLY);
    if (fd >= 0) {
        char status[512]{};
        ssize_t r = read(fd, status, sizeof(status) - 1);
        if (r > 0) printf("[CAN-Sim] /dev/aegis telemetry: %s", status);
        close(fd);
    }
    return EXIT_SUCCESS;
}