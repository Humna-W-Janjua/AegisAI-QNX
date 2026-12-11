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
    int mode = 0; // 0 = normal driving, 1 = ECU spoof attack, 2 = CAN flood attack
    if (argc > 1) mode = atoi(argv[1]);

    int fd = open("/dev/aegis", O_RDWR);
    if (fd < 0) {
        perror("open(/dev/aegis) - make sure aegis_resmgr is running");
        return EXIT_FAILURE;
    }

    printf("[CAN-Sim] Streaming 20 frames in mode=%d to /dev/aegis...\n", mode);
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
        } else {
            // Normal highway cruise
            f.speed_kmh = 85.0f + (i % 5);
            f.rpm = 2900.0f + (i * 15);
            f.steering_deg = 1.5f;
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

    // Read latest JSON verdict back from /dev/aegis via POSIX read()
    fd = open("/dev/aegis", O_RDONLY);
    if (fd >= 0) {
        char status[256]{};
        ssize_t r = read(fd, status, sizeof(status) - 1);
        if (r > 0) printf("[CAN-Sim] Latest /dev/aegis readout: %s", status);
        close(fd);
    }
    return EXIT_SUCCESS;
}