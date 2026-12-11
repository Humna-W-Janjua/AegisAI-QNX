# AegisAI-QNX: Deterministic Microkernel CAN Intrusion Detection & Edge Vector Engine

**BlackBerry QNX Global Hackathon 2026 — Automotive & Mobility**

AegisAI-QNX is a real-time automotive CAN bus intrusion detection system (IDS) built natively for **QNX Neutrino RTOS 8.0**. It combines a sandbox-hardened, `SCHED_FIFO` real-time QNX Resource Manager (`/dev/aegis`) with a zero-allocation 5-dimensional Physical-AI cosine-similarity vector engine to detect and classify ECU spoofing, bus flooding, and packet replay attacks in under **152 microseconds** on average.

---

## System Architecture

```text
+-----------------------+     POSIX write()      +----------------------------------------+
|  CAN Telemetry Source | ---------------------> |        /dev/aegis (QNX ResMgr)         |
|  (can_sim / ECU Bus)  |  CanTelemetryFrame     |  - SCHED_FIFO Priority 60 (60f)        |
+-----------------------+                        |  - procmgr_ability Sandbox (HARDENED)  |
                                                 |  - 5D Physical-AI Vector Engine (O(1)) |
+-----------------------+     POSIX read()       |  - CLOCK_MONOTONIC Latency Profiler    |
|   aegis_dash (5 Hz)   | <--------------------- +-------------------+--------------------+
|  Live SOC Cockpit UI  |  JSON Telemetry Stats                      |
+-----------------------+                                            | slog2f()
                                                                     v
                                                 +----------------------------------------+
                                                 |    QNX Shared-Memory Kernel Logger     |
                                                 |     (slog2info -S -b aegis_resmgr)     |
                                                 +----------------------------------------+
```

---

## Key QNX 8.0 Technologies & Features

* **Native QNX Resource Manager (`/dev/aegis`):** Exposes high-speed binary telemetry ingestion (`write()`) and live JSON security telemetry (`read()`) directly in the QNX pathname space via `resmgr_attach()`.
* **Deterministic Real-Time Scheduling (`SCHED_FIFO` Priority 60):** Runs at elevated real-time priority (`60f` in `pidin`) with `CLOCK_MONOTONIC` nanosecond end-to-end latency profiling so safety-critical threat detection never yields to non-critical background processes.
* **Least-Privilege Sandbox Hardening (`procmgr_ability`):** Drops `PROCMGR_AID_FORK`, `PROCMGR_AID_SPAWN`, and `PROCMGR_AID_PATHSPACE` root abilities immediately after `/dev/aegis` initializes (`sandbox=HARDENED`), preventing unauthorized process creation or namespace modification.
* **Kernel Shared-Memory Security Logging (`slog2`):** Streams `SLOG2_INFO` lifecycle events and `SLOG2_WARNING` intrusion alerts into QNX's high-speed shared-memory logger (`slog2info -S -b aegis_resmgr`).
* **5D Physical-AI Behavioral Vector Engine (`vector_engine.hpp`):** Evaluates L2-normalized 5-dimensional kinematic and bus-rate vectors (`[speed, rpm, steering_angle, bus_freq, kinematic_delta]`) against calibrated threat centroids with zero dynamic heap allocations on the hot path, plus online EMA baseline calibration (`mode=99`).
* **Live Terminal SOC Cockpit (`aegis_dash`):** Polls `/dev/aegis` via POSIX `read()` at 5 Hz to visualize real-time threat status, ASCII anomaly gauges, microsecond latency jitter (`Min / Avg / Max`), and 4-class attack counters.

---

## Verified QNX 8.0 Benchmark Results (120-Frame Live Run)

Measured end-to-end across `/dev/aegis` on **QNX Neutrino RTOS 8.0 (`x86_64`)**:

| Traffic Class / Metric | Sim Mode | Anomaly Score | Detection & Latency Result |
| :--- | :---: | :---: | :--- |
| **Online Baseline Calibration** | `99` | `0.000` | Adaptive EMA centroid lock, 0 false alerts |
| **Nominal Highway Cruise** | `0` | `0.000` | 100% nominal classification, 0 false alerts |
| **ECU Spoofing Attack** | `1` | `0.473` | Detected on 1st anomalous frame (`87.97 us` min) |
| **CAN Bus DoS Flood (960 Hz)** | `2` | `0.308` | Detected on 1st anomalous frame |
| **Replay Injection (Frozen Delta)** | `3` | `0.280 -> 0.450` | Detected after 2-frame zero-delta streak |
| **End-to-End Latency (120 Frames)** | All | — | **Min: `87.97 us` \| Avg: `151.82 us` \| Max: `460.53 us`** |

---

## Target, Toolchain & Build Instructions

* **OS & SDK:** QNX SDP 8.0 / QNX Neutrino RTOS 8.0
* **Target Architecture:** `x86_64` (verified on QEMU `x86_64`; portable to QNX 8.0 hardware targets)
* **Compiler & Build Tools:** QNX `q++ -Vgcc_ntox86_64` (`-std=gnu++17 -O2 -D_QNX_SOURCE`), GNU `make`

### 1. Cross-Compile on Host (Windows / Linux with QNX SDP 8.0)

Source your QNX SDP 8.0 environment (`qnxsdp-env.bat` on Windows or `source qnxsdp-env.sh` on Linux), then compile all three binaries using the root `Makefile` or direct `q++` commands:

```bash
# Build all targets using Make:
make all

# Or compile directly with q++:
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src/aegis_resmgr.cpp -o build/aegis_resmgr -lslog2
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src/can_sim.cpp -o build/can_sim
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src/aegis_dash.cpp -o build/aegis_dash
```

### 2. Deploy & Run on QNX 8.0 Target

Copy `aegis_resmgr`, `can_sim`, and `aegis_dash` to `/tmp` on your QNX 8.0 target and run:

```sh
chmod +x aegis_resmgr can_sim aegis_dash

# 1. Start the hardened real-time resource manager (/dev/aegis)
./aegis_resmgr &

# 2. Verify SCHED_FIFO priority (60f) and kernel slog2 buffer
pidin -p aegis_resmgr
slog2info -S -b aegis_resmgr

# 3. Run online calibration and all 4 CAN traffic/attack modes
./can_sim 99   # Online EMA baseline calibration
./can_sim 0    # Nominal driving
./can_sim 1    # ECU spoofing attack
./can_sim 2    # CAN bus DoS flood
./can_sim 3    # Replay injection attack

# 4. Launch the live 5 Hz SOC cockpit while streaming an attack
./can_sim 1 >/dev/null &
./aegis_dash 10
```

---

## Repository Structure

```text
├── Makefile                 # QNX SDP 8.0 cross-compilation build rules
├── LICENSE                  # Open-source MIT License
├── README.md                # Architecture, benchmarks, and build/run guide
└── src/
    ├── vector_engine.hpp    # 5D L2-normalized Physical-AI cosine anomaly engine
    ├── aegis_resmgr.cpp     # Hardened QNX Resource Manager (/dev/aegis) + slog2
    ├── can_sim.cpp          # Multi-mode automotive CAN bus traffic & attack generator
    └── aegis_dash.cpp       # Live 5 Hz POSIX terminal SOC telemetry cockpit
```

---

## License

Released under the [MIT License](LICENSE).