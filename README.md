# AegisAI-QNX: Deterministic Microkernel CAN IDS & ISO 26262 Fail-Safe Gateway

**BlackBerry QNX Global Hackathon 2026 — Automotive & Mobility**

AegisAI-QNX is an autonomous automotive CAN bus intrusion detection and closed-loop fail-safe gateway built natively for **QNX Neutrino RTOS 8.0**. It combines a sandbox-hardened, `SCHED_FIFO` real-time QNX Resource Manager (`/dev/aegis`) with a zero-allocation 5-dimensional Physical-AI cosine-similarity vector engine to detect ECU spoofing, bus flooding, and packet replay attacks—and automatically isolate compromised ECUs into hardware/software **QUARANTINE** in **77.02 microseconds**.

---

## System Architecture

```text
+-----------------------+     POSIX write()      +-----------------------------------------+
|  Multi-ECU CAN Bus    | ---------------------> |         /dev/aegis (QNX ResMgr)         |
|  - Healthy 0x121..123 |  CanTelemetryFrame     |  - SCHED_FIFO Priority 60 (60f)         |
|  - Rogue ECU 0x120    |  (Mutex-Protected)     |  - procmgr_ability Sandbox (HARDENED)   |
+-----------------------+                        |  - 5D Physical-AI Vector Engine (O(1))  |
                                                 |  - ISO 26262 Fail-Safe Quarantine Gate  |
+-----------------------+     POSIX read()       |  - CLOCK_MONOTONIC Latency Profiler     |
|   aegis_dash (5 Hz)   | <--------------------- +--------------------+--------------------+
|  Live SOC & Safety UI |  JSON Telemetry & Safety                    | slog2f()
+-----------------------+                                             v
                                                 +-----------------------------------------+
                                                 |     QNX Shared-Memory Kernel Logger     |
                                                 |      (slog2info -S -b aegis_resmgr)     |
                                                 +-----------------------------------------+
```

---

## Key QNX 8.0 Technologies & Features

* **Native QNX Resource Manager (`/dev/aegis`):** Exposes thread-safe binary telemetry ingestion (`write()`) and live JSON security/safety state (`read()`) directly in the QNX pathname space via `resmgr_attach()`.
* **Deterministic Real-Time Scheduling (`SCHED_FIFO` Priority 60):** Executes at elevated real-time priority (`60f` in `pidin`) with `CLOCK_MONOTONIC` nanosecond end-to-end latency profiling so safety-critical detection and actuation never yield to background tasks.
* **ISO 26262 Closed-Loop Fail-Safe Quarantine:** Upon detecting an attack, `/dev/aegis` immediately locks the compromised `can_id` into `QUARANTINE`, blocks all subsequent rogue frames before they poison vehicle kinematic state, and transitions authorized ECUs into `LIMP_HOME` degraded operation.
* **Least-Privilege Sandbox Hardening (`procmgr_ability`):** Drops `PROCMGR_AID_FORK`, `PROCMGR_AID_SPAWN`, and `PROCMGR_AID_PATHSPACE` root abilities immediately after `/dev/aegis` attaches (`sandbox=HARDENED`).
* **Kernel Shared-Memory Security Logging (`slog2`):** Streams `SLOG2_INFO` lifecycle events, `SLOG2_WARNING` intrusion alerts, and `SLOG2_ERROR` fail-safe quarantine triggers into QNX's shared-memory logger (`slog2info -S -b aegis_resmgr`).
* **5D Physical-AI Behavioral Vector Engine (`vector_engine.hpp`):** Evaluates L2-normalized 5-dimensional kinematic and bus-rate vectors (`[speed, rpm, steering_angle, bus_freq, kinematic_delta]`) against calibrated threat centroids with zero dynamic heap allocations on the hot path, plus online EMA baseline calibration (`mode=99`).
* **Live Terminal SOC & Safety Cockpit (`aegis_dash`):** Polls `/dev/aegis` via POSIX `read()` at 5 Hz to display threat status, anomaly score gauges, fail-safe quarantine interlock telemetry, microsecond latency jitter (`Min / Avg / Max`), and 4-class attack counters.

---

## Verified QNX 8.0 Benchmark Results

Measured end-to-end across `/dev/aegis` on **QNX Neutrino RTOS 8.0 (`x86_64`)**:

| Scenario / Metric | Sim Mode | Anomaly Score | Verified QNX 8.0 Result |
| :--- | :---: | :---: | :--- |
| **Online Baseline Calibration** | `99` | `0.000` | Adaptive EMA centroid lock, 0 false alerts |
| **Nominal Highway Cruise** | `0` | `0.000` | 100% nominal classification, 0 false alerts |
| **ECU Spoofing Attack** | `1` | `0.473` | Detected on 1st anomalous frame |
| **CAN Bus DoS Flood (960 Hz)** | `2` | `0.308` | Detected on 1st anomalous frame |
| **Replay Injection (Frozen Delta)** | `3` | `0.280 -> 0.450` | Detected after 2-frame zero-delta streak |
| **Concurrent Multi-ECU Contention** | `4` | `0.002` (healthy) | **Quarantined `0x120` in `77.02 us`**, 14/14 rogue frames blocked, 25/25 healthy frames preserved in `LIMP_HOME` |
| **End-to-End Microkernel Latency** | All | — | **Min: `77.02 us` \| Avg: `151.82–184.27 us` \| Max: `458.10 us`** |

---

## Target, Toolchain & Build Instructions

* **OS & SDK:** QNX SDP 8.0 / QNX Neutrino RTOS 8.0
* **Target Architecture:** `x86_64` (verified on QEMU `x86_64`; portable to QNX 8.0 hardware targets)
* **Compiler & Build Tools:** QNX `q++ -Vgcc_ntox86_64` (`-std=gnu++17 -O2 -D_QNX_SOURCE`), GNU `make`

### 1. Cross-Compile on Host (Windows / Linux with QNX SDP 8.0)

Source your QNX SDP 8.0 environment (`qnxsdp-env.bat` on Windows or `source qnxsdp-env.sh` on Linux), then compile all three binaries:

```bash
# Build all targets using Make:
make all

# Or compile directly with q++:
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src/aegis_resmgr.cpp -o build/aegis_resmgr -lslog2
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src/can_sim.cpp -o build/can_sim
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src/aegis_dash.cpp -o build/aegis_dash
```

### 2. Deploy & Run on QNX 8.0 Target

Copy `aegis_resmgr`, `can_sim`, and `aegis_dash` to `/tmp` on your QNX 8.0 target and execute:

```sh
chmod +x aegis_resmgr can_sim aegis_dash

# 1. Start the hardened real-time resource manager (/dev/aegis)
./aegis_resmgr &

# 2. Verify SCHED_FIFO priority (60f) and kernel slog2 buffer
pidin -p aegis_resmgr
slog2info -S -b aegis_resmgr

# 3. Run calibration, attack modes, and concurrent multi-ECU stress test
./can_sim 99   # Online EMA baseline calibration
./can_sim 0    # Nominal driving
./can_sim 1    # ECU spoofing attack
./can_sim 2    # CAN bus DoS flood
./can_sim 3    # Replay injection attack
./can_sim 4    # Concurrent multi-ECU attack + closed-loop fail-safe quarantine
./can_sim 88   # Reset fail-safe quarantine interlock to NORMAL

# 4. Launch the live 5 Hz SOC & Fail-Safe cockpit
./aegis_dash 10
```

---

## Repository Structure

```text
├── Makefile                 # QNX SDP 8.0 cross-compilation build rules
├── LICENSE                  # Open-source MIT License
├── README.md                # Architecture, benchmarks, and build/run guide
└── src/
    ├── vector_engine.hpp    # 5D Physical-AI vector engine + ISO 26262 quarantine state machine
    ├── aegis_resmgr.cpp     # Hardened QNX Resource Manager (/dev/aegis) + slog2 + mutex
    ├── can_sim.cpp          # Multi-ECU concurrent CAN bus traffic & attack generator
    └── aegis_dash.cpp       # Live 5 Hz POSIX terminal SOC & Fail-Safe cockpit
```

---

## License

Released under the [MIT License](LICENSE).