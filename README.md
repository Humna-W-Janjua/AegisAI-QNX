# AegisAI-QNX: Deterministic Microkernel CAN IDS & ISO 26262 Fail-Safe Gateway

**BlackBerry QNX Global Hackathon 2026 — Automotive & Mobility**

AegisAI-QNX is an autonomous automotive CAN bus intrusion detection and closed-loop fail-safe gateway built natively for **QNX Neutrino RTOS 8.0**. It combines a sandbox-hardened, `SCHED_FIFO` real-time QNX Resource Manager (`/dev/aegis`) with a zero-allocation 5-dimensional Physical-AI cosine-similarity vector engine to detect ECU spoofing, bus flooding, and packet replay attacks—and automatically isolate compromised ECUs into hardware/software **QUARANTINE** in **77.02 microseconds**.

---

## System Architecture

```mermaid
flowchart LR
    subgraph ECUs["Simulated Multi-ECU CAN Bus (can_sim)"]
        H["Healthy ECUs<br/>0x121..0x123 (25 Hz)"]
        R["Rogue Attacker ECU<br/>0x120 (Spoof / Flood / Replay)"]
    end

    subgraph QNX["QNX Neutrino RTOS 8.0 Microkernel (x86_64)"]
        DEV["/dev/aegis Resource Manager<br/>SCHED_FIFO Prio 60 | pthread_mutex"]
        SBX["procmgr_ability Sandbox<br/>HARDENED (No Fork/Spawn/Pathspace)"]
        ENG["5D Physical-AI Vector Engine<br/>Zero-Alloc Cosine Similarity"]
        FSM["ISO 26262 Fail-Safe Gate<br/>QUARANTINE / LIMP_HOME"]
        SLOG["slog2 Shared-Memory Buffer<br/>slog2info -S -b aegis_resmgr"]
    end

    subgraph Clients["Operator & Telemetry Cockpits"]
        DASH["aegis_dash (QNX Terminal)<br/>5 Hz Live POSIX read()"]
        WEB["web_cockpit/index.html<br/>Digital Twin & SOC UI"]
    end

    H -->|"POSIX write()"| DEV
    R -->|"POSIX write()"| DEV
    SBX -.->|"Least Privilege"| DEV
    DEV --> ENG
    ENG --> FSM
    FSM -->|"SLOG2_ERROR / WARNING"| SLOG
    DEV -->|"POSIX read() JSON"| DASH
    SLOG -.->|"Audit & Replay Telemetry"| WEB
```

---

## Closed-Loop Fail-Safe Sequence (77.02 µs Actuation)

```mermaid
sequenceDiagram
    participant Healthy as Healthy ECUs (0x121..0x123)
    participant Rogue as Rogue ECU (0x120)
    participant Aegis as /dev/aegis (SCHED_FIFO 60)
    participant Slog as QNX slog2 Kernel Log

    Healthy->>Aegis: write(CanTelemetryFrame: 87 km/h, 3100 RPM)
    Aegis-->>Healthy: NOMINAL (score=0.002, safety=NORMAL)
    Rogue->>Aegis: write(Spoof Frame: 195 km/h, 0 RPM, 38 deg)
    Note over Aegis: 5D Cosine Match -> ECU_SPOOF_ATTACK (77.02 us)
    Aegis->>Slog: slog2f(SLOG2_ERROR, "QUARANTINE engaged on 0x120")
    Rogue->>Aegis: Subsequent frames from 0x120
    Aegis-->>Rogue: DROPPED (ECU_QUARANTINED, safety=QUARANTINE)
    Healthy->>Aegis: Ongoing powertrain telemetry
    Aegis-->>Healthy: Preserved in LIMP_HOME degraded mode
```

---

## Key QNX 8.0 Technologies & Features

* **Native QNX Resource Manager (`/dev/aegis`):** Exposes thread-safe binary telemetry ingestion (`write()`) and live JSON security/safety state (`read()`) directly in the QNX pathname space via `resmgr_attach()`.
* **Deterministic Real-Time Scheduling (`SCHED_FIFO` Priority 60):** Executes at elevated real-time priority (`60f` in `pidin`) with `CLOCK_MONOTONIC` nanosecond end-to-end latency profiling so safety-critical detection and actuation never yield to background tasks.
* **ISO 26262 Closed-Loop Fail-Safe Quarantine:** Upon detecting an attack, `/dev/aegis` immediately locks the compromised `can_id` into `QUARANTINE`, blocks all subsequent rogue frames before they poison vehicle kinematic state, and transitions authorized ECUs into `LIMP_HOME` degraded operation.
* **Least-Privilege Sandbox Hardening (`procmgr_ability`):** Drops `PROCMGR_AID_FORK`, `PROCMGR_AID_SPAWN`, and `PROCMGR_AID_PATHSPACE` root abilities immediately after `/dev/aegis` attaches (`sandbox=HARDENED`).
* **Kernel Shared-Memory Security Logging (`slog2`):** Streams `SLOG2_INFO` lifecycle events, `SLOG2_WARNING` intrusion alerts, and `SLOG2_ERROR` fail-safe quarantine triggers into QNX's shared-memory logger (`slog2info -S -b aegis_resmgr`).
* **5D Physical-AI Behavioral Vector Engine (`vector_engine.hpp`):** Evaluates L2-normalized 5-dimensional kinematic and bus-rate vectors (`[speed, rpm, steering_angle, bus_freq, kinematic_delta]`) against calibrated threat centroids with zero dynamic heap allocations on the hot path, plus online EMA baseline calibration (`mode=99`).
* **Dual Operator Cockpits (`aegis_dash` & `web_cockpit/index.html`):** Includes a live 5 Hz QNX terminal SOC cockpit (`aegis_dash`) polling `/dev/aegis` via POSIX `read()` and a zero-dependency dark-mode Automotive Digital Twin & SOC web dashboard (`web_cockpit/index.html`).

---

## `/dev/aegis` POSIX IPC Interface & Vector Formulation

* **Ingest (`write(fd, &frame, sizeof(CanTelemetryFrame))`):** Accepts a 32-byte packed binary struct (`timestamp_ns`, `can_id`, `speed_kmh`, `rpm`, `steering_deg`, `bus_freq_hz`, `injected_fault`).
* **Telemetry Poll (`read(fd, buf, sizeof(buf))`):** Returns real-time JSON state (`frames`, `status`, `safety`, `q_id`, `score`, `latency_ns`, `act_ns`, `min_ns`, `avg_ns`, `max_ns`, and 4-class counters).
* **5D L2-Normalized Feature Vector:**
  $$\mathbf{v} = \frac{\mathbf{x}}{\Vert{}\mathbf{x}\Vert{}_2}, \quad \mathbf{x} = \left[\frac{\text{speed}}{220},\ \frac{\text{rpm}}{8000},\ \frac{\vert{}\text{steer}\vert{}}{45},\ \frac{f_{\text{bus}}}{1000},\ \Delta_{\text{kinematic}}\right]$$
  Anomaly score is computed in $O(1)$ stack memory as $S = \max(0,\ 1 - \mathbf{v} \cdot \mathbf{c}_{\text{nominal}})$ alongside cosine similarity against calibrated `spoof`, `flood`, and `replay` centroids.

---

## Verified QNX 8.0 Benchmark Results

Measured end-to-end across `/dev/aegis` on **QNX Neutrino RTOS 8.0 (`x86_64`)**:

| Scenario / Metric | Sim Mode | Anomaly Score | Verified QNX 8.0 Result |
| :--- | :---: | :---: | :--- |
| **Online Baseline Calibration** | `99` | `0.000` | Adaptive EMA centroid lock, 0 false alerts |
| **Nominal Highway Cruise** | `0` | `0.002` | 100% nominal classification, 0 false alerts |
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

### 3. Open the Automotive Digital Twin & SOC Web Cockpit

Open `web_cockpit/index.html` in any modern browser to inspect the interactive CAN bus ECU isolation topology (`0x120`–`0x123`), latency chart, 5D feature vector telemetry, and `slog2` kernel audit stream.

---

## Repository Structure

```text
├── Makefile                 # QNX SDP 8.0 cross-compilation build rules
├── LICENSE                  # Open-source MIT License
├── README.md                # Architecture diagrams, IPC specs, benchmarks & run guide
├── build/                   # Output directory for QNX x86_64 binaries
├── src/
│   ├── vector_engine.hpp    # 5D Physical-AI vector engine + ISO 26262 quarantine state machine
│   ├── aegis_resmgr.cpp     # Hardened QNX Resource Manager (/dev/aegis) + slog2 + mutex
│   ├── can_sim.cpp          # Multi-ECU concurrent CAN bus traffic & attack generator
│   └── aegis_dash.cpp       # Live 5 Hz POSIX terminal SOC & Fail-Safe cockpit
└── web_cockpit/
    └── index.html           # Dark-mode Automotive Digital Twin & SOC web dashboard
```

---

## License

Released under the [MIT License](LICENSE).
