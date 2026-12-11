# AegisAI-QNX

**Real-Time Microkernel CAN-Bus Intrusion Detection System on QNX 8.0**

AegisAI-QNX is an embedded, deterministic security resource manager (`/dev/aegis`) built for Software-Defined Vehicles on **QNX Neutrino RTOS 8.0**. Running as a high-priority `SCHED_FIFO` (priority 60) server, it inspects incoming Controller Area Network (CAN) frames using a zero-dependency C++17 cosine-similarity vector engine to detect ECU spoofing and bus-flood DoS attacks in microseconds.

---

## Target & Toolchain Specifications

* **Operating System:** QNX SDP 8.0 (QNX Neutrino RTOS 8.0)
* **Target Hardware / Emulator:** QEMU x86_64 (`qemu-system-x86_64`, 2 vCPUs, 1 GB RAM)
* **Compiler Toolchain:** QNX C++ Cross-Compiler (`q++`, `-std=gnu++17 -O2 -D_QNX_SOURCE`)
* **Target Category:** Automotive & Mobility

---

## Architecture

1. **QNX Resource Manager (`src/aegis_resmgr.cpp`):** Exposes `/dev/aegis` using QNX's native `resmgr_attach` / `dispatch_block` framework at real-time priority `SCHED_FIFO` (60), providing zero-overhead `write()` frame ingestion and `read()` JSON telemetry.
2. **Embedded Vector Similarity Engine (`src/vector_engine.hpp`):** Encodes CAN arbitration ID, payload entropy, DLC, and inter-frame delta timing ($\Delta t$) into normalized 6-dimensional feature vectors and scores cosine distance against baseline ECU behavioral centroids in $O(1)$ stack memory.
3. **CAN Telemetry & Attack Simulator (`src/can_sim.cpp`):** Streams nominal traffic (`mode=0`), forged brake/steering ECU spoofing frames (`mode=1`), and high-frequency bus-flood DoS bursts (`mode=2`) to `/dev/aegis`.

---

## Live QNX 8.0 Benchmark Results (QEMU x86_64)

| Test Scenario | Command | Frames | Detection Status | Anomaly Score | End-to-End Latency |
| :--- | :--- | :---: | :--- | :---: | :---: |
| **Nominal Highway Traffic** | `./can_sim 0` | 20 | `NOMINAL` (0 false positives) | `0.009` | `130.65 µs` (`130,648 ns`) |
| **ECU Spoofing Attack** | `./can_sim 1` | 20 | `ECU_SPOOF_ATTACK` (20/20 caught) | `0.324` | `97.05 – 222.86 µs` |
| **CAN Bus Flood (DoS)** | `./can_sim 2` | 20 | `CAN_BUS_FLOOD` (20/20 caught) | `0.253` | `100.31 – 201.22 µs` |

---

## Build Instructions (Windows Host with QNX SDP 8.0)

```bat
call G:\QNX_Hackathon\qnx800\qnxsdp-env.bat
cd /d G:\QNX_Hackathon\project
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src\aegis_resmgr.cpp -o build\aegis_resmgr
q++ -Vgcc_ntox86_64 -std=gnu++17 -O2 -D_QNX_SOURCE -Isrc src\can_sim.cpp -o build\can_sim
```

---

## Run Instructions (Inside QNX 8.0 Target)

```sh
cd /tmp
chmod +x aegis_resmgr can_sim
./aegis_resmgr &
./can_sim 0   # Baseline nominal traffic
./can_sim 1   # ECU spoofing injection
./can_sim 2   # High-frequency CAN bus DoS flood
```

---

## License

Released under the [MIT License](LICENSE).