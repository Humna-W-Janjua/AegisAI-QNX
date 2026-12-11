# AegisAI-QNX
**Deterministic Physical-AI Vehicle Security & Telemetry Engine for QNX SDP 8.0**

## Overview
AegisAI-QNX combines a real-time QNX 8.0 Resource Manager (`/dev/aegis`, pinned to `SCHED_FIFO` priority 60) with an embedded, zero-dependency C++17 Physical-AI Vector Similarity Engine to detect CAN-bus spoofing and DoS flood attacks in microseconds.

## Build Instructions (QNX SDP 8.0)
```bat
call <QNX_SDP_8.0_PATH>\qnxsdp-env.bat
q++ -Vgcc_ntox86_64 -std=gnu++17 -D_QNX_SOURCE -O2 src\aegis_resmgr.cpp -o build\aegis_resmgr
q++ -Vgcc_ntox86_64 -std=gnu++17 -D_QNX_SOURCE -O2 src\can_sim.cpp -o build\can_sim