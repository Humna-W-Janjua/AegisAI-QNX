#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include "vector_engine.hpp"

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          attr;
static EdgeVectorEngine       g_engine;
static AegisVerdict           g_last_verdict{};
static uint64_t               g_frames_processed = 0;

static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

int io_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;

    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes < sizeof(CanTelemetryFrame)) return EINVAL;

    CanTelemetryFrame frame{};
    if (resmgr_msgget(ctp, &frame, sizeof(frame), sizeof(*msg)) == -1) {
        return errno;
    }

    uint64_t t_end = now_ns();
    g_last_verdict = g_engine.evaluate(frame, frame.timestamp_ns, t_end);
    g_frames_processed++;

    if (g_last_verdict.threat_code != 0) {
        printf("[ALERT][frame=%llu] %s | score=%.3f | e2e_latency=%llu ns (%.2f us)\n",
               (unsigned long long)g_frames_processed,
               g_last_verdict.label,
               g_last_verdict.anomaly_score,
               (unsigned long long)g_last_verdict.latency_ns,
               g_last_verdict.latency_ns / 1000.0);
        fflush(stdout);
    }

    _IO_SET_WRITE_NBYTES(ctp, sizeof(CanTelemetryFrame));
    return _RESMGR_NPARTS(0);
}

int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;

    char buf[256];
    int len = snprintf(buf, sizeof(buf),
                       "{\"frames\":%llu,\"status\":\"%s\",\"score\":%.3f,\"latency_ns\":%llu}\n",
                       (unsigned long long)g_frames_processed,
                       g_last_verdict.threat_code ? g_last_verdict.label : "NOMINAL",
                       g_last_verdict.anomaly_score,
                       (unsigned long long)g_last_verdict.latency_ns);

    if (ocb->offset >= len) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }

    size_t nbytes = _IO_READ_GET_NBYTES(msg);
    size_t avail = static_cast<size_t>(len - ocb->offset);
    if (nbytes > avail) nbytes = avail;

    MsgReply(ctp->rcvid, nbytes, buf + ocb->offset, nbytes);
    ocb->offset += nbytes;
    return _RESMGR_NOREPLY;
}

int main() {
    // Elevate thread to real-time SCHED_FIFO priority 60
    struct sched_param sp{};
    sp.sched_priority = 60;
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != 0) {
        perror("Warning: pthread_setschedparam");
    }

    dispatch_t *dpp = dispatch_create();
    if (!dpp) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    resmgr_attr_t resmgr_attr{};
    resmgr_attr.nparts_max = 1;
    resmgr_attr.msg_max_size = 2048;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.write = io_write;
    io_funcs.read  = io_read;

    iofunc_attr_init(&attr, S_IFNAM | 0666, 0, 0);

    int id = resmgr_attach(dpp, &resmgr_attr, "/dev/aegis", _FTYPE_ANY, 0,
                           &connect_funcs, &io_funcs, &attr);
    if (id == -1) {
        perror("resmgr_attach(/dev/aegis)");
        return EXIT_FAILURE;
    }

    printf("[AegisAI-QNX] Resource Manager active at /dev/aegis (SCHED_FIFO prio 60)\n");
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (true) {
        if ((ctp = dispatch_block(ctp)) == nullptr) {
            perror("dispatch_block");
            break;
        }
        dispatch_handler(ctp);
    }
    return EXIT_SUCCESS;
}