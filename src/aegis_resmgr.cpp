#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <unistd.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include "vector_engine.hpp"

static resmgr_connect_funcs_t connect_funcs;
static resmgr_io_funcs_t      io_funcs;
static iofunc_attr_t          attr;
static EdgeVectorEngine       g_engine;
static AegisVerdict           g_last_verdict{};
static uint64_t               g_frames_processed = 0;
static volatile sig_atomic_t  g_running = 1;
static slog2_buffer_t         g_slog_buf = nullptr;
static bool                   g_slog_ready = false;
static pthread_mutex_t        g_lock = PTHREAD_MUTEX_INITIALIZER;

static void handle_signal(int) {
    g_running = 0;
}

static uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static const char* safety_name(uint32_t state) {
    if (state == SAFETY_QUARANTINE) return "QUARANTINE";
    if (state == SAFETY_LIMP_HOME)  return "LIMP_HOME";
    return "NORMAL";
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

    pthread_mutex_lock(&g_lock);
    uint64_t t_end = now_ns();
    AegisVerdict v = g_engine.evaluate(frame, frame.timestamp_ns, t_end);
    g_last_verdict = v;
    g_frames_processed++;
    uint64_t frame_num = g_frames_processed;
    pthread_mutex_unlock(&g_lock);

    if (v.newly_quarantined) {
        if (g_slog_ready) {
            slog2f(g_slog_buf, 0, SLOG2_ERROR,
                   "[FAIL-SAFE][frame=%llu] QUARANTINE engaged on CAN_ID=0x%X (%s) | actuation=%llu ns",
                   (unsigned long long)frame_num,
                   frame.can_id,
                   v.label,
                   (unsigned long long)v.latency_ns);
        }
        std::printf("[FAIL-SAFE][frame=%llu] QUARANTINE engaged on CAN_ID=0x%X (%s) | actuation=%llu ns (%.2f us)\n",
                    (unsigned long long)frame_num,
                    frame.can_id,
                    v.label,
                    (unsigned long long)v.latency_ns,
                    v.latency_ns / 1000.0);
        std::fflush(stdout);
    } else if (v.threat_code != 0 && v.threat_code != 4) {
        if (g_slog_ready) {
            slog2f(g_slog_buf, 0, SLOG2_WARNING,
                   "[ALERT][frame=%llu] %s | score=%.3f | e2e_latency=%llu ns",
                   (unsigned long long)frame_num,
                   v.label,
                   v.anomaly_score,
                   (unsigned long long)v.latency_ns);
        }
        std::printf("[ALERT][frame=%llu] %s | score=%.3f | e2e_latency=%llu ns (%.2f us)\n",
                    (unsigned long long)frame_num,
                    v.label,
                    v.anomaly_score,
                    (unsigned long long)v.latency_ns,
                    v.latency_ns / 1000.0);
        std::fflush(stdout);
    }

    _IO_SET_WRITE_NBYTES(ctp, sizeof(CanTelemetryFrame));
    return _RESMGR_NPARTS(0);
}

int io_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) return status;

    pthread_mutex_lock(&g_lock);
    AegisTelemetryStats st = g_engine.stats();
    AegisVerdict last = g_last_verdict;
    uint64_t frames = g_frames_processed;
    pthread_mutex_unlock(&g_lock);

    uint64_t min_ns = (st.total_frames > 0) ? st.min_latency_ns : 0;
    uint64_t avg_ns = (st.total_frames > 0) ? (st.sum_latency_ns / st.total_frames) : 0;
    const char* current_status = last.label[0] ? last.label : "NOMINAL";

    char buf[640];
    int len = std::snprintf(
        buf, sizeof(buf),
        "{\"frames\":%llu,\"status\":\"%s\",\"safety\":\"%s\",\"q_id\":%u,"
        "\"score\":%.3f,\"latency_ns\":%llu,\"act_ns\":%llu,"
        "\"min_ns\":%llu,\"avg_ns\":%llu,\"max_ns\":%llu,"
        "\"nominal\":%llu,\"spoof\":%llu,\"flood\":%llu,\"replay\":%llu,\"dropped\":%llu}\n",
        (unsigned long long)frames,
        current_status,
        safety_name(st.safety_state),
        st.quarantined_can_id,
        last.anomaly_score,
        (unsigned long long)last.latency_ns,
        (unsigned long long)st.actuation_latency_ns,
        (unsigned long long)min_ns,
        (unsigned long long)avg_ns,
        (unsigned long long)st.max_latency_ns,
        (unsigned long long)st.nominal_count,
        (unsigned long long)st.spoof_count,
        (unsigned long long)st.flood_count,
        (unsigned long long)st.replay_count,
        (unsigned long long)st.dropped_frames
    );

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
    struct sigaction sa{};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);

    slog2_buffer_set_config_t slog_cfg{};
    slog2_buffer_t slog_handles[1]{};
    slog_cfg.buffer_set_name = "aegis_resmgr";
    slog_cfg.num_buffers = 1;
    slog_cfg.verbosity_level = SLOG2_INFO;
    slog_cfg.buffer_config[0].buffer_name = "security";
    slog_cfg.buffer_config[0].num_pages = 8;
    if (slog2_register(&slog_cfg, slog_handles, 0) == 0) {
        g_slog_buf = slog_handles[0];
        g_slog_ready = true;
    }

    struct sched_param sp{};
    sp.sched_priority = 60;
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != 0) {
        std::perror("Warning: pthread_setschedparam");
    }

    dispatch_t *dpp = dispatch_create();
    if (!dpp) {
        std::perror("dispatch_create");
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
        std::perror("resmgr_attach(/dev/aegis)");
        return EXIT_FAILURE;
    }

    int priv_rc = procmgr_ability(
        0,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AID_FORK,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN,
        PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AID_PATHSPACE,
        PROCMGR_AID_EOL
    );

    if (g_slog_ready) {
        slog2f(g_slog_buf, 0, SLOG2_INFO,
               "AegisAI-QNX active at /dev/aegis (SCHED_FIFO prio 60, sandbox=%s, closed_loop=ENABLED)",
               priv_rc == EOK ? "HARDENED" : "DEFAULT");
    }

    std::printf("[AegisAI-QNX] Resource Manager active at /dev/aegis (SCHED_FIFO prio 60, sandbox=%s, closed_loop=ENABLED)\n",
                priv_rc == EOK ? "HARDENED" : "DEFAULT");
    std::fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (g_running) {
        dispatch_context_t *new_ctp = dispatch_block(ctp);
        if (new_ctp == nullptr) {
            if (errno == EINTR && !g_running) break;
            std::perror("dispatch_block");
            break;
        }
        ctp = new_ctp;
        dispatch_handler(ctp);
    }

    if (g_slog_ready) {
        slog2f(g_slog_buf, 0, SLOG2_INFO, "AegisAI-QNX shutting down cleanly");
    }
    resmgr_detach(dpp, id, _RESMGR_DETACH_ALL);
    dispatch_context_free(ctp);
    dispatch_destroy(dpp);
    return EXIT_SUCCESS;
}