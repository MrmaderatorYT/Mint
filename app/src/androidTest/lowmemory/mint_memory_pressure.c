/*
 * Memory pressure source for the STATE-03 low-memory termination journey.
 *
 * Runs from `adb shell` on a disposable emulator only (run_low_memory_kill.py
 * refuses physical devices). It never touches Mint data. It grows anonymous,
 * incompressible memory in steps and keeps touching every page it holds, so
 * zram cannot absorb it and the kernel reports real memory stalls. lmkd then
 * chooses its own victims among the cached apps; the journey only observes
 * whether Mint is among them.
 *
 * Its own oom_score_adj is raised to 1000 first. lmkd ignores shell processes,
 * so if memory ever runs out completely the kernel OOM killer takes this helper
 * before any system process, and the run fails instead of the emulator.
 *
 * usage: mint_memory_pressure STEP_MIB MAX_MIB INTERVAL_MS
 * Prints one "held N MiB" line per step. Exits 0 on SIGTERM/SIGINT/SIGHUP.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define MAX_CHUNKS 1024

static volatile sig_atomic_t stop_requested;

static void on_stop(int signal_number) {
    (void)signal_number;
    stop_requested = 1;
}

static int parse_positive(const char *text, long limit, long *value) {
    char *end = NULL;
    errno = 0;
    long parsed = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed <= 0 || parsed > limit) return -1;
    *value = parsed;
    return 0;
}

static void raise_own_oom_score(void) {
    int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "cannot open oom_score_adj: %s\n", strerror(errno));
        return;
    }
    if (write(fd, "1000", 4) != 4) fprintf(stderr, "cannot raise oom_score_adj: %s\n", strerror(errno));
    close(fd);
}

static void sleep_ms(long milliseconds) {
    struct timespec delay = {milliseconds / 1000, (milliseconds % 1000) * 1000000L};
    while (!stop_requested && nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
}

int main(int argc, char **argv) {
    long step_mib, max_mib, interval_ms;
    if (argc != 4 || parse_positive(argv[1], 1024, &step_mib) != 0 ||
        parse_positive(argv[2], 1L << 20, &max_mib) != 0 ||
        parse_positive(argv[3], 60000, &interval_ms) != 0) {
        fprintf(stderr, "usage: %s STEP_MIB MAX_MIB INTERVAL_MS\n", argv[0]);
        return 2;
    }

    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_stop;
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGHUP, &action, NULL);
    raise_own_oom_score();
    setvbuf(stdout, NULL, _IOLBF, 0);

    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    const size_t chunk = (size_t)step_mib << 20;
    uint8_t *chunks[MAX_CHUNKS];
    size_t held = 0;
    uint64_t state = 0x9e3779b97f4a7c15ULL ^ (uint64_t)getpid();
    unsigned long pass = 0;

    while (!stop_requested) {
        if (held < MAX_CHUNKS && (long)((held + 1) * (size_t)step_mib) <= max_mib) {
            void *memory = mmap(NULL, chunk, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (memory == MAP_FAILED) {
                fprintf(stderr, "mmap failed after %zu MiB: %s\n", held * (size_t)step_mib, strerror(errno));
            } else {
                uint64_t *words = memory;
                for (size_t index = 0; index < chunk / sizeof *words && !stop_requested; ++index) {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    words[index] = state;
                }
                chunks[held++] = memory;
                printf("held %zu MiB\n", held * (size_t)step_mib);
            }
        }
        /* Rewrite one word per page so the held set stays resident. */
        ++pass;
        for (size_t index = 0; index < held && !stop_requested; ++index) {
            for (size_t offset = 0; offset < chunk && !stop_requested; offset += page) {
                chunks[index][offset] ^= (uint8_t)pass;
            }
        }
        sleep_ms(interval_ms);
    }
    printf("stopped holding %zu MiB\n", held * (size_t)step_mib);
    return 0;
}
