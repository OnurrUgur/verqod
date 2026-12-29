/* TEST-ONLY proof of a separate, unprivileged helper. Never ship or use on real apps.
 * No arbitrary paths or args. Requires a freshly allocated private test folder with a fixed marker.
 * The XCTest harness owns the dummy process and observes its exit; 'G' is only a test handoff,
 * NOT a production authenticated approval or robust process-identity check.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <signal.h>
#ifndef FAULT_STAGE
#define FAULT_STAGE 0
#endif
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

#ifdef SIGNED_BUNDLE_PILOT
#define INSTALLED "installed.fixture.app"
#define STAGED "staged.fixture.app"
#define EXEC_PATH "./installed.fixture.app/Contents/MacOS/FixtureHost"
#else
#define INSTALLED "installed.fixture"
#define STAGED "staged.fixture"
#define EXEC_PATH "./installed.fixture/FixtureHost"
#endif

static int owned_regular(int fd, int executable) {
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == getuid() && st.st_nlink == 1 && !(st.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) && (!executable || (st.st_mode & S_IXUSR));
}
static int fixture_dir(int root, const char *name, struct stat *identity) {
    int d = openat(root, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return 0;
    struct stat st;
    int ok = fstat(d, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == getuid() && !(st.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID));
    #ifdef SIGNED_BUNDLE_PILOT
    int contents = ok ? openat(d, "Contents", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    int macos = contents >= 0 ? openat(contents, "MacOS", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    int f = macos >= 0 ? openat(macos, "FixtureHost", O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (macos >= 0) close(macos);
    if (contents >= 0) close(contents);
#else
    int f = ok ? openat(d, "FixtureHost", O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
#endif
    ok = ok && f >= 0 && owned_regular(f, 1);
    if (ok && identity) *identity = st;
    if (f >= 0) close(f);
    close(d);
    return ok;
}
static int same_identity(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
/* Append-only one-shot fixture journal. Exclusive creation prevents replay after any result or crash. */
static int record_state(int root, int journal, const char *state, const struct stat *old, const struct stat *candidate) {
    return dprintf(journal, "%s old=%llu:%llu candidate=%llu:%llu\n", state,
        (unsigned long long)old->st_dev, (unsigned long long)old->st_ino,
        (unsigned long long)candidate->st_dev, (unsigned long long)candidate->st_ino) > 0 && fsync(journal) == 0 && fsync(root) == 0;
}
/* 0 healthy, 1 finished/failed (or failed to spawn), 2 indeterminate (may still run). */
static int health(int log) {
    static char app[] = EXEC_PATH;
    static char arg[] = "--health";
    static char path[] = "PATH=/usr/bin:/bin";
    char *argv[] = {app, arg, NULL};
    char *env[] = {path, NULL};
    pid_t pid;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t actions;
    if (posix_spawnattr_init(&attr) != 0) return 1;
    if (posix_spawn_file_actions_init(&actions) != 0) { posix_spawnattr_destroy(&attr); return 1; }
    int setup = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, log, STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, log, STDERR_FILENO) == 0;
    int launched = setup ? posix_spawn(&pid, app, &actions, &attr, argv, env) : -1;
    posix_spawn_file_actions_destroy(&actions); posix_spawnattr_destroy(&attr);
    if (launched != 0) return 1;
    // Use the actual elapsed monotonic deadline, not a fixed iteration
    // count whose sleep duration stretches under scheduler contention.
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) return 2;
    for (;;) {
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 2;
        long long elapsed = (long long)(now.tv_sec - start.tv_sec) * 1000000000LL +
                            (long long)(now.tv_nsec - start.tv_nsec);
        if (elapsed >= 3000000000LL) return 2;
        int status = 0;
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            char evidence[4096];
            ssize_t n = pread(log, evidence, sizeof(evidence), 0);
            if (n > 0) { fwrite(evidence, 1, (size_t)n, stdout); fflush(stdout); }
            return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : 1;
        }
        if (done < 0 && errno != EINTR) return 2;
        usleep(20000);
    }
    return 2; // child uses a private log, never keeps the harness pipe open; no forced termination
}
int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || getuid() == 0 || getuid() != geteuid() || issetugid()) return 64;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd))) return 65;
    const char *name = strrchr(cwd, '/');
    const char prefix[] = "/native-updater-helper-fixture-";
    if (!name || strncmp(name, prefix, sizeof(prefix)-1) != 0) return 65;
    int root = open(".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (root < 0 || fstat(root, &st) != 0 || st.st_uid != getuid() || (st.st_mode & 0777) != 0700) return 65;
    char boundPath[PATH_MAX];
    if (fcntl(root, F_GETPATH, boundPath) != 0 || strcmp(boundPath, cwd) != 0 || fchdir(root) != 0) return 65;
    int marker = openat(root, ".fixture-marker", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    const char expected[] = "NATIVE_UPDATER_FIXTURE_ONLY_V1\n";
    char marker_bytes[sizeof(expected)];
    if (marker < 0 || !owned_regular(marker, 0) || read(marker, marker_bytes, sizeof(marker_bytes)) != (ssize_t)(sizeof(expected)-1) || memcmp(marker_bytes, expected, sizeof(expected)-1) != 0) return 65;
    close(marker);
    int lock = openat(root, ".fixture-lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0 || !owned_regular(lock, 0) || flock(lock, LOCK_EX | LOCK_NB) != 0) return 65;
    // No changes before test controller explicitly observes its dummy host exit.
    char signal = 0;
    ssize_t got; do { got = read(STDIN_FILENO, &signal, 1); } while (got < 0 && errno == EINTR);
    if (got != 1 || signal != 'G') return 70;
    struct stat old, candidate, actual_installed, actual_staged;
    if (!fixture_dir(root, INSTALLED, &old) || !fixture_dir(root, STAGED, &candidate)) return 65;
    int journal = openat(root, ".fixture-journal", O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (journal < 0) return errno == EEXIST ? 66 : 65;
    if (!record_state(root, journal, "prepared", &old, &candidate)) return 75;
    if (FAULT_STAGE == 1) kill(getpid(), SIGKILL); /* fixture self-termination only */
    int log = openat(root, ".fixture-health-log", O_RDWR | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (log < 0) return 75;
    if (!fixture_dir(root, INSTALLED, &actual_installed) || !fixture_dir(root, STAGED, &actual_staged) || !same_identity(&old, &actual_installed) || !same_identity(&candidate, &actual_staged)) return 75;
    if (renameatx_np(root, INSTALLED, root, STAGED, RENAME_SWAP) != 0) { record_state(root,journal,"swap-failed",&old,&candidate); return 74; }
    if (FAULT_STAGE == 2) kill(getpid(), SIGKILL); /* fixture self-termination only */
    if (!record_state(root, journal, "swapped", &old, &candidate)) return 75;
    if (!fixture_dir(root, INSTALLED, &actual_installed) || !fixture_dir(root, STAGED, &actual_staged) || !same_identity(&candidate, &actual_installed) || !same_identity(&old, &actual_staged)) return 75;
    int result = health(log);
    if (result == 0) return record_state(root,journal,"healthy",&old,&candidate) ? 0 : 75;
    if (result == 2) { record_state(root,journal,"indeterminate",&old,&candidate); return 75; }
    // Old retained directory still present; restore only after candidate is known stopped and expected fixture identities match.
    if (!fixture_dir(root, INSTALLED, &actual_installed) || !fixture_dir(root, STAGED, &actual_staged) || !same_identity(&candidate, &actual_installed) || !same_identity(&old, &actual_staged)) return 75;
    if (renameatx_np(root, INSTALLED, root, STAGED, RENAME_SWAP) != 0) return 75;
    if (!record_state(root,journal,"restored",&old,&candidate)) return 75;
    if (health(log) != 0) { record_state(root,journal,"indeterminate",&old,&candidate); return 75; }
    return record_state(root,journal,"rolledBack",&old,&candidate) ? 42 : 75;
}
