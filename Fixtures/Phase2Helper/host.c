/* Harmless test-only fixture, NOT a shipping application. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifndef VERSION
#define VERSION 1
#endif
#ifndef FAIL_HEALTH
#define FAIL_HEALTH 0
#endif
#ifndef SLOW_HEALTH
#define SLOW_HEALTH 0
#endif
int main(int argc, char **argv) {
    if (argc != 2) return 64;
    if (strcmp(argv[1], "--wait") == 0) {
        char c = 0;
        return read(STDIN_FILENO, &c, 1) == 1 && c == 'q' ? 0 : 70;
    }
    if (strcmp(argv[1], "--health") == 0) {
        if (SLOW_HEALTH) sleep(4);
        printf("health:%d\n", VERSION);
        fflush(stdout);
#ifdef SIGNED_PILOT_HOST
        // Fixture-only deterministic failed health case; never touches a real app or vault.
        if (VERSION == 2 && access(".fixture-fail-health", F_OK) == 0) return 23;
#endif
        return FAIL_HEALTH ? 23 : 0;
    }
    return 64;
}
