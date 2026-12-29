#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int try_entry(const char *base_dir, const char *rel, char *out, size_t out_sz) {
    int n = snprintf(out, out_sz, "%s/%s", base_dir, rel);
    if (n <= 0 || (size_t)n >= out_sz) return 0;
    return access(out, R_OK) == 0;
}

/* Return major version of `node_bin` via `node -v`, or 0 on failure. */
static int probe_node_major(const char *node_bin) {
    int fds[2];
    if (pipe(fds) != 0) return 0;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&fa, fds[0]);
    posix_spawn_file_actions_addclose(&fa, fds[1]);

    char *const pargv[] = { (char *)node_bin, "-v", NULL };
    pid_t pid = 0;
    int rc = posix_spawn(&pid, node_bin, &fa, NULL, pargv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(fds[1]);
    if (rc != 0) {
        close(fds[0]);
        return 0;
    }
    char buf[64];
    ssize_t n = read(fds[0], buf, sizeof(buf) - 1);
    close(fds[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || n <= 0) return 0;
    buf[n] = '\0';
    const char *p = (buf[0] == 'v' || buf[0] == 'V') ? buf + 1 : buf;
    char *end = NULL;
    long major = strtol(p, &end, 10);
    if (end == p || major < 0 || major > 1000) return 0;
    return (int)major;
}

static const char *select_node(char *selected_buf, size_t buf_sz, int *seen_major, char *seen_buf, size_t seen_sz) {
    const char *path_env = getenv("PATH");
    if (path_env && *path_env) {
        char *copy = strdup(path_env);
        if (copy) {
            char *saveptr = NULL;
            for (char *tok = strtok_r(copy, ":", &saveptr); tok != NULL; tok = strtok_r(NULL, ":", &saveptr)) {
                int n = snprintf(selected_buf, buf_sz, "%s/node", tok);
                if (n <= 0 || (size_t)n >= buf_sz || access(selected_buf, X_OK) != 0) continue;
                int major = probe_node_major(selected_buf);
                if (major >= 20) {
                    free(copy);
                    return selected_buf;
                }
                if (!seen_buf[0]) {
                    snprintf(seen_buf, seen_sz, "%s", selected_buf);
                    *seen_major = major;
                }
            }
            free(copy);
        }
    }
    const char *fallbacks[] = { "/opt/homebrew/bin/node", "/usr/local/bin/node", NULL };
    for (int i = 0; fallbacks[i] != NULL; i++) {
        if (access(fallbacks[i], X_OK) != 0) continue;
        int major = probe_node_major(fallbacks[i]);
        if (major >= 20) {
            snprintf(selected_buf, buf_sz, "%s", fallbacks[i]);
            return selected_buf;
        }
        if (!seen_buf[0]) {
            snprintf(seen_buf, seen_sz, "%s", fallbacks[i]);
            *seen_major = major;
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    uint32_t raw_sz = 0;
    _NSGetExecutablePath(NULL, &raw_sz);
    char *raw = malloc(raw_sz + 1);
    if (!raw || _NSGetExecutablePath(raw, &raw_sz) != 0) {
        fprintf(stderr, "spina: failed to locate executable\n");
        free(raw);
        return 1;
    }
    char resolved[PATH_MAX];
    if (!realpath(raw, resolved)) {
        fprintf(stderr, "spina: failed to resolve executable path: %s\n", strerror(errno));
        free(raw);
        return 1;
    }
    free(raw);

    char dir_buf[PATH_MAX];
    snprintf(dir_buf, sizeof(dir_buf), "%s", resolved);
    char *dir = dirname(dir_buf);
    char base_buf[PATH_MAX];
    snprintf(base_buf, sizeof(base_buf), "%s", dir);
    const char *dir_name = basename(base_buf);

    char entry[PATH_MAX];
    /* Prefer co-located payload first; only consult ../libexec when installed under a bin/ dir (Homebrew Cellar). */
    int found = try_entry(dir, "libexec/bin/spina.mjs", entry, sizeof(entry))
        || try_entry(dir, "bin/spina.mjs", entry, sizeof(entry))
        || (strcmp(dir_name, "bin") == 0 && try_entry(dir, "../libexec/bin/spina.mjs", entry, sizeof(entry)));
    if (!found) {
        fprintf(stderr, "spina: unable to locate spina.mjs beside %s\n", dir);
        return 1;
    }

    char selected_buf[PATH_MAX];
    char seen_buf[PATH_MAX] = {0};
    int seen_major = 0;
    const char *selected = select_node(selected_buf, sizeof(selected_buf), &seen_major, seen_buf, sizeof(seen_buf));
    if (!selected) {
        if (seen_buf[0]) {
            fprintf(stderr, "spina: node >= 20 required (found major version %d at %s)\n", seen_major, seen_buf);
        } else {
            fprintf(stderr, "spina: node (>= 20) not found on PATH\n");
        }
        return 127;
    }

    char **nargv = calloc((size_t)argc + 2, sizeof(char *));
    if (!nargv) {
        fprintf(stderr, "spina: out of memory\n");
        return 1;
    }
    nargv[0] = (char *)selected;
    nargv[1] = entry;
    for (int i = 1; i < argc; i++) nargv[i + 1] = argv[i];
    nargv[argc + 1] = NULL;

    execv(selected, nargv);
    fprintf(stderr, "spina: failed to exec %s: %s\n", selected, strerror(errno));
    free(nargv);
    return 127;
}
