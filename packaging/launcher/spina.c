#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int try_entry(const char *base_dir, const char *rel, char *out, size_t out_sz) {
    int n = snprintf(out, out_sz, "%s/%s", base_dir, rel);
    if (n <= 0 || (size_t)n >= out_sz) return 0;
    return access(out, R_OK) == 0;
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

    char **nargv = calloc((size_t)argc + 2, sizeof(char *));
    if (!nargv) {
        fprintf(stderr, "spina: out of memory\n");
        return 1;
    }
    nargv[0] = "node";
    nargv[1] = entry;
    for (int i = 1; i < argc; i++) nargv[i + 1] = argv[i];
    nargv[argc + 1] = NULL;

    execvp("node", nargv);
    const char *fallbacks[] = { "/opt/homebrew/bin/node", "/usr/local/bin/node", NULL };
    for (int i = 0; fallbacks[i] != NULL; i++) {
        if (access(fallbacks[i], X_OK) == 0) {
            nargv[0] = (char *)fallbacks[i];
            execv(fallbacks[i], nargv);
        }
    }
    fprintf(stderr, "spina: node (>= 20) not found on PATH: %s\n", strerror(errno));
    free(nargv);
    return 127;
}
