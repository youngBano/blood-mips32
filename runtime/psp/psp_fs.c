/*
 * Allocator hooks and minimal POSIX filesystem wrappers for Sony PSP (`newlib`).
 *
 * Normalizes relative paths onto `host0:/` while preserving explicit `host0:/`
 * and `ms0:/` device prefixes.
 */
#include "blood_psp_rt.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>

/* Bridge POSIX `posix_memalign` to newlib `memalign`. */
int posix_memalign(void **memptr, size_t alignment, size_t size) {
    if (memptr == NULL || alignment == 0 || (alignment & (alignment - 1u)) != 0 || (alignment % sizeof(void *)) != 0) {
        return EINVAL;
    }
    void *p = memalign(alignment, size == 0 ? 1u : size);
    if (p == NULL) {
        return ENOMEM;
    }
    *memptr = p;
    return 0;
}
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PSP_PATH_MAX 512

static int has_psp_device_prefix(const char *path) {
    return (strncmp(path, "host0:/", 7) == 0) || (strncmp(path, "ms0:/", 5) == 0);
}

static const char *normalize_psp_path(const char *path, char *buf, size_t buf_len) {
    if (path == NULL || path[0] == '\0') {
        return "host0:/";
    }
    if (has_psp_device_prefix(path)) {
        return path;
    }
    while (*path == '/' || (*path == '.' && path[1] == '/')) {
        if (*path == '/') {
            path++;
        } else {
            path += 2;
        }
    }
    int n = snprintf(buf, buf_len, "host0:/%s", path);
    if (n < 0 || (size_t)n >= buf_len) {
        return path;
    }
    return buf;
}

void *blood_psp_alloc(size_t size, size_t align) {
    if (size == 0) {
        size = 1;
    }
    if (align > 8u) {
        return memalign(align, size);
    }
    return malloc(size);
}

void *blood_psp_realloc(void *ptr, size_t new_size) {
    return realloc(ptr, new_size);
}

void blood_psp_free(void *ptr) {
    free(ptr);
}

int blood_psp_open(const char *path, int flags, int mode) {
    char tmp[PSP_PATH_MAX];
    const char *p = normalize_psp_path(path, tmp, sizeof(tmp));
    return open(p, flags, mode);
}

int blood_psp_close(int fd) {
    return close(fd);
}

/* Minimal POSIX `dup2` stub for newlib/PSP. */
int dup2(int oldfd, int newfd) {
    (void)oldfd;
    return newfd;
}

int blood_psp_stat(const char *path, void *stat_buf) {
    char tmp[PSP_PATH_MAX];
    const char *p = normalize_psp_path(path, tmp, sizeof(tmp));
    return stat(p, (struct stat *)stat_buf);
}

void *blood_psp_opendir(const char *path) {
    char tmp[PSP_PATH_MAX];
    const char *p = normalize_psp_path(path, tmp, sizeof(tmp));
    return (void *)opendir(p);
}

void *blood_psp_readdir(void *dirp) {
    if (dirp == NULL) {
        return NULL;
    }
    return (void *)readdir((DIR *)dirp);
}

int blood_psp_closedir(void *dirp) {
    if (dirp == NULL) {
        return -1;
    }
    return closedir((DIR *)dirp);
}
