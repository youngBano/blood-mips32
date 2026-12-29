/*
 * Minimal zero-dependency PSP runtime entry, args, env, clock, and abort.
 * Compiled with: $PSPDEV/bin/psp-gcc -O2 -G0 -Wall -Wextra
 */
#include "blood_psp_rt.h"

#include <errno.h>
#include <pspkernel.h>
#include <pspiofilemgr.h>
#include <string.h>

/* Single-threaded PSP stubs for POSIX thread-specific keys (used by Blood runtime init). */
int pthread_key_create(unsigned int *key, void (*destructor)(void *)) {
    (void)destructor;
    if (key != NULL) {
        *key = 0u;
    }
    return 0;
}

int pthread_setspecific(unsigned int key, const void *value) {
    (void)key;
    (void)value;
    return 0;
}

/* Bridge glibc-style `__errno_location` symbol to newlib's `__errno`. */
int *__errno_location(void) {
    return __errno();
}

/*
 * Emulated TLS (`-femulated-tls`) runtime for Sony PSP (Allegrex has no `rdhwr`).
 * Single-threaded/cooperative storage keyed directly on `obj->loc.ptr`.
 */
struct __emutls_object {
    size_t size;
    size_t align;
    union {
        uintptr_t offset;
        void *ptr;
    } loc;
    void *templ;
};

void *__emutls_get_address(struct __emutls_object *obj) {
    void *cur = obj->loc.ptr;
    if (cur != NULL) {
        return cur;
    }
    /* Allocate outside `sceKernelCpuSuspendIntr` so newlib malloc's LwMutex never hits CAN_NOT_WAIT. */
    void *mem = blood_psp_alloc(obj->size, obj->align);
    if (mem == NULL) {
        return NULL;
    }
    if (obj->templ != NULL) {
        memcpy(mem, obj->templ, obj->size);
    } else {
        memset(mem, 0, obj->size);
    }
    int intr = sceKernelCpuSuspendIntr();
    if (obj->loc.ptr == NULL) {
        obj->loc.ptr = mem;
        cur = mem;
        mem = NULL;
    } else {
        cur = obj->loc.ptr;
    }
    sceKernelCpuResumeIntr(intr);
    if (mem != NULL) {
        blood_psp_free(mem);
    }
    return cur;
}

PSP_MODULE_INFO("BLOOD_APP", 0, 1, 0);
PSP_MAIN_THREAD_ATTR(THREAD_ATTR_USER | THREAD_ATTR_VFPU);
PSP_MAIN_THREAD_STACK_SIZE_KB(256);
PSP_HEAP_SIZE_KB(-1024);

#define PSP_MAX_ARGS 64
#define PSP_ARGS_BUF_SIZE 4096

static char g_args_buf[PSP_ARGS_BUF_SIZE];
static char *g_argv[PSP_MAX_ARGS + 1];
static int g_argc = 0;

static void load_args_file(void) {
    g_argc = 0;
    SceUID fd = sceIoOpen("host0:/args.txt", PSP_O_RDONLY, 0);
    if (fd >= 0) {
        int n = sceIoRead(fd, g_args_buf, PSP_ARGS_BUF_SIZE - 1);
        sceIoClose(fd);
        if (n > 0) {
            g_args_buf[n] = '\0';
            char *p = g_args_buf;
            while (*p != '\0' && g_argc < PSP_MAX_ARGS) {
                char *line = p;
                while (*p != '\0' && *p != '\n' && *p != '\r') {
                    p++;
                }
                char saved = *p;
                *p = '\0';
                if (*line != '\0') {
                    g_argv[g_argc++] = line;
                }
                if (saved == '\0') {
                    break;
                }
                p++;
                if (saved == '\r' && *p == '\n') {
                    p++;
                }
            }
        }
    }
    if (g_argc == 0) {
        static char default_name[] = "blood_app";
        g_argv[0] = default_name;
        g_argc = 1;
    }
    g_argv[g_argc] = NULL;
}

int blood_psp_argc(void) {
    return g_argc;
}

char **blood_psp_argv(void) {
    return g_argv;
}

const char *blood_psp_getenv(const char *key) {
    if (key == NULL) {
        return NULL;
    }
    if (strcmp(key, "NO_COLOR") == 0) {
        return "1";
    }
    if (strcmp(key, "TERM") == 0) {
        return "dumb";
    }
    return NULL;
}

uint64_t blood_psp_clock_us(void) {
    return (uint64_t)sceKernelGetSystemTimeWide();
}

static SceUID g_stdin_fd = -1;

intptr_t blood_psp_write(int fd, const void *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return 0;
    }
    SceUID target = (fd == 2) ? sceKernelStderr() : sceKernelStdout();
    return (intptr_t)sceIoWrite(target, buf, (SceSize)len);
}

intptr_t blood_psp_read(int fd, void *buf, size_t len) {
    (void)fd;
    if (buf == NULL || len == 0 || g_stdin_fd < 0) {
        return 0;
    }
    return (intptr_t)sceIoRead(g_stdin_fd, buf, (SceSize)len);
}

void blood_psp_abort(const char *msg, size_t len) {
    static const char prefix[] = "\n[BLOOD PANIC] ";
    blood_psp_write(2, prefix, sizeof(prefix) - 1);
    if (msg != NULL && len > 0) {
        blood_psp_write(2, msg, len);
    }
    blood_psp_write(2, "\n", 1);
    sceKernelExitGame();
    for (;;) {
        sceKernelDelayThread(100000);
    }
}

static char *g_envp[] = {
    "NO_COLOR=1",
    "TERM=dumb",
    NULL
};

int main(void) {
    load_args_file();

    g_stdin_fd = sceIoOpen("host0:/stdin.bin", PSP_O_RDONLY, 0);

    int rc = blood_psp_entry(g_argc, g_argv, g_envp);

    if (g_stdin_fd >= 0) {
        sceIoClose(g_stdin_fd);
        g_stdin_fd = -1;
    }

    sceKernelExitGame();
    return rc;
}
