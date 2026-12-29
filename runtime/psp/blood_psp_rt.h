/*
 * Internal C99 contract shared by the `runtime/psp` C sources.
 * Zero external dependencies beyond PSPSDK + newlib headers.
 */
#ifndef BLOOD_PSP_RT_H
#define BLOOD_PSP_RT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Blood program entry emitted by `compiler/llvm/llvm_unit_entry.blood` on MipselPsp. */
extern int blood_psp_entry(int argc, char **argv, char **envp);

/* Raw headless stdio (`psp_rt.c`, direct `sceIoWrite`/`sceIoRead` — no VRAM terminal). */
intptr_t blood_psp_write(int fd, const void *buf, size_t len);
intptr_t blood_psp_read(int fd, void *buf, size_t len);

/* Runtime entry / args / env / clock / abort (`psp_rt.c`). */
int blood_psp_argc(void);
char **blood_psp_argv(void);
const char *blood_psp_getenv(const char *key);
uint64_t blood_psp_clock_us(void);
void blood_psp_abort(const char *msg, size_t len);

/* Allocator & minimal POSIX Fs wrappers (`psp_fs.c`). */
void *blood_psp_alloc(size_t size, size_t align);
void *blood_psp_realloc(void *ptr, size_t new_size);
void blood_psp_free(void *ptr);
int blood_psp_open(const char *path, int flags, int mode);
int blood_psp_close(int fd);
int blood_psp_stat(const char *path, void *stat_buf);
void *blood_psp_opendir(const char *path);
void *blood_psp_readdir(void *dirp);
int blood_psp_closedir(void *dirp);

#ifdef __cplusplus
}
#endif

#endif /* BLOOD_PSP_RT_H */
