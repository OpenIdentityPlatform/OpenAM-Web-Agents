/**
 * The contents of this file are subject to the terms of the Common Development and
 * Distribution License (the License). You may not use this file except in compliance with the
 * License.
 *
 * You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
 * specific language governing permission and limitations under the License.
 *
 * When distributing Covered Software, include this CDDL Header Notice in each file and include
 * the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
 * Header, with the fields enclosed by brackets [] replaced by your own identifying
 * information: "Portions copyright [year] [name of copyright owner]".
 *
 * Copyright 2014 - 2016 ForgeRock AS.
 * Portions Copyright 2026 3A Systems, LLC.
 */

#include "platform.h"
#include "thread.h"
#include "am.h"
#include "utility.h"
#include "version.h"
#include <limits.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#ifndef _WIN32
#include <libgen.h>
#endif
#ifdef SOLARIS
#include <sys/acl.h>
#endif
#if defined(AIX)
#include <sys/ldr.h>

typedef struct {
    const char *dli_fname;
} Dl_info;

static int dladdr(void *s, Dl_info *i) {
#define DLADDR_BUFF_SZ      4096
    void *buf = malloc(DLADDR_BUFF_SZ);
    if (buf == NULL) {
        i->dli_fname = NULL;
        return 0;
    }

    char *pldi = (char *) buf;
    int r = loadquery(L_GETINFO, pldi, DLADDR_BUFF_SZ);
    if (r == -1) {
        i->dli_fname = NULL;
        free(buf);
        return 0;
    }

    struct ld_info *ldi = (struct ld_info *) pldi;
    while (ldi->ldinfo_next) {
        pldi += ldi->ldinfo_next;
        ldi = (struct ld_info *) pldi;
        char *begin = (char *) ldi->ldinfo_textorg;
        if (begin < s) {
            char *end = begin + ldi->ldinfo_textsize;
            if (end > s) {
                i->dli_fname = ldi->ldinfo_filename;
                free(buf);
                return 1;
            }
        }
    }
    i->dli_fname = NULL;
    free(buf);
    return 0;
}

#endif

#ifdef _WIN32
#include <aclapi.h>
#endif

#define DEFAULT_LOG_SIZE (1024 * 1024 * 5) /* 5MB */

#if defined(_WIN32)
#define AM_ATOMIC_ADD_32        InterlockedExchangeAdd
#define AM_ATOMIC_CAS_32        InterlockedCompareExchange
#define AM_ATOMIC_SWAP_32       InterlockedExchange
#elif defined(__sun)
#include <sys/atomic.h>
#define AM_ATOMIC_ADD_32        atomic_add_32_nv
#define AM_ATOMIC_CAS_32(t,o,n) atomic_cas_32(t,n,o)
#define AM_ATOMIC_SWAP_32       atomic_swap_32
#else
#define AM_ATOMIC_ADD_32        __sync_fetch_and_add
#define AM_ATOMIC_CAS_32(t,o,n) __sync_val_compare_and_swap(t,n,o)

static inline uint32_t AM_ATOMIC_SWAP_32(volatile uint32_t *target, uint32_t value) {
    __sync_synchronize();
    return __sync_lock_test_and_set(target, value);
}
#endif

#define LOG_WRITE_TIMEOUT 1000
#define LOG_READ_TIMEOUT 1000

enum {
    LOG_MUTEX = 0,
    LOG_URL_MUTEX,
    LOG_INIT_MUTEX
};

struct log_block {
    uint32_t prev;
    uint32_t next;
    volatile uint32_t done_read;
    volatile uint32_t done_write;
    unsigned long instance_id;
    int32_t level;
    uint64_t size;
    char data[AM_LOG_MESSAGE_SIZE];
};

struct log_queue {
    volatile uint32_t read_end; /* read and write cursors */
    volatile uint32_t read_start;
    volatile uint32_t write_end;
    volatile uint32_t write_start;

    volatile uint32_t owner; /* process id who owns the log_reader thread */
    volatile uint32_t stop; /* log_reader stop flag */
};

#ifdef _WIN32
/* Each word carries the publication token so a replaced validator cannot mix
 * its staged URL with another validator's result. */
#define IIS_URL_WORDS ((AM_URL_MAX_LENGTH + sizeof(uint32_t)) / sizeof(uint32_t))
#endif

struct log_buffer {
#ifndef _WIN32
    struct log_block blocks[AM_LOG_QUEUE_SIZE];
#endif
    struct log_queue queue;
    volatile int32_t lock_owner[3];
    volatile uint32_t lock[3];

#ifndef _WIN32
    sem_t sem[2];
#else
    BOOL initialized; /* protected by the named log initialization mutex */
    uint64_t default_log_created; /* protected by the IIS destination lock */
#endif

    struct log_files {
        int32_t used;
        unsigned long instance_id;
        char name_debug[AM_PATH_SIZE];
        char name_audit[AM_PATH_SIZE];
        int32_t max_size_debug;
        int32_t max_size_audit;
        int32_t level_debug;
        int32_t level_audit;
#ifdef _WIN32
        uint64_t created_debug;
        uint64_t created_audit;
#endif
    } files[AM_MAX_INSTANCES];

    struct valid_url {
        unsigned long instance_id;
#ifdef _WIN32
        DECLSPEC_ALIGN(8) volatile LONG64 last;
        DECLSPEC_ALIGN(8) volatile LONG64 iis_state;
        DECLSPEC_ALIGN(8) volatile LONG64 iis_urls[2][1 + IIS_URL_WORDS];
#else
        uint64_t last;
#endif
        int32_t url_index;
        int32_t running;
        char config_path[AM_BOOTSTRAP_PATH_SIZE];
    } valid[AM_MAX_INSTANCES];

    struct instance_init {
        unsigned long instance_id;
        int32_t in_progress;
    } init[AM_MAX_INSTANCES];

#ifdef _WIN32
    /* IIS mappings omit the shared ring. IIS workers own their queued records. */
    struct log_block blocks[AM_LOG_QUEUE_SIZE];
#endif
};

#ifdef _WIN32
#define IIS_LOG_QUEUE_SIZE 1024
#define IIS_LOG_DRAIN_LOCK_TIMEOUT_MS 1000
struct iis_log_queue {
    struct log_queue queue;
    struct log_block blocks[IIS_LOG_QUEUE_SIZE];
    uint64_t lock_drain_deadline; /* maintained by this queue's writer */
    struct iis_url_owner {
        uint64_t generation;
        uint64_t probe_until;
        uint32_t token;
        am_bool_t running;
    } owners[AM_MAX_INSTANCES];
};
#endif

struct log_mutex {
#ifdef _WIN32
    HANDLE shared;
#endif
    int32_t pid;
    uint32_t count;
    am_mutex_t lock;
};

struct log_file {
    unsigned long instance_id;
    int32_t file_debug;
    int32_t file_audit;
    uint64_t created_debug;
    uint64_t created_audit;
};

static struct am_shared_log {
    am_event_t *log_buffer_available;
    am_event_t *log_buffer_filled;
#ifdef _WIN32
    HANDLE mapping;
    struct iis_log_queue *iis;
#else
    int mapping;
#endif
    am_thread_t worker;
    struct log_buffer *area;
    struct log_queue *queue;
    struct log_block *blocks;
    uint64_t area_size;
    struct log_mutex *mutex[3];
} *log_handle = NULL;

static char default_log_path[AM_PATH_SIZE] = {0};
static int32_t default_log_level = AM_LOG_LEVEL_ERROR;
static int file_write_enabled = AM_TRUE;
static struct log_files log_level_cache[AM_MAX_INSTANCES] = {
    {0}
};

uint64_t get_log_buffer_size() {
    return page_size(sizeof (struct log_buffer));
}

static void log_mutex_lock(int type) {
    struct log_mutex *mtx;
    if (log_handle == NULL || (mtx = log_handle->mutex[type]) == NULL)
        return;

#ifdef _WIN32
    if (mtx->shared != NULL) {
        WaitForSingleObject(mtx->shared, INFINITE);
        return;
    }
#endif
    AM_MUTEX_LOCK(&mtx->lock);
    for (;;) {
        while (AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 1) != 0) {
#ifdef _WIN32
            Sleep(0);
#else
            sched_yield();
#endif
        }
        if (log_handle->area->lock_owner[type] == 0 || log_handle->area->lock_owner[type] == mtx->pid) {
            log_handle->area->lock_owner[type] = mtx->pid;
            AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 0);
            break;
        }
        AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 0);
#ifdef _WIN32
        Sleep(1);
#else

        nanosleep((const struct timespec[]) {
            {0, 1000000L}
        }, NULL);
#endif
    }
    ++(mtx->count);
}

static int log_mutex_trylock(int type) {
    struct log_mutex *mtx;
    if (log_handle == NULL || (mtx = log_handle->mutex[type]) == NULL)
        return AM_EINVAL;

#ifdef _WIN32
    if (mtx->shared != NULL) {
        DWORD wait = WaitForSingleObject(mtx->shared, 0);
        return wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED ? AM_SUCCESS : AM_ERROR;
    }
#endif
    if (
#ifdef _WIN32
            TryEnterCriticalSection(&mtx->lock) == 0
#else
            pthread_mutex_trylock(&mtx->lock) != 0
#endif
            ) {
        return AM_ERROR;
    }

    for (;;) {
        while (AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 1) != 0) {
#ifdef _WIN32
            Sleep(0);
#else
            sched_yield();
#endif
        }
        if (log_handle->area->lock_owner[type] == 0 || log_handle->area->lock_owner[type] == mtx->pid) {
            log_handle->area->lock_owner[type] = mtx->pid;
            AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 0);
            break;
        }
        AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 0);
#ifdef _WIN32
        Sleep(1);
#else

        nanosleep((const struct timespec[]){
            {0, 1000000L}
        }, NULL);
#endif
    }
    ++(mtx->count);
    return AM_SUCCESS;
}

static void log_mutex_unlock(int type) {
    struct log_mutex *mtx;
    if (log_handle == NULL || (mtx = log_handle->mutex[type]) == NULL)
        return;

#ifdef _WIN32
    if (mtx->shared != NULL) {
        ReleaseMutex(mtx->shared);
        return;
    }
#endif
    if (--(mtx->count) == 0) {
        while (AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 1) != 0) {
#ifdef _WIN32
            Sleep(0);
#else
            sched_yield();
#endif
        }
        log_handle->area->lock_owner[type] = 0;
        AM_ATOMIC_SWAP_32(&log_handle->area->lock[type], 0);
    }
    AM_MUTEX_UNLOCK(&mtx->lock);
}

#define LOGGER_RW_RETRY_LIMIT 1000

static struct log_block *get_write_block() {
    for (int i = 0; i < LOGGER_RW_RETRY_LIMIT; i++) {
        if (log_handle == NULL || log_handle->queue == NULL ||
                AM_ATOMIC_ADD_32(&log_handle->queue->stop, 0) > 0)
            return NULL;
        /* check if there is a room to expand the cursor */
        uint32_t index = log_handle->queue->write_start;
        struct log_block *block = log_handle->blocks + index;
        if (block->next == log_handle->queue->read_end) {
            /* nope, wait till it becomes available */
            if (wait_for_event(log_handle->log_buffer_available, LOG_WRITE_TIMEOUT) == 0)
                continue;
            /* timeout */
            return NULL;
        }
        /* try to move write cursor forward */
        if (AM_ATOMIC_CAS_32(&log_handle->queue->write_start, block->next, index) == index)
            return block;
        /* it didn't work out - someone has taken that slot already, retry */
    }
    return NULL;
}

static struct log_block *get_read_block() {
    for (int i = 0; i < LOGGER_RW_RETRY_LIMIT; i++) {
        if (log_handle == NULL || log_handle->queue == NULL)
            return NULL;
        uint32_t index = log_handle->queue->read_start;
        struct log_block *block = log_handle->blocks + index;
        if (index == log_handle->queue->write_end) {
            if (AM_ATOMIC_ADD_32(&log_handle->queue->stop, 0) > 0)
                return NULL;
            if (wait_for_event(log_handle->log_buffer_filled, LOG_READ_TIMEOUT) == 0)
                continue;
            return NULL;
        }
        if (AM_ATOMIC_CAS_32(&log_handle->queue->read_start, block->next, index) == index)
            return block;
    }
    return NULL;
}

static am_bool_t should_rotate_time(uint64_t ct) {
    uint64_t ts = ct;
    ts += 86400; /* once in 24 hours */
    return difftime(time(NULL), ts) >= 0;
}


#ifdef _WIN32
#define fsync _commit
#define file_open(name, write_only) \
    _open(name, _O_CREAT | ((write_only) ? _O_WRONLY : _O_RDWR) | _O_APPEND | _O_BINARY, _S_IREAD | _S_IWRITE)
#define file_close _close
#define file_fstat _fstat64
#define file_seek _lseeki64
#define file_truncate _chsize_s
#define file_stat_struct struct __stat64
#define LOG_LINE_END "\r\n"

static am_bool_t lock_iis_log_file(HANDLE file, OVERLAPPED *range, const char *path) {
    /* A byte beyond the log data serializes aliases of the same file without locking its contents. */
    struct iis_log_queue *iis = log_handle->iis;
    range->OffsetHigh = 0x7fffffff;
    for (;;) {
        DWORD error;
        if (LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, range))
            return AM_TRUE;
        error = GetLastError();
        if (error != ERROR_LOCK_VIOLATION) {
            fprintf(stderr, "log_file_write(): cannot lock %s (%lu)\n", path, error);
            return AM_FALSE;
        }
        /* Bound the total time that shutdown spends waiting on contested destinations. */
        if (AM_ATOMIC_ADD_32(&iis->queue.stop, 0) != 0) {
            uint64_t now = GetTickCount64();
            if (iis->lock_drain_deadline == 0) iis->lock_drain_deadline = now + IIS_LOG_DRAIN_LOCK_TIMEOUT_MS;
            if (now >= iis->lock_drain_deadline) return AM_FALSE;
        }
        Sleep(20);
    }
}
#else
#define file_open(name) open(name, O_CREAT | O_WRONLY | O_APPEND, S_IWUSR | S_IRUSR | S_IRGRP)
#define file_close close
#define file_fstat fstat
#define file_seek lseek
#define file_stat_struct struct stat
#define LOG_LINE_END "\n"
#endif

#ifdef _WIN32
static BOOL log_archive_mark_delete(HANDLE handle) {
    FILE_DISPOSITION_INFO disposition = {TRUE};
    return SetFileInformationByHandle(handle, FileDispositionInfo, &disposition, sizeof (disposition));
}

static int log_archive_open(const char *name, int source) {
    HANDLE source_handle = (HANDLE) _get_osfhandle(source);
    BY_HANDLE_FILE_INFORMATION info;
    PSECURITY_DESCRIPTOR source_security = NULL;
    PACL source_acl = NULL;
    SECURITY_DESCRIPTOR archive_security;
    SECURITY_ATTRIBUTES attributes = {sizeof (attributes), &archive_security, FALSE};
    SECURITY_ATTRIBUTES *security = NULL;
    HANDLE handle;
    DWORD status, flags = FILE_FLAG_OPEN_REPARSE_POINT;
    DWORD access = GENERIC_WRITE | DELETE;
    int archive;

    if (!GetFileInformationByHandle(source_handle, &info)) {
        errno = EIO;
        return -1;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_ENCRYPTED) != 0) {
        flags |= FILE_ATTRIBUTE_ENCRYPTED;
        access |= FILE_READ_ATTRIBUTES | WRITE_DAC;
    }
    status = GetSecurityInfo(source_handle, SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION, NULL, NULL, &source_acl, NULL, &source_security);
    if (status == ERROR_SUCCESS) {
        if (!InitializeSecurityDescriptor(&archive_security, SECURITY_DESCRIPTOR_REVISION) ||
                !SetSecurityDescriptorDacl(&archive_security, TRUE, source_acl, FALSE) ||
                !SetSecurityDescriptorControl(&archive_security, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
            LocalFree(source_security);
            errno = EACCES;
            return -1;
        }
        security = &attributes;
    } else if (status != ERROR_INVALID_FUNCTION && status != ERROR_NOT_SUPPORTED) {
        errno = EACCES;
        return -1;
    }

    handle = CreateFileA(name, access, 0, security, CREATE_NEW, flags, NULL);
    if (handle == INVALID_HANDLE_VALUE) {
        status = GetLastError();
        LocalFree(source_security);
        switch (status) {
            case ERROR_FILE_EXISTS:
            case ERROR_ALREADY_EXISTS:
                errno = EEXIST;
                break;
            case ERROR_FILENAME_EXCED_RANGE:
                errno = ENAMETOOLONG;
                break;
            case ERROR_PATH_NOT_FOUND:
                errno = ENOENT;
                break;
            case ERROR_DISK_FULL:
                errno = ENOSPC;
                break;
            default:
                errno = EACCES;
                break;
        }
        return -1;
    }

    /* Encrypted files can inherit the parent DACL during creation. Apply the source DACL again. */
    if ((flags & FILE_ATTRIBUTE_ENCRYPTED) != 0 &&
            (!GetFileInformationByHandle(handle, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_ENCRYPTED) == 0 ||
            (security != NULL && SetSecurityInfo(handle, SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    NULL, NULL, source_acl, NULL) != ERROR_SUCCESS))) {
        LocalFree(source_security);
        log_archive_mark_delete(handle);
        CloseHandle(handle);
        errno = EACCES;
        return -1;
    }
    LocalFree(source_security);

    archive = _open_osfhandle((intptr_t) handle, _O_WRONLY | _O_BINARY);
    if (archive == -1) {
        int error = errno;
        log_archive_mark_delete(handle);
        CloseHandle(handle);
        errno = error;
    }
    return archive;
}
#endif

static int log_write_all(int fd, const char *data, unsigned int size) {
    while (size > 0) {
        ssize_t written = write(fd, data, size);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            if (written == 0) {
                errno = EIO;
            }
            return -1;
        }
        data += written;
        size -= (unsigned int) written;
    }
    return 0;
}

#if defined(_WIN32) || defined(SOLARIS) || defined(UNIT_TEST)
static int log_copy_snapshot(int source, int archive, uint64_t remaining) {
    char buffer[8192];

    if (file_seek(source, 0, SEEK_SET) == -1) {
        return -1;
    }
    while (remaining > 0) {
        unsigned int size = (unsigned int) (remaining < sizeof (buffer) ? remaining : sizeof (buffer));
        ssize_t copied = read(source, buffer, size);
        if (copied < 0 && errno == EINTR) {
            continue;
        }
        if (copied <= 0) {
            if (copied == 0) {
                errno = EIO;
            }
            return -1;
        }
        if (log_write_all(archive, buffer, (unsigned int) copied) != 0) {
            return -1;
        }
        remaining -= copied;
    }
    return 0;
}
#endif

#ifdef _WIN32
static int log_single_link(int fd) {
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle((HANDLE) _get_osfhandle(fd), &info)) {
        errno = EIO;
        return -1;
    }
    if (info.nNumberOfLinks != 1) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}
#endif

#define LOG_ARCHIVE_NAME_SIZE (AM_PATH_SIZE + 1 + sizeof (unsigned int) * CHAR_BIT)

static int log_archive_name(char *name, size_t size, const char *source, unsigned int index) {
    int length = snprintf(name, size, "%s.%u", source, index);

    if (length < 0 || (size_t) length >= size) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

#ifdef _WIN32
static int log_file_rotate(const char *file_name, int *file_handle) {
    char archive_name[LOG_ARCHIVE_NAME_SIZE];
    file_stat_struct snapshot, current;
    int archive = -1;
    int source = *file_handle;
    int error = 0;

    if (file_fstat(source, &snapshot) != 0) {
        return -1;
    }
    if (!S_ISREG(snapshot.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    if (log_single_link(source) != 0) {
        return -1;
    }

    for (unsigned int idx = 1; idx != 0; ++idx) {
        if (log_archive_name(archive_name, sizeof (archive_name), file_name, idx) != 0) {
            return -1;
        }
        archive = log_archive_open(archive_name, source);
        if (archive != -1) {
            break;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    if (archive == -1) {
        return -1;
    }

    /* The log worker serializes its writes. Check for external changes during the copy. */
    if (log_copy_snapshot(source, archive, snapshot.st_size) != 0 || fsync(archive) != 0 ||
            file_fstat(source, &current) != 0 || log_single_link(source) != 0) {
        error = errno;
    } else if (current.st_size != snapshot.st_size ||
            current.st_ctime != snapshot.st_ctime || current.st_mtime != snapshot.st_mtime) {
        error = EAGAIN;
    }
    if (error != 0) {
        if (!log_archive_mark_delete((HANDLE) _get_osfhandle(archive))) {
            fprintf(stderr, "log_file_rotate(): could not remove incomplete log archive %s (error: %lu)\n",
                    archive_name, GetLastError());
        }
        file_close(archive);
        errno = error;
        return -1;
    }
    if (file_close(archive) != 0) {
        return -1;
    }
    /* Keep the complete archive if truncation fails. */
    return file_truncate(source, 0);
}
#else
static int log_archive_rename(const char *source, const char *archive) {
#if defined(__linux__) && defined(SYS_renameat2)
    /* Use the syscall directly to support glibc versions without renameat2(). */
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
    return syscall(SYS_renameat2, AT_FDCWD, source, AT_FDCWD, archive, RENAME_NOREPLACE);
#elif defined(__APPLE__) && defined(RENAME_EXCL)
    if (__builtin_available(macOS 10.12, *)) {
        return renameatx_np(AT_FDCWD, source, AT_FDCWD, archive, RENAME_EXCL);
    }
#else
    (void) source;
    (void) archive;
#endif
    errno = ENOSYS;
    return -1;
}

static void log_close_source(int *file_handle) {
    int error = errno;
    file_close(*file_handle);
    *file_handle = -1;
    errno = error;
}

static int log_open_staging(int parent, const char *name, am_bool_t create) {
    struct stat st;
    int fd, error;

    if (create && mkdirat(parent, name, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
        return -1;
    }
    if (fstat(fd, &st) != 0) {
        error = errno;
    } else if (st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) {
        error = EPERM;
    } else {
        return fd;
    }
    close(fd);
    errno = error;
    return -1;
}

#if defined(O_SEARCH)
#define LOG_DIRECTORY_SEARCH O_SEARCH
#elif defined(O_PATH)
#define LOG_DIRECTORY_SEARCH O_PATH
#else
#define LOG_DIRECTORY_SEARCH O_RDONLY
#endif

struct log_rotation {
    int parent;
    int staging;
    int lock;
    char *path;
    const char *name;
};

static am_bool_t log_same_file(const struct stat *first, const struct stat *second) {
    return first->st_dev == second->st_dev && first->st_ino == second->st_ino;
}

static void log_close_rotation(struct log_rotation *rotation) {
    int error = errno;
    if (rotation->lock != -1) close(rotation->lock);
    if (rotation->staging != -1) close(rotation->staging);
    if (rotation->parent != -1) close(rotation->parent);
    free(rotation->path);
    errno = error;
}

static int log_open_rotation(struct log_rotation *rotation, const char *file_name, am_bool_t create,
        am_bool_t require_owner) {
    char staging_name[64], *name;
    const char *directory = ".";
    struct flock lock = {0};
    int staging_root, error;

    rotation->path = strdup(file_name);
    if (rotation->path == NULL) return -1;
    name = strrchr(rotation->path, '/');
    if (name == NULL) {
        name = rotation->path;
    } else {
        directory = name == rotation->path ? "/" : rotation->path;
        *name++ = '\0';
    }
    if (*name == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        errno = EINVAL;
        return -1;
    }
    rotation->name = name;
    rotation->parent = open(directory, LOG_DIRECTORY_SEARCH | O_DIRECTORY | O_CLOEXEC);
    if (rotation->parent == -1) return -1;
    if (require_owner) {
        struct stat parent;
        if (fstat(rotation->parent, &parent) != 0) return -1;
        if (parent.st_uid != geteuid() || (parent.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            errno = EPERM;
            return -1;
        }
    }

    snprintf(staging_name, sizeof (staging_name), ".openam-rotation-%lu", (unsigned long) geteuid());
    staging_root = log_open_staging(rotation->parent, staging_name, create);
    if (staging_root == -1) return -1;
    rotation->staging = log_open_staging(staging_root, name, create);
    error = errno;
    close(staging_root);
    errno = error;
    if (rotation->staging == -1) return -1;

    /* The lock is released on process exit. Never remove its directory entry. */
    rotation->lock = openat(rotation->staging, "lock", O_CREAT | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0600);
    if (rotation->lock == -1) return -1;
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    return fcntl(rotation->lock, F_SETLK, &lock);
}

static int log_remove_staged(const struct log_rotation *rotation, const char *name) {
    return unlinkat(rotation->staging, name, 0) == 0 || errno == ENOENT ? 0 : -1;
}

static int log_publish_staged(const struct log_rotation *rotation, const char *staged_name,
        const struct stat *staged) {
    char archive_name[LOG_ARCHIVE_NAME_SIZE];
    struct stat archive;

    for (unsigned int idx = 1; idx != 0; ++idx) {
        if (log_archive_name(archive_name, sizeof (archive_name), rotation->name, idx) != 0) return -1;
        if (staged != NULL) {
            /* Keep proof that publication has not started until the first candidate is recorded. */
            if (symlinkat(archive_name, rotation->staging, "archive-next") != 0 ||
                    renameat(rotation->staging, "archive-next", rotation->staging, "archive") != 0 ||
                    (idx == 1 && log_remove_staged(rotation, "probe") != 0)) return -1;
        }
        if (linkat(rotation->staging, staged_name, rotation->parent, archive_name, 0) == 0) return 0;
        if (errno != EEXIST) return -1;
        /* A process may have published this inode before it could remove the pending name. */
        if (staged != NULL && fstatat(rotation->parent, archive_name, &archive, AT_SYMLINK_NOFOLLOW) == 0 &&
                log_same_file(staged, &archive)) return 0;
    }
    errno = EOVERFLOW;
    return -1;
}

static int log_remove_pending(const struct log_rotation *rotation) {
    if (unlinkat(rotation->staging, "pending", 0) != 0) return -1;
    return log_remove_staged(rotation, "archive");
}

static int log_restore_pending(const struct log_rotation *rotation) {
    if (linkat(rotation->staging, "pending", rotation->parent, rotation->name, 0) != 0) return -1;
    return log_remove_pending(rotation);
}

static int log_pending_is_archived(const struct log_rotation *rotation, const struct stat *pending,
        am_bool_t has_probe) {
    const size_t length = strlen(rotation->name);
    char candidate[LOG_ARCHIVE_NAME_SIZE];
    struct dirent *entry;
    struct stat archive;
    int result = 0, fd, error;
    DIR *dir;
    ssize_t size = readlinkat(rotation->staging, "archive", candidate, sizeof (candidate) - 1);

    if (size >= 0) {
        if (size == 0 || (size_t) size == sizeof (candidate) - 1) {
            errno = EINVAL;
            return -1;
        }
        candidate[size] = '\0';
        if (strchr(candidate, '/') != NULL) {
            errno = EINVAL;
            return -1;
        }
        if (fstatat(rotation->parent, candidate, &archive, AT_SYMLINK_NOFOLLOW) == 0) {
            if (log_same_file(&archive, pending)) return 1;
        } else if (errno != ENOENT && !(has_probe && (errno == EACCES || errno == EPERM))) {
            return -1;
        }
    } else if (errno != ENOENT) {
        return -1;
    }

    /* A link outside staging may already belong to a numbered archive. */
    if (pending->st_nlink <= (has_probe ? 2 : 1)) return 0;
    fd = openat(rotation->parent, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd == -1) {
        /* A probe rules out previous publication by the agent. A candidate can be checked by name. */
        return (has_probe || size >= 0) && (errno == EACCES || errno == EPERM) ? 0 : -1;
    }
    dir = fdopendir(fd);
    if (dir == NULL) {
        error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    for (;;) {
        const char *suffix;

        errno = 0;
        entry = readdir(dir);
        if (entry == NULL) {
            if (errno != 0) result = -1;
            break;
        }
        if (strncmp(entry->d_name, rotation->name, length) != 0 || entry->d_name[length] != '.') continue;
        suffix = entry->d_name + length + 1;
        if (*suffix < '1' || *suffix > '9' || suffix[strspn(suffix, "0123456789")] != '\0') continue;
        if (fstatat(rotation->parent, entry->d_name, &archive, AT_SYMLINK_NOFOLLOW) != 0) {
            /* A matching probe is readable; an inaccessible inode cannot be the pending file. */
            if (errno == ENOENT || (has_probe && (errno == EACCES || errno == EPERM))) continue;
            result = -1;
            break;
        }
        if (log_same_file(&archive, pending)) {
            result = 1;
            break;
        }
    }
    error = errno;
    closedir(dir);
    errno = error;
    return result;
}

/* Recognize the empty destination if a worker stopped before moving the active name. */
static int log_remove_reservation(const struct log_rotation *rotation, const struct stat *pending) {
    struct stat reserved;
    am_bool_t placeholder;

    if (fstatat(rotation->staging, "reservation", &reserved, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT ? 0 : -1;
    }
    placeholder = pending != NULL && log_same_file(&reserved, pending);
    if (placeholder && unlinkat(rotation->staging, "pending", 0) != 0) return -1;
    if (unlinkat(rotation->staging, "reservation", 0) != 0) return -1;
    return placeholder;
}

/* A pending entry keeps the original inode or symlink reachable until publication. */
static int log_recover_rotation(const struct log_rotation *rotation) {
    struct stat pending, active, probe;
    int reservation, published;
    am_bool_t has_probe;

    /* A copy is published before truncation, so only its private link needs recovery. */
    if (log_remove_staged(rotation, "copy") != 0 || log_remove_staged(rotation, "archive-next") != 0) return -1;
    if (fstatat(rotation->staging, "pending", &pending, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT || log_remove_reservation(rotation, NULL) != 0) return -1;
        if (log_remove_staged(rotation, "archive") != 0) return -1;
        return log_remove_staged(rotation, "probe");
    }
    reservation = log_remove_reservation(rotation, &pending);
    if (reservation < 0) return -1;
    if (reservation > 0) return log_remove_staged(rotation, "probe");
    /* A previous worker may have restored the active name before it could remove pending. */
    if (fstatat(rotation->parent, rotation->name, &active, AT_SYMLINK_NOFOLLOW) == 0 &&
            log_same_file(&pending, &active)) {
        if (log_remove_pending(rotation) != 0) return -1;
        return log_remove_staged(rotation, "probe");
    }
    /* A matching probe means the agent has not started publication. */
    has_probe = fstatat(rotation->staging, "probe", &probe, AT_SYMLINK_NOFOLLOW) == 0;
    if (has_probe) {
        if (!log_same_file(&pending, &probe)) {
            return log_restore_pending(rotation);
        }
    } else if (errno != ENOENT) {
        return -1;
    }
    published = log_pending_is_archived(rotation, &pending, has_probe);
    if (published < 0) return -1;
    if (published) {
        if (log_remove_pending(rotation) != 0) return -1;
        return has_probe ? log_remove_staged(rotation, "probe") : 0;
    }
    if (log_publish_staged(rotation, "pending", &pending) == 0) {
        return log_remove_pending(rotation);
    }
    /* If the archive cannot be published, retry from the active name when it is still free. */
    return log_restore_pending(rotation);
}

static void log_recover_pending(const char *file_name) {
    struct log_rotation rotation = {-1, -1, -1, NULL, NULL};
    int result = log_open_rotation(&rotation, file_name, AM_FALSE, AM_FALSE);

    if ((result != 0 && errno != ENOENT) ||
            (result == 0 && log_recover_rotation(&rotation) != 0)) {
        fprintf(stderr, "log_file_write(): could not recover rotation for %s (error: %d)\n", file_name, errno);
    }
    log_close_rotation(&rotation);
}

#if defined(SOLARIS) || defined(UNIT_TEST)
static int log_copy_permissions(int source, int archive, const struct stat *snapshot) {
    struct stat target;
    int result;
#ifdef SOLARIS
    acl_t *acl = NULL;
    int error;

    /* Copy the Solaris ACL, including a trivial ACL that replaces inherited entries. */
    if (facl_get(source, 0, &acl) != 0) return -1;
#else
    (void) source;
#endif

    result = fstat(archive, &target);
    if (result == 0 && target.st_gid != snapshot->st_gid) {
        result = fchown(archive, (uid_t) -1, snapshot->st_gid);
    }
#ifdef SOLARIS
    if (acl != NULL) {
        if (result == 0) result = facl_set(archive, acl);
        error = errno;
        acl_free(acl);
        errno = error;
        return result;
    }
#endif
    if (result != 0) return -1;
    return fchmod(archive, snapshot->st_mode & 0777);
}

static int log_lock_external_file(int fd, short type) {
    struct flock lock = {0};
    int result;

    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    do {
        result = fcntl(fd, type == F_UNLCK ? F_SETLK : F_SETLKW, &lock);
    } while (result == -1 && errno == EINTR);
    return result;
}

/* Check the pathname after acquiring the lock in case the rotator replaced it. */
static int log_lock_external_writer(const char *file_name, int *file_handle, struct stat *snapshot) {
    struct stat active;

    for (;;) {
        if (*file_handle == -1) {
            *file_handle = open(file_name, O_WRONLY | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (*file_handle == -1) return -1;
        }
        if (fstat(*file_handle, snapshot) != 0) return -1;
        if (!S_ISREG(snapshot->st_mode)) {
            errno = EINVAL;
            return -1;
        }
        if (log_lock_external_file(*file_handle, F_WRLCK) != 0 || lstat(file_name, &active) != 0) return -1;
        if (log_same_file(snapshot, &active)) return 0;
        log_close_source(file_handle);
    }
}

int am_log_rotate_external(const char *file_name) {
    struct log_rotation rotation = {-1, -1, -1, NULL, NULL};
    struct stat original, current;
    int source = -1, replacement = -1, result = -1, error;

    if (file_name == NULL || file_name[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    if (log_open_rotation(&rotation, file_name, AM_TRUE, AM_TRUE) != 0 ||
            log_recover_rotation(&rotation) != 0 || log_remove_staged(&rotation, "replacement") != 0) goto done;

    source = openat(rotation.parent, rotation.name, O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (source == -1 || fstat(source, &original) != 0) goto done;
    if (!S_ISREG(original.st_mode) || original.st_uid != geteuid()) {
        errno = EPERM;
        goto done;
    }
    if (log_lock_external_file(source, F_WRLCK) != 0 || fstat(source, &original) != 0 ||
            fstatat(rotation.parent, rotation.name, &current, AT_SYMLINK_NOFOLLOW) != 0) goto done;
    if (!log_same_file(&original, &current)) {
        errno = EAGAIN;
        goto done;
    }
    if (original.st_size == 0) {
        result = 0;
        goto done;
    }

    replacement = openat(rotation.staging, "replacement", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (replacement == -1 || log_copy_permissions(source, replacement, &original) != 0 || fsync(replacement) != 0 ||
            linkat(rotation.parent, rotation.name, rotation.staging, "pending", 0) != 0 ||
            fstatat(rotation.staging, "pending", &current, AT_SYMLINK_NOFOLLOW) != 0) goto done;
    if (!log_same_file(&original, &current)) {
        log_remove_pending(&rotation);
        errno = EAGAIN;
        goto done;
    }
    if (linkat(rotation.staging, "pending", rotation.staging, "probe", 0) != 0) goto done;

    /* Once the new active file is visible, the original is recoverable from pending. */
    if (renameat(rotation.staging, "replacement", rotation.parent, rotation.name) != 0) goto done;
    result = log_recover_rotation(&rotation);

done:
    error = errno;
    if (replacement != -1) {
        close(replacement);
        log_remove_staged(&rotation, "replacement");
    }
    if (source != -1) close(source);
    log_close_rotation(&rotation);
    errno = error;
    return result;
}

static int log_check_copy_source(const struct log_rotation *rotation, int source, const struct stat *snapshot) {
    struct stat current, active;

    if (fstat(source, &current) != 0 ||
            fstatat(rotation->parent, rotation->name, &active, AT_SYMLINK_NOFOLLOW) != 0) return -1;
    if (!log_same_file(&active, snapshot) || current.st_size != snapshot->st_size ||
            current.st_nlink != 1 || current.st_mtime != snapshot->st_mtime ||
            current.st_ctime != snapshot->st_ctime) {
        errno = EAGAIN;
        return -1;
    }
    return 0;
}

/* Used only if linking the original is denied and it can be opened for reading. */
static int log_rotate_copy(const struct log_rotation *rotation, int source, const struct stat *snapshot) {
    struct stat current;
    int reader, archive = -1, result = -1, error;

    if (snapshot->st_nlink != 1) {
        errno = EINVAL;
        return -1;
    }
    reader = openat(rotation->parent, rotation->name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (reader == -1) return -1;
    if (fstat(reader, &current) != 0) goto done;
    if (!log_same_file(&current, snapshot)) {
        errno = EAGAIN;
        goto done;
    }

    archive = openat(rotation->staging, "copy", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (archive == -1) goto done;
    if (log_copy_permissions(reader, archive, snapshot) != 0 ||
            log_copy_snapshot(reader, archive, snapshot->st_size) != 0 || fsync(archive) != 0) goto done;
    /* Copy and truncate requires one writer. Keep the active file if it changed during rotation. */
    if (log_check_copy_source(rotation, source, snapshot) != 0 ||
            log_publish_staged(rotation, "copy", NULL) != 0 ||
            log_check_copy_source(rotation, source, snapshot) != 0) goto done;
    result = ftruncate(source, 0);

done:
    error = errno;
    if (archive != -1) {
        close(archive);
        if (log_remove_staged(rotation, "copy") != 0) {
            fprintf(stderr, "log_file_rotate(): could not clean staged copy for %s (error: %d)\n",
                    rotation->name, errno);
        }
    }
    close(reader);
    errno = error;
    return result;
}
#endif

static int log_rotate_staged(const char *file_name, int *file_handle, const struct stat *snapshot) {
    struct log_rotation rotation = {-1, -1, -1, NULL, NULL};
    struct stat entry, target, staged;
    int result = -1, error, reserved;

    if (log_open_rotation(&rotation, file_name, AM_TRUE, AM_FALSE) != 0 || log_recover_rotation(&rotation) != 0) goto done;
    if (fstatat(rotation.parent, rotation.name, &entry, AT_SYMLINK_NOFOLLOW) != 0 ||
            fstatat(rotation.parent, rotation.name, &target, 0) != 0) {
        if (errno == ENOENT) log_close_source(file_handle);
        goto done;
    }
    if (!log_same_file(&target, snapshot) ||
            (!S_ISLNK(entry.st_mode) && !log_same_file(&entry, snapshot))) {
        log_close_source(file_handle);
        errno = EAGAIN;
        goto done;
    }

    /* Verify hard-link support and permissions before moving the active name. */
    if (linkat(rotation.parent, rotation.name, rotation.staging, "probe", 0) != 0) {
#if defined(SOLARIS) || defined(UNIT_TEST)
        if (S_ISREG(entry.st_mode) && (errno == EPERM || errno == EACCES)) {
            result = log_rotate_copy(&rotation, *file_handle, snapshot);
            goto done;
        }
#endif
        if (errno == ENOENT) log_close_source(file_handle);
        goto done;
    }
    error = 0;
    if (fstatat(rotation.staging, "probe", &staged, AT_SYMLINK_NOFOLLOW) != 0) {
        error = errno;
    } else if (!log_same_file(&staged, &entry)) {
        error = EAGAIN;
    }
    if (error != 0) {
        unlinkat(rotation.staging, "probe", 0);
        errno = error;
        goto done;
    }

    /* A regular destination prevents a directory from being moved into staging. */
    reserved = openat(rotation.staging, "reservation", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (reserved == -1) goto done;
    close(reserved);
    if (linkat(rotation.staging, "reservation", rotation.staging, "pending", 0) != 0) goto done;

    /* Preserve the original inode or symlink, including for write-only logs. */
    if (renameat(rotation.parent, rotation.name, rotation.staging, "pending") != 0) {
        error = errno;
        if (log_recover_rotation(&rotation) != 0) {
            fprintf(stderr, "log_file_rotate(): retained pending rotation for %s (error: %d)\n", file_name, errno);
        }
        errno = error;
        log_close_source(file_handle);
        goto done;
    }
    log_close_source(file_handle);

    if (fstatat(rotation.staging, "pending", &staged, AT_SYMLINK_NOFOLLOW) != 0) {
        error = errno;
    } else if (!log_same_file(&staged, &entry)) {
        error = EAGAIN;
    } else if (unlinkat(rotation.staging, "reservation", 0) != 0) {
        error = errno;
    } else if (log_publish_staged(&rotation, "pending", &staged) == 0) {
        result = 0;
        error = 0;
    } else {
        error = errno;
    }
    /* Restore the active name only if it is free. Otherwise recover on the next open. */
    if ((result == 0 ? log_remove_pending(&rotation) : log_restore_pending(&rotation)) != 0) {
        fprintf(stderr, "log_file_rotate(): retained pending rotation for %s (error: %d)\n", file_name, errno);
    }
    errno = error;

done:
    log_close_rotation(&rotation);
    return result;
}

static int log_file_rotate(const char *file_name, int *file_handle) {
    char archive_name[LOG_ARCHIVE_NAME_SIZE];
    struct stat snapshot, active;

    if (file_fstat(*file_handle, &snapshot) != 0) {
        return -1;
    }
    if (!S_ISREG(snapshot.st_mode)) {
        errno = EINVAL;
        return -1;
    }
    if (stat(file_name, &active) != 0) {
        if (errno != ENOENT) return -1;
        log_close_source(file_handle);
        return 0;
    }
    if (!log_same_file(&active, &snapshot)) {
        log_close_source(file_handle);
        return 0;
    }

    for (unsigned int idx = 1; idx != 0; ++idx) {
        if (log_archive_name(archive_name, sizeof (archive_name), file_name, idx) != 0) {
            return -1;
        }
        if (log_archive_rename(file_name, archive_name) == 0) {
            log_close_source(file_handle);
            return 0;
        }
        if (errno == EEXIST) continue;
        if (errno == ENOENT) log_close_source(file_handle);
        if (errno != ENOSYS && errno != ENOTSUP && errno != EOPNOTSUPP && errno != EINVAL) {
            return -1;
        }
        return log_rotate_staged(file_name, file_handle, &snapshot);
    }
    return -1;
}
#endif

static void log_file_write(unsigned long instance_id, const char *data, unsigned int data_sz,
        struct log_files *f, struct log_file *file_cache, am_bool_t is_audit) {
    file_stat_struct st;
    uint64_t file_created, fsize;
    int32_t file_handle, max_size;
    const char *file_name;
    int status, stat_result = -1;

    if (ISINVALID(data) || !data_sz || file_cache == NULL) {
        return;
    }

    if (f != NULL && instance_id > 0) {
        file_name = is_audit ? f->name_audit : f->name_debug;
        max_size = is_audit ? f->max_size_audit : f->max_size_debug;
        file_created = is_audit ? file_cache->created_audit : file_cache->created_debug;
        file_handle = is_audit ? file_cache->file_audit : file_cache->file_debug;
    } else if (instance_id == 0 && ISVALID(default_log_path)) {
        file_name = default_log_path;
        max_size = DEFAULT_LOG_SIZE;
        file_created = file_cache->created_debug;
        file_handle = file_cache->file_debug;
    } else {
        /* invalid arguments */
        return;
    }

    if (ISINVALID(file_name)) {
        fprintf(stderr, "log_file_write(): invalid file name\n");
        return;
    }

#ifdef _WIN32
    uint64_t *shared_created = NULL;
    HANDLE locked_file = INVALID_HANDLE_VALUE;
    OVERLAPPED range = {0};
    if (log_handle->iis != NULL) {
        shared_created = instance_id == 0 ? &log_handle->area->default_log_created :
                (is_audit ? &f->created_audit : &f->created_debug);
    }
#endif

#if defined(SOLARIS) || (defined(UNIT_TEST) && !defined(_WIN32))
    if (max_size == AM_LOG_EXTERNAL_ROTATION) {
        stat_result = log_lock_external_writer(file_name, &file_handle, &st);
    } else
#endif
    {
#ifndef _WIN32
        if (file_handle != -1) {
            stat_result = file_fstat(file_handle, &st);
            if (stat_result == 0 && st.st_nlink == 0) {
                log_close_source(&file_handle);
            }
        }
#endif
        if (file_handle == -1) {
#ifdef _WIN32
            file_handle = file_open(file_name, AM_FALSE);
            if (file_handle == -1 && errno == EACCES) {
                /* Keep writing to logs for which the agent has no read permission. */
                file_handle = file_open(file_name, AM_TRUE);
            }
            if (file_handle != -1) {
                file_created = time(NULL);
            }
#else
            log_recover_pending(file_name);
            file_handle = file_open(file_name);
            if (file_handle != -1) {
                stat_result = file_fstat(file_handle, &st);
            }
#endif
        }
    }
    status = errno;
#ifdef _WIN32
    if (shared_created != NULL && file_handle != -1) {
        locked_file = (HANDLE) _get_osfhandle(file_handle);
        if (!lock_iis_log_file(locked_file, &range, file_name)) goto close_file;
    }
    if (file_handle != -1) stat_result = file_fstat(file_handle, &st);
#endif
    if (file_handle == -1 || stat_result != 0) {
        fprintf(stderr, "log_file_write(): failed to open log file %s: (error: %d/%d)\n",
                file_name, status, errno);
        goto close_file;
    }

    fsize = st.st_size;
#ifdef _WIN32
    /* All IIS writers use the same rotation timestamp for each destination. */
    if (shared_created != NULL) {
        if (*shared_created == 0) *shared_created = file_created;
        file_created = *shared_created;
    }
#else
    file_created = st.st_ctime;
#endif
    /* store file ctime in local cache entry */
    if (is_audit) {
        file_cache->created_audit = file_created;
    } else {
        file_cache->created_debug = file_created;
    }

    fsize += data_sz + sizeof (LOG_LINE_END) - 1;
    if (log_write_all(file_handle, data, data_sz) != 0 ||
            log_write_all(file_handle, LOG_LINE_END, sizeof (LOG_LINE_END) - 1) != 0 ||
            fsync(file_handle) != 0) {
        fprintf(stderr, "log_file_write(): failed to write log file %s (error: %d)\n", file_name, errno);
    } else if ((max_size > 0 && (fsize + 1024) > (uint64_t) max_size) ||
            (max_size == -1 && should_rotate_time(file_created))) {
        if (log_file_rotate(file_name, &file_handle) != 0) {
            fprintf(stderr, "log_file_write(): could not rotate log file %s (error: %d)\n", file_name, errno);
#ifdef _WIN32
        } else {
            file_created = time(NULL);
            if (shared_created != NULL) *shared_created = file_created;
            if (is_audit) {
                file_cache->created_audit = file_created;
            } else {
                file_cache->created_debug = file_created;
            }
#endif
        }
    }
#if defined(SOLARIS) || (defined(UNIT_TEST) && !defined(_WIN32))
    if (max_size == AM_LOG_EXTERNAL_ROTATION && log_lock_external_file(file_handle, F_UNLCK) != 0) {
        fprintf(stderr, "log_file_write(): failed to unlock log file %s: (error: %d)\n", file_name, errno);
        log_close_source(&file_handle);
    }
#elif defined(_WIN32)
    if (locked_file != INVALID_HANDLE_VALUE && !UnlockFileEx(locked_file, 0, 1, 0, &range)) {
        fprintf(stderr, "log_file_write(): cannot unlock %s (%lu)\n", file_name, GetLastError());
        goto close_file;
    }
#endif
    /* preserve file descriptor in local cache entry */
    if (is_audit) {
        file_cache->file_audit = file_handle;
    } else {
        file_cache->file_debug = file_handle;
    }
    return;

close_file:
    if (file_handle != -1) file_close(file_handle);
    if (is_audit) {
        file_cache->file_audit = -1;
    } else {
        file_cache->file_debug = -1;
    }
}

static struct log_file *get_cached_file(struct log_file *fc, unsigned long instance_id) {
    int i;
    /* lookup local-cached entry */
    if (instance_id == 0)
        return &fc[AM_MAX_INSTANCES];
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        struct log_file *file = &fc[i];
        if (file->instance_id == instance_id)
            return file;
    }
    /* cache does not contain an entry yet, create one now */
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        struct log_file *file = &fc[i];
        if (file->instance_id == 0) {
            file->instance_id = instance_id;
            return file;
        }
    }
    return NULL;
}

static void log_buffer_read(struct log_file *fc) {
    int i;
    struct log_files *file = NULL;
    struct log_file *file_cache;
    /* get log block to read from */
    struct log_block *block = get_read_block();
    if (block == NULL)
        return;

    file_cache = get_cached_file(fc, block->instance_id);
    if (file_cache == NULL)
        return;

    /* lookup file data for an instance id */
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        struct log_files *candidate = &log_handle->area->files[i];
        if (candidate->used && candidate->instance_id == block->instance_id) {
            file = candidate;
            break;
        }
    }

    if (file_write_enabled) {
        log_file_write(block->instance_id, block->data, (unsigned int) block->size, file, file_cache,
                (block->level & AM_LOG_LEVEL_AUDIT) != 0);
    }

    /* set done flag for this block */
    block->done_read = 1;
    for (;;) {
        /* try and get the right to move the cursor */
        uint32_t index = log_handle->queue->read_end;
        block = log_handle->blocks + index;
        if (AM_ATOMIC_CAS_32(&block->done_read, 0, 1) != 1) {
            /* some other thread has already moved cursor for us or we have
             * reached as far as it possible for us to move the cursor
             */
            break;
        }
        /* move cursor forward */
        AM_ATOMIC_CAS_32(&log_handle->queue->read_end, block->next, index);
        /* signal availability for more space */
        if (block->prev == log_handle->queue->write_start)
            set_event(log_handle->log_buffer_available);
    }
}

static void log_file_cache_close(struct log_file *fc) {
    int i;
    for (i = 0; i < AM_MAX_INSTANCES + 1; i++) {
        struct log_file *file = &fc[i];
        if (file->file_audit != -1)
            file_close(file->file_audit);
        if (file->file_debug != -1)
            file_close(file->file_debug);
    }
}

static void *am_log_worker(void *arg) {
    int i;

    /* local open file descriptor cache; last entry reserved for instanceid 0 */
    struct log_file *fc = malloc(sizeof (struct log_file) * (AM_MAX_INSTANCES + 1));
    if (fc == NULL)
        return NULL;
    
    /* reset local open file descriptor cache */
    for (i = 0; i < AM_MAX_INSTANCES + 1; i++) {
        struct log_file *file = &fc[i];
        file->instance_id = 0;
        file->created_debug = file->created_audit = 0;
        file->file_debug = file->file_audit = -1;
    }
    /* log file writer loop */
    for (;;) {
        if (log_handle == NULL || log_handle->area == NULL) {
            log_file_cache_close(fc);
            free(fc);
            return NULL;
        }
        if (AM_ATOMIC_ADD_32(&log_handle->queue->stop, 0) > 0) {
#ifdef _WIN32
            /* IIS owns this queue. Finish pending writes before unloading the module. */
            if (log_handle->iis == NULL || log_handle->queue->read_start == log_handle->queue->write_end)
#endif
                break;
        }
        log_buffer_read(fc);
    }
    AM_ATOMIC_SWAP_32(&log_handle->queue->owner, 0);
    log_file_cache_close(fc);
    free(fc);
    return NULL;
}

am_bool_t is_process_running(unsigned long pid) {
#ifdef _WIN32
    HANDLE proc;
    DWORD exitcode = 0;
    if (pid == 0)
        return AM_TRUE;
    proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (proc == NULL)
        return GetLastError() == ERROR_ACCESS_DENIED;
    GetExitCodeProcess(proc, &exitcode);
    CloseHandle(proc);
    return exitcode == STILL_ACTIVE;
#else
    return AM_TRUE;
#endif
}

static void log_worker_register(int lock) {
    uint32_t pid = getpid();
#ifdef _WIN32
    if (log_handle->iis != NULL) return;
#endif
    if (lock)
        log_mutex_lock(LOG_MUTEX);
    if (log_handle->queue->owner == 0 || (log_handle->queue->owner != pid &&
            !is_process_running(log_handle->queue->owner))) {

        /* register & start log-writer thread in this process */
        log_handle->queue->stop = 0;
        log_handle->queue->owner = pid;

        AM_THREAD_CREATE(log_handle->worker, am_log_worker, NULL);

        /* and all the rest of worker threads */
        am_restart_workers();
    }
    if (lock)
        log_mutex_unlock(LOG_MUTEX);
}

#ifndef _WIN32
static void log_mutex_init(am_mutex_t *mutex) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(mutex, &attr);
    pthread_mutexattr_destroy(&attr);
}
#endif

static void log_queue_init(struct log_queue *queue, struct log_block *blocks, uint32_t count) {
    uint32_t i;
    for (i = 0; i < count; i++) {
        blocks[i].prev = i == 0 ? count - 1 : i - 1;
        blocks[i].next = i + 1 == count ? 0 : i + 1;
    }
    queue->write_end = queue->write_start = 1;
}

#ifdef _WIN32
static void close_iis_log_mutexes(void) {
    for (int i = 0; i < 3; i++) {
        if (log_handle->mutex[i]->shared != NULL) CloseHandle(log_handle->mutex[i]->shared);
    }
}
#endif

/* Initialise the shared settings before publishing the logger. IIS keeps its queue
 * and notification events in each worker, while the other Windows server path
 * elects a writer for a shared queue. The Windows initialization mutex protects
 * mapping setup through the publication of the initialized header. */
#ifdef _WIN32
int am_log_init_worker(int id, am_bool_t iis) {
#else
int am_log_init(int id) {
    const am_bool_t iis = AM_FALSE;
#endif
    am_bool_t opened = AM_FALSE;
    size_t area_size = sizeof(struct log_buffer);

#define AM_LOG_EVENT_AVAILABLE      AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_avlb_ev"
#define AM_LOG_EVENT_FILL           AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_fill_ev"
#define AM_LOG_INIT_MUTEX           AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_init"
#define AM_IIS_LOG_MUTEX            AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_iis_init"
#define AM_IIS_LOG_STATE            AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_iis_state"
#ifdef __sun
#define AM_LOG_SHM_NAME_INT         "/" AM_LOG_SHM_NAME "_s"
#else
#define AM_LOG_SHM_NAME_INT         AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_s"
#endif

    if (log_handle != NULL) return AM_SUCCESS;

    memset(&default_log_path[0], 0, sizeof(default_log_path));

#ifndef _WIN32

    uint64_t disk_size = get_disk_free_space(
#if defined(LINUX)
            "/dev/shm/"
#elif defined(__sun)   
            "/tmp/"
#else
            "/"
#endif
            , NULL);
    if (sizeof (struct log_buffer) > disk_size) {
        fprintf(stderr, "am_log_init() free disk space on the system is only %"PR_L64" bytes, required %ld bytes\n",
                disk_size, sizeof (struct log_buffer));
        return AM_ENOSPC;
    }
#endif

    log_handle = (struct am_shared_log *) calloc(1, sizeof (struct am_shared_log));
    if (log_handle == NULL) {
        return AM_ENOMEM;
    }

#ifndef UNIT_TEST
#define DEFAULT_AGENT_LOG_FILE "agent.log"
#ifdef _WIN32
    HMODULE hm = NULL;
    void *caller = _ReturnAddress();
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR) caller, &hm) &&
            GetModuleFileNameA(hm, default_log_path, sizeof (default_log_path) - 1) > 0) {
        PathRemoveFileSpecA(default_log_path);
        strcat(default_log_path, "\\..\\log\\"DEFAULT_AGENT_LOG_FILE);
    }
#else
    Dl_info info;
    if (dladdr(
#ifdef AIX
            (void*) *((ulong *) & am_log_init)
#else
            (void *) &am_log_init
#endif
            , &info)) {
        snprintf(default_log_path, sizeof (default_log_path),
                "%s/../log/"DEFAULT_AGENT_LOG_FILE, dirname((char *) info.dli_fname));
    }
#endif
    char *env = getenv("AM_DEFAULT_LOG_LEVEL");
    if (ISVALID(env)) {
        if (strncasecmp(env, "all", 3) == 0 || strcasecmp(env, "debug") == 0) {
            default_log_level = AM_LOG_LEVEL_DEBUG;
        } else if (strcasecmp(env, "error") == 0) {
            default_log_level = AM_LOG_LEVEL_ERROR;
        } else if (strcasecmp(env, "info") == 0) {
            default_log_level = AM_LOG_LEVEL_INFO;
        } else if (strcasecmp(env, "message") == 0 || strcasecmp(env, "warning") == 0) {
            default_log_level = AM_LOG_LEVEL_WARNING;
        }
    }
    char *write_env = getenv("AM_LOG_WRITE_DISABLE");
    if (ISVALID(write_env)) {
        file_write_enabled = AM_FALSE;
    } else {
        file_write_enabled = AM_TRUE;
    }
#endif

    log_handle->mutex[LOG_MUTEX] = (struct log_mutex *) calloc(1, sizeof (struct log_mutex));
    log_handle->mutex[LOG_URL_MUTEX] = (struct log_mutex *) calloc(1, sizeof (struct log_mutex));
    log_handle->mutex[LOG_INIT_MUTEX] = (struct log_mutex *) calloc(1, sizeof (struct log_mutex));
    if (log_handle->mutex[LOG_MUTEX] == NULL || log_handle->mutex[LOG_URL_MUTEX] == NULL ||
            log_handle->mutex[LOG_INIT_MUTEX] == NULL) {
        AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
                log_handle->mutex[LOG_INIT_MUTEX], log_handle);
        log_handle = NULL;
        return AM_ENOMEM;
    }

    log_handle->mutex[LOG_MUTEX]->pid = log_handle->mutex[LOG_URL_MUTEX]->pid =
            log_handle->mutex[LOG_INIT_MUTEX]->pid = getpid();

    for (int i = 0; i < 3; i++) {
#ifdef _WIN32
        InitializeCriticalSection(&log_handle->mutex[i]->lock);
#else
        log_mutex_init(&log_handle->mutex[i]->lock);
#endif
    }

#ifdef _WIN32
    if (iis) area_size = offsetof(struct log_buffer, blocks);
#endif
    log_handle->area_size = page_size(area_size);

#ifdef _WIN32

    am_win_access_t access;
    am_win_security_t mapping_security = {0};
    am_win_security_t event_security = {0};
    am_win_security_t mutex_security = {0};
    HANDLE init_mutex = NULL;
    BOOL mapping_opened;
    DWORD error = am_win_access_init(&access);

    if (error == ERROR_SUCCESS) {
        error = am_win_security_init(&mapping_security, &access, AM_WIN_MAPPING_ACCESS);
    }
    if (error == ERROR_SUCCESS) {
        error = am_win_security_init(&event_security, &access, AM_WIN_EVENT_ACCESS);
    }
    if (error == ERROR_SUCCESS) {
        error = am_win_security_init(&mutex_security, &access, SYNCHRONIZE);
    }
    /* Keep this mutex until the settings are ready for a worker attaching to the mapping. */
    if (error == ERROR_SUCCESS) {
        init_mutex = am_win_shared_mutex(get_global_name(iis ? AM_IIS_LOG_MUTEX : AM_LOG_INIT_MUTEX, id),
                &mutex_security, NULL);
        if (init_mutex == NULL) error = GetLastError();
    }
    if (error == ERROR_SUCCESS) {
        /* Reopen an existing mapping with the same DACL as a newly created one.
         * The view is still private to initialization until the header is ready. */
        log_handle->mapping = am_win_shared_mapping(INVALID_HANDLE_VALUE, log_handle->area_size,
                get_global_name(iis ? AM_IIS_LOG_STATE : AM_LOG_SHM_NAME_INT, id), &mapping_security, &mapping_opened);
        if (log_handle->mapping == NULL) error = GetLastError();
    }
    if (error == ERROR_SUCCESS) {
        log_handle->area = (struct log_buffer *) MapViewOfFile(
                log_handle->mapping, AM_WIN_MAPPING_ACCESS, 0, 0, area_size);
        if (log_handle->area == NULL) error = GetLastError();
    }
    if (error == ERROR_SUCCESS) {
        /* A private IIS queue must never consume another worker's event signals.
         * Named events are only needed by the shared-queue Windows mode. */
        log_handle->log_buffer_available = create_named_event(
                iis ? NULL : get_global_name(AM_LOG_EVENT_AVAILABLE, id), &event_security);
        if (log_handle->log_buffer_available == NULL) error = GetLastError();
    }
    if (error == ERROR_SUCCESS) {
        log_handle->log_buffer_filled = create_named_event(
                iis ? NULL : get_global_name(AM_LOG_EVENT_FILL, id), &event_security);
        if (log_handle->log_buffer_filled == NULL) error = GetLastError();
    }

    if (error == ERROR_SUCCESS && iis) {
        static const char *names[] = {
            AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_iis_settings",
            NULL, /* URL validation uses atomics across IIS workers. */
            AM_GLOBAL_PREFIX AM_LOG_SHM_NAME "_iis_instance_init"
        };
        /* Kernel mutexes protect shared settings and recover from a terminated owner.
         * File I/O is coordinated separately when a worker opens its destination. */
        for (int i = 0; i < sizeof(names) / sizeof(*names); i++) {
            if (names[i] == NULL) continue;
            HANDLE mutex = am_win_shared_mutex(get_global_name(names[i], id), &mutex_security, NULL);
            if (mutex == NULL) {
                error = GetLastError();
                break;
            }
            log_handle->mutex[i]->shared = mutex;
            ReleaseMutex(mutex);
        }
        if (error == ERROR_SUCCESS) {
            log_handle->iis = calloc(1, sizeof(*log_handle->iis));
            if (log_handle->iis == NULL) error = ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    am_win_security_destroy(&mutex_security);
    am_win_security_destroy(&event_security);
    am_win_security_destroy(&mapping_security);
    am_win_access_destroy(&access);
    if (error != ERROR_SUCCESS) {
        fprintf(stderr, "am_log_init() cannot open secured log objects (%lu)\n", error);
        close_event(&log_handle->log_buffer_available);
        close_event(&log_handle->log_buffer_filled);
        close_iis_log_mutexes();
        if (log_handle->area != NULL) UnmapViewOfFile(log_handle->area);
        if (log_handle->mapping != NULL) CloseHandle(log_handle->mapping);
        if (init_mutex != NULL) {
            ReleaseMutex(init_mutex);
            CloseHandle(init_mutex);
        }
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_URL_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_INIT_MUTEX]->lock);
        AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
                log_handle->mutex[LOG_INIT_MUTEX], log_handle);
        log_handle = NULL;
        return AM_SHM_ERROR;
    }
    opened = mapping_opened && log_handle->area->initialized;

#else

    log_handle->mapping = shm_open(get_global_name(AM_LOG_SHM_NAME_INT, id),
            O_CREAT | O_EXCL | O_RDWR, 0666);
    if (log_handle->mapping == -1 && errno != EEXIST) {
        fprintf(stderr, "am_log_init() shm_open failed (%d)\n", errno);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_URL_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_INIT_MUTEX]->lock);
        AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
                log_handle->mutex[LOG_INIT_MUTEX], log_handle);
        log_handle = NULL;
        return AM_SHM_ERROR;
    }
    if (log_handle->mapping == -1) {
        log_handle->mapping = shm_open(get_global_name(AM_LOG_SHM_NAME_INT, id), O_RDWR, 0666);
        if (log_handle->mapping == -1) {
            fprintf(stderr, "am_log_init() shm_open failed (%d)\n", errno);
            AM_MUTEX_DESTROY(&log_handle->mutex[LOG_MUTEX]->lock);
            AM_MUTEX_DESTROY(&log_handle->mutex[LOG_URL_MUTEX]->lock);
            AM_MUTEX_DESTROY(&log_handle->mutex[LOG_INIT_MUTEX]->lock);
            AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
                    log_handle->mutex[LOG_INIT_MUTEX], log_handle);
            log_handle = NULL;
            return AM_SHM_ERROR;
        }
        opened = AM_TRUE;
    } else if (ftruncate(log_handle->mapping, log_handle->area_size) == -1) {
        fprintf(stderr, "am_log_init() ftruncate failed (%d)\n", errno);
        close(log_handle->mapping);
        shm_unlink(get_global_name(AM_LOG_SHM_NAME_INT, id));
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_URL_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_INIT_MUTEX]->lock);
        AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
                log_handle->mutex[LOG_INIT_MUTEX], log_handle);
        log_handle = NULL;
        return AM_SHM_ERROR;
    }

    log_handle->area = mmap(NULL, log_handle->area_size,
            PROT_READ | PROT_WRITE, MAP_SHARED, log_handle->mapping, 0);
    if (log_handle->area == MAP_FAILED) {
        fprintf(stderr, "am_log_init() mmap failed (%d)\n", errno);
        close(log_handle->mapping);
        shm_unlink(get_global_name(AM_LOG_SHM_NAME_INT, id));
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_URL_MUTEX]->lock);
        AM_MUTEX_DESTROY(&log_handle->mutex[LOG_INIT_MUTEX]->lock);
        AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
                log_handle->mutex[LOG_INIT_MUTEX], log_handle);
        log_handle = NULL;
        return AM_SHM_ERROR;
    }

#endif

    /* The first process initializes the shared layout. Attachers preserve its
     * routing settings, URL index and pending records. */
    if (!opened) {
        memset(log_handle->area, 0, area_size);

#ifndef _WIN32
        log_handle->log_buffer_available = create_named_event(NULL, &log_handle->area->sem[0]);
        log_handle->log_buffer_filled = create_named_event(NULL, &log_handle->area->sem[1]);
#endif

        if (!iis) log_queue_init(&log_handle->area->queue, log_handle->area->blocks, AM_LOG_QUEUE_SIZE);
        for (int i = 0; i < AM_MAX_INSTANCES; i++) {
            struct log_files *f = &log_handle->area->files[i];
            f->used = AM_FALSE;
            f->instance_id = 0;
            f->level_debug = f->level_audit = AM_LOG_LEVEL_NONE;
            f->max_size_debug = f->max_size_audit = 0;
        }
    }

    log_handle->queue = &log_handle->area->queue;
    log_handle->blocks = log_handle->area->blocks;
#ifdef _WIN32
    /* The IIS queue is ready before the writer starts and stays private through shutdown. */
    if (iis) {
        log_handle->queue = &log_handle->iis->queue;
        log_handle->blocks = log_handle->iis->blocks;
        log_queue_init(log_handle->queue, log_handle->blocks, IIS_LOG_QUEUE_SIZE);
    }
    log_handle->area->initialized = TRUE;
    ReleaseMutex(init_mutex);
    CloseHandle(init_mutex);
    if (iis) {
        log_handle->queue->owner = getpid();
        AM_THREAD_CREATE(log_handle->worker, am_log_worker, NULL);
        if (log_handle->worker == NULL) {
            log_handle->queue->owner = 0;
            am_log_shutdown(id);
            return AM_ERROR;
        }
        return AM_SUCCESS;
    }
#endif

    log_worker_register(AM_TRUE);
    return AM_SUCCESS;
}

#ifdef _WIN32
int am_log_init(int id) {
    return am_log_init_worker(id, AM_FALSE);
}

int am_log_is_iis_worker(void) {
    return log_handle != NULL && log_handle->iis != NULL;
}
#endif

/**
 * This function simply returns true or false depending on whether "level" specifies we
 * need to log given the logger level settings for this instance.  Note that the function
 * should return an am_bool_t, but because of a circular dependency between am.h (which
 * defines that type) and log.h (which needs that type), I'm changing it to "int".
 */
int perform_logging(unsigned long instance_id, int level) {
    int i;
    int32_t log_level = AM_LOG_LEVEL_NONE;
    int32_t audit_level = AM_LOG_LEVEL_NONE;

#ifdef UNIT_TEST
    if (instance_id == 0) {
        return AM_TRUE;
    }
#endif

    /* We simply cannot log if the shared memory segment is not initialised */
    if (log_handle == NULL || log_handle->area == NULL) {
        return AM_FALSE;
    }

    if (instance_id == 0) {
        log_level = default_log_level;
    } else {
        if (log_mutex_trylock(LOG_MUTEX) == AM_SUCCESS) {

            for (i = 0; i < AM_MAX_INSTANCES; i++) {
                if (log_handle->area->files[i].instance_id == instance_id) {
                    log_level = log_handle->area->files[i].level_debug;
                    audit_level = log_handle->area->files[i].level_audit;
                    break;
                }
            }

            log_mutex_unlock(LOG_MUTEX);

        } else {
            /* No lock can be acquired - try to use earlier cached version */
            for (i = 0; i < AM_MAX_INSTANCES; i++) {
                if (log_level_cache[i].instance_id == instance_id) {
                    log_level = log_level_cache[i].level_debug;
                    audit_level = log_level_cache[i].level_audit;
                    break;
                }
            }
        }
    }

    /* Do not log in the following cases:
     *
     * requested log level is set to LEVEL_NONE
     *  or
     * selected (in a configuration) log level is LEVEL_NONE and requested log level is not LEVEL_AUDIT
     *  or
     * selected audit level is LEVEL_NONE and requested log level is LEVEL_AUDIT
     */
    if (level == AM_LOG_LEVEL_NONE ||
            (log_level == AM_LOG_LEVEL_NONE && (level & AM_LOG_LEVEL_AUDIT) != AM_LOG_LEVEL_AUDIT) ||
            (audit_level == AM_LOG_LEVEL_NONE && (level & AM_LOG_LEVEL_AUDIT) == AM_LOG_LEVEL_AUDIT)) {
        return AM_FALSE;
    }

    /* In case requested log level is not LEVEL_AUDIT (as we must log audit message in case we
     * got past the previous check) and its not LEVEL_ALWAYS (which must be logged too)
     * and requested log level is "higher" than selected log level according to
     * "DEBUG > INFO > WARNING > ERROR" schema - do not log.
     */
    if ((level & AM_LOG_LEVEL_AUDIT) != AM_LOG_LEVEL_AUDIT &&
            (level & AM_LOG_LEVEL_ALWAYS) != AM_LOG_LEVEL_ALWAYS && level > log_level) {
        return AM_FALSE;
    }

    return AM_TRUE;
}

/**
 * This routine is primarily responsible for all logging within this application.
 *   instance_id: the instance that has something to log
 *   level: the level we want to log at, see constants AM_LOG_LEVEL_* in am.h
 *   header: a header consisting of various time information and the current logging level as a string
 *   header_sz: header string length
 *   format: the printf style format string telling us about the variadic arguments
 *   args: the variadic arguments themselves.
 *
 * Normally, this routine logs into a block of shared memory, which is subsequently written to a file.
 * However if we're running a unit test, this block of memory won't have been set up, even though we
 * would still like to log something somewhere.  If test cases ensure that instance_id is set to zero,
 * then logging messages are written to the standard error.
 *
 * Note that if you're calling this function from one of the macros in log.h, then the function
 * perform_logging will already have been called.  If you're not, then consider calling that function
 * first as it will save you a lot of work figuring out you didn't really want to log a message at
 * your current logging level.
 */
void am_log_write(unsigned long instance_id, int level, const char* header, int header_sz,
        const char *format, ...) {
    va_list args;
    struct log_block *block;

#ifdef UNIT_TEST
    /**
     * An instance id of zero indicates that we are running in unit test mode, shared memory is not
     * initialised and so our only option, if we want to log, is to write to the standard error.
     * Note that we ALWAYS log, no matter what the level.
     */
    if (instance_id == 0) {
        va_start(args, format);
        fprintf(stderr, "%s", header);
        vfprintf(stderr, format, args);
        fputs("\n", stderr);
        va_end(args);
        return;
    }
#endif

    if (log_handle == NULL || log_handle->area == NULL || header_sz <= 0) {
        return;
    }

    /* get the log block to write to */
    block = get_write_block();
    if (block == NULL)
        return;

    /* copy header into the bucket */
    if (strncpy(block->data, header, AM_LOG_MESSAGE_SIZE - 1) != NULL) {
        va_start(args, format);
        /* and the rest of the message */
        block->size = vsnprintf(block->data + header_sz,
                AM_LOG_MESSAGE_SIZE - header_sz, format, args) + header_sz;
        if (block->size >= AM_LOG_MESSAGE_SIZE) {
            block->size = AM_LOG_MESSAGE_SIZE - 1;
        }
        block->data[block->size] = '\0';
        va_end(args);
    }

    block->instance_id = instance_id;
    block->level = level;

    /* push the block back into the queue ready to be consumed */

    /* set done flag for this block */
    block->done_write = 1;
    for (;;) {
        if (log_handle == NULL || log_handle->area == NULL ||
                AM_ATOMIC_ADD_32(&log_handle->queue->stop, 0) > 0)
            break;
        /* try and get the right to move the cursor */
        uint32_t index = log_handle->queue->write_end;
        block = log_handle->blocks + index;
        if (AM_ATOMIC_CAS_32(&block->done_write, 0, 1) != 1) {
            /* some other thread has already moved cursor for us or we have
             * reached as far as it possible for us to move the cursor
             */
            break;
        }

        /* move cursor forward */
        AM_ATOMIC_CAS_32(&log_handle->queue->write_end, block->next, index);

        /* signal availability of more data */
        if (block->prev == log_handle->queue->read_start)
            set_event(log_handle->log_buffer_filled);
    }
}

void am_log_shutdown(int id) {
    if (log_handle == NULL || log_handle->area == NULL) {
        return;
    }

    if (AM_ATOMIC_ADD_32(&log_handle->queue->owner, 0) == getpid()) {
        AM_ATOMIC_SWAP_32(&log_handle->queue->stop, 1);
        set_event(log_handle->log_buffer_filled);
        AM_THREAD_JOIN(log_handle->worker);
#ifdef _WIN32
        CloseHandle(log_handle->worker);
#endif
    }

    close_event(&log_handle->log_buffer_filled);
    close_event(&log_handle->log_buffer_available);

#ifdef _WIN32
    UnmapViewOfFile(log_handle->area);
    CloseHandle(log_handle->mapping);
    close_iis_log_mutexes();
    am_free(log_handle->iis);
#else
    munmap(log_handle->area, log_handle->area_size);
    close(log_handle->mapping);
    shm_unlink(get_global_name(AM_LOG_SHM_NAME_INT, id));
#endif

    AM_MUTEX_DESTROY(&log_handle->mutex[LOG_MUTEX]->lock);
    AM_MUTEX_DESTROY(&log_handle->mutex[LOG_URL_MUTEX]->lock);
    AM_MUTEX_DESTROY(&log_handle->mutex[LOG_INIT_MUTEX]->lock);
    AM_FREE(log_handle->mutex[LOG_MUTEX], log_handle->mutex[LOG_URL_MUTEX],
            log_handle->mutex[LOG_INIT_MUTEX], log_handle);
    log_handle = NULL;
}

int am_log_cleanup(int id) {
#ifdef _WIN32
    /* on windows, logger shared memory is mapped into the page file, and not deleted */
#else
    if (shm_unlink(get_global_name(AM_LOG_SHM_NAME_INT, id))) {
        if (errno != ENOENT)
            return AM_ERROR;
    }
#endif
    return AM_SUCCESS;
}

void am_log_register_instance(unsigned long instance_id, const char *debug_log, int log_level, int log_size,
        const char *audit_log, int audit_level, int audit_size, const char *config_file) {
    int i, exist = AM_NOT_FOUND;
    struct log_files *f;

    if (log_handle == NULL || log_handle->area == NULL ||
            instance_id == 0 || ISINVALID(debug_log) || ISINVALID(audit_log)) {
        return;
    }
#ifdef _WIN32
    if (ISVALID(config_file) && strlen(config_file) >= AM_BOOTSTRAP_PATH_SIZE) {
        AM_LOG_ERROR(instance_id, "bootstrap path exceeds %u bytes", (unsigned) AM_BOOTSTRAP_PATH_SIZE - 1);
        return;
    }
#endif

    log_mutex_lock(LOG_MUTEX);
#ifdef _WIN32
    log_worker_register(AM_FALSE);
#endif

    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        f = &log_handle->area->files[i];
        if (f->instance_id == instance_id) {
            exist = AM_SUCCESS;
            break;
        }
    }
    if (exist == AM_NOT_FOUND) {
        for (i = 0; i < AM_MAX_INSTANCES; i++) {
            f = &log_handle->area->files[i];
            if (!f->used) {
                f->instance_id = instance_id;
                strncpy(f->name_debug, debug_log, sizeof (f->name_debug) - 1);
                strncpy(f->name_audit, audit_log, sizeof (f->name_audit) - 1);
                f->used = AM_TRUE;
                f->max_size_debug = log_size > 0 && log_size < DEFAULT_LOG_SIZE ? DEFAULT_LOG_SIZE : log_size;
                f->max_size_audit = audit_size > 0 && audit_size < DEFAULT_LOG_SIZE ? DEFAULT_LOG_SIZE : audit_size;
                f->level_debug = log_level;
                f->level_audit = audit_level;

                /* Update local log level cache */
                log_level_cache[i].instance_id = instance_id;
                log_level_cache[i].level_debug = f->level_debug;
                log_level_cache[i].level_audit = f->level_audit;

#define AM_LOG_HEADER "\r\n\r\n\t######################################################\r\n\t# %-51s#\r\n\t# Version: %-42s#\r\n\t# %-51s#\r\n\t# Container: %-40s#\r\n\t# Build date: %s %-27s#\r\n\t######################################################\r\n"

                AM_LOG_ALWAYS(instance_id, AM_LOG_HEADER, DESCRIPTION, VERSION,
                        VERSION_VCS, CONTAINER, __DATE__, __TIME__);

                /* This is an unknown instance - set it to uninitialized state */
                am_agent_init_set_value(instance_id, AM_UNKNOWN);
                break;
            }
        }

        /* register instance in valid-url-index table */
        if (ISVALID(config_file)) {
#ifdef _WIN32
            am_bool_t iis = TO_BOOL(log_handle->iis != NULL);
            if (!iis)
#endif
                log_mutex_lock(LOG_URL_MUTEX);
            for (i = 0; i < AM_MAX_INSTANCES; i++) {
                struct valid_url *vf = &log_handle->area->valid[i];
                if (vf->instance_id == 0) {
                    vf->url_index = 0;
                    vf->running = 0;
                    vf->last = am_url_validator_now();
                    strncpy(vf->config_path, config_file, sizeof (vf->config_path) - 1);
#ifdef _WIN32
                    if (iis) {
                        /* Publish the immutable bootstrap path to other IIS workers. */
                        InterlockedExchange((volatile LONG *) &vf->instance_id, (LONG) instance_id);
                    } else
#endif
                        vf->instance_id = instance_id;
                    break;
                }
            }
#ifdef _WIN32
            if (!iis)
#endif
                log_mutex_unlock(LOG_URL_MUTEX);
        }
    } else {
        /* update instance logging level configuration */
        f->max_size_debug = log_size > 0 && log_size < DEFAULT_LOG_SIZE ? DEFAULT_LOG_SIZE : log_size;
        f->max_size_audit = audit_size > 0 && audit_size < DEFAULT_LOG_SIZE ? DEFAULT_LOG_SIZE : audit_size;
        f->level_debug = log_level;
        f->level_audit = audit_level;
        
        /* update local log level cache */
        log_level_cache[i].instance_id = instance_id;
        log_level_cache[i].level_debug = f->level_debug;
        log_level_cache[i].level_audit = f->level_audit;
    }

    log_mutex_unlock(LOG_MUTEX);
}

/***************************************************************************/

uint64_t am_url_validator_now(void) {
#ifdef _WIN32
    if (am_log_is_iis_worker()) return GetTickCount64() / 1000;
#endif
    return time(NULL);
}

static unsigned long registered_url_instance(struct valid_url *vf) {
#ifdef _WIN32
    if (am_log_is_iis_worker())
        return (unsigned long) InterlockedCompareExchange((volatile LONG *) &vf->instance_id, 0, 0);
#endif
    return vf->instance_id;
}

static struct valid_url *find_valid_url(unsigned long instance_id) {
    if (instance_id == 0) return NULL;
    for (int i = 0; i < AM_MAX_INSTANCES; i++) {
        struct valid_url *vf = &log_handle->area->valid[i];
        if (registered_url_instance(vf) == instance_id) return vf;
    }
    return NULL;
}

#ifdef _WIN32
/* The high word identifies the lease and its deadline. The low word selects
 * a committed URL buffer and identifies the publication stored in it. */
#define IIS_URL_LEASE_SECONDS 30
/* Keep renewing for one additional lease interval beyond the network deadline. */
#define IIS_URL_PROBE_HEARTBEAT_SECONDS (AM_IIS_URL_PROBE_TIMEOUT_MS / 1000 + IIS_URL_LEASE_SECONDS)
#define IIS_URL_SLOT_BIT UINT32_C(0x80000000)
#define IIS_URL_LEASE_RELEASED UINT32_C(0x80000000)
#define IIS_URL_LEASE_TIME_MASK (IIS_URL_LEASE_RELEASED - 1)

static uint64_t read_url_state(volatile LONG64 *value) {
    return (uint64_t) InterlockedCompareExchange64(value, 0, 0);
}

static am_bool_t change_url_state(volatile LONG64 *value, uint64_t old, uint64_t next) {
    return TO_BOOL((uint64_t) InterlockedCompareExchange64(value, (LONG64) next, (LONG64) old) == old);
}

static am_bool_t change_iis_url(struct valid_url *vf, uint64_t old, uint32_t token, uint32_t selection) {
    return change_url_state(&vf->iis_state, old, ((uint64_t) token << 32) | selection);
}

static uint32_t iis_url_remaining(uint32_t token, uint64_t now) {
    uint32_t remaining = (token - (uint32_t) now) & IIS_URL_LEASE_TIME_MASK;
    return remaining < IIS_URL_LEASE_RELEASED / 2 ? remaining : 0;
}

static uint32_t iis_url_deadline(uint32_t previous, uint64_t now, am_bool_t takeover) {
    /* Keep tokens distinct even when a lease is released and reclaimed in the same second. */
    uint32_t remaining = previous == 0 ? 0 : iis_url_remaining(previous, now);
    uint32_t seconds = remaining >= IIS_URL_LEASE_SECONDS ? remaining + takeover : IIS_URL_LEASE_SECONDS;
    uint32_t deadline = (uint32_t) (now + seconds) & IIS_URL_LEASE_TIME_MASK;
    return deadline != 0 ? deadline : 1;
}

static am_bool_t iis_url_active(uint32_t token, uint64_t now) {
    return TO_BOOL(token != 0 && (token & IIS_URL_LEASE_RELEASED) == 0 && iis_url_remaining(token, now) != 0);
}

static struct iis_url_owner *iis_url_owner(struct valid_url *vf) {
    return &log_handle->iis->owners[vf - log_handle->area->valid];
}

/* Serialise local tasks and their counters without holding a cross-process mutex. */
static void lock_iis_urls(void) {
    AM_MUTEX_LOCK(&log_handle->mutex[LOG_URL_MUTEX]->lock);
}

static void unlock_iis_urls(void) {
    AM_MUTEX_UNLOCK(&log_handle->mutex[LOG_URL_MUTEX]->lock);
}

static am_bool_t extend_iis_url(struct valid_url *vf, struct iis_url_owner *owner,
        uint64_t state, uint64_t now) {
    uint32_t token = iis_url_deadline(owner->token, now, AM_FALSE);
    if (!change_iis_url(vf, state, token, (uint32_t) state)) return AM_FALSE;
    owner->token = token;
    return AM_TRUE;
}

static am_bool_t stage_iis_url_word(struct valid_url *vf, uint64_t state,
        volatile LONG64 *word, uint32_t selection, uint32_t part) {
    uint64_t old;
    /* Observe the word before checking ownership so a takeover between that
     * check and the write cannot overwrite a newer word. */
    do {
        old = read_url_state(word);
        if (read_url_state(&vf->iis_state) != state) return AM_FALSE;
    } while (!change_url_state(word, old, ((uint64_t) selection << 32) | part));
    return AM_TRUE;
}

static am_bool_t stage_iis_url(struct valid_url *vf, uint64_t state, uint32_t selection,
        const char *url, int index) {
    size_t size = strlen(url) + 1;
    if (size > AM_URL_MAX_LENGTH + 1) return AM_FALSE;

    /* Fill the inactive buffer and keep the original index for duplicate URLs. */
    volatile LONG64 *words = vf->iis_urls[(selection & IIS_URL_SLOT_BIT) != 0];
    if (!stage_iis_url_word(vf, state, words++, selection, (uint32_t) index)) return AM_FALSE;
    for (size_t offset = 0; offset < size; offset += sizeof(uint32_t)) {
        uint32_t part = 0;
        memcpy(&part, url + offset, MIN(sizeof(part), size - offset));
        if (!stage_iis_url_word(vf, state, words++, selection, part)) return AM_FALSE;
    }
    return AM_TRUE;
}

static int get_iis_url_index(struct valid_url *vf, const am_config_t *config) {
    if (vf == NULL || config == NULL || config->naming_url_sz <= 0) return 0;

    for (int attempt = 0; attempt < 2; attempt++) {
        uint32_t selection = (uint32_t) read_url_state(&vf->iis_state);
        if (selection == 0) return 0;

        volatile LONG64 *words = vf->iis_urls[(selection & IIS_URL_SLOT_BIT) != 0];
        uint64_t index_word = read_url_state(words++);
        if ((uint32_t) (index_word >> 32) != selection) continue;
        uint32_t original_index = (uint32_t) index_word;
        char url[IIS_URL_WORDS * sizeof(uint32_t)];
        for (size_t i = 0; i < IIS_URL_WORDS; i++) {
            uint64_t word = read_url_state(&words[i]);
            uint32_t part = (uint32_t) word;
            if ((uint32_t) (word >> 32) != selection) break;
            memcpy(url + i * sizeof(part), &part, sizeof(part));
            if (memchr(&part, '\0', sizeof(part)) != NULL) {
                if (original_index < (uint32_t) config->naming_url_sz && config->naming_url[original_index] != NULL &&
                        strcmp(url, config->naming_url[original_index]) == 0) return (int) original_index;
                for (int index = 0; index < config->naming_url_sz; index++) {
                    if (config->naming_url[index] != NULL && strcmp(url, config->naming_url[index]) == 0) return index;
                }
                return 0;
            }
        }
    }
    return 0;
}

static int renew_iis_url(const struct url_validator_worker_data *worker, const char *url, int index) {
    am_bool_t renewed = AM_FALSE;
    lock_iis_urls();
    struct valid_url *vf = find_valid_url(worker->instance_id);
    if (vf != NULL) {
        struct iis_url_owner *owner = iis_url_owner(vf);
        uint64_t state = read_url_state(&vf->iis_state);
        if (owner->running && owner->generation == worker->generation && owner->token == (uint32_t) (state >> 32)) {
            uint64_t now = am_url_validator_now();
            if (url == NULL) {
                renewed = extend_iis_url(vf, owner, state, now);
                if (renewed) owner->probe_until = now + IIS_URL_PROBE_HEARTBEAT_SECONDS;
            } else {
                uint32_t token = iis_url_deadline(owner->token, now, AM_TRUE);
                uint32_t selection = token | (~(uint32_t) state & IIS_URL_SLOT_BIT);
                renewed = stage_iis_url(vf, state, selection, url, index) &&
                        change_iis_url(vf, state, token, selection);
                if (renewed) {
                    owner->token = token;
                    uint64_t last = read_url_state(&vf->last);
                    while (now > last && !change_url_state(&vf->last, last, now))
                        last = read_url_state(&vf->last);
                }
            }
        }
    }
    unlock_iis_urls();
    return renewed;
}
#endif

int get_valid_url_index(unsigned long instance_id, const am_config_t *config) {
    int value = 0;
    if (log_handle == NULL || log_handle->area == NULL) return value;
#ifdef _WIN32
    if (am_log_is_iis_worker()) return get_iis_url_index(find_valid_url(instance_id), config);
#else
    (void) config;
#endif
    log_mutex_lock(LOG_URL_MUTEX);
    struct valid_url *vf = find_valid_url(instance_id);
    if (vf != NULL) value = vf->url_index;
    log_mutex_unlock(LOG_URL_MUTEX);
    return value;
}

int am_url_validator_list(struct url_validator_worker_data *list) {
    int j = 0;
    if (log_handle == NULL || log_handle->area == NULL || list == NULL) return AM_EINVAL;

#ifdef _WIN32
    am_bool_t iis = TO_BOOL(am_log_is_iis_worker());
    if (iis) lock_iis_urls();
    else
#endif
        log_mutex_lock(LOG_URL_MUTEX);
    for (int i = 0; i < AM_MAX_INSTANCES; i++) {
        struct valid_url *vf = &log_handle->area->valid[i];
        unsigned long instance_id = registered_url_instance(vf);
        if (instance_id == 0 || ISINVALID(vf->config_path)) continue;
#ifdef _WIN32
        if (iis) {
            uint64_t state = read_url_state(&vf->iis_state);
            uint32_t token = (uint32_t) (state >> 32);
            struct iis_url_owner *owner = iis_url_owner(vf);
            uint64_t now = am_url_validator_now();
            if (owner->token != 0 && token == owner->token) {
                if (owner->running) {
                    /* This timer runs separately from the worker doing network I/O. */
                    if (now < owner->probe_until) extend_iis_url(vf, owner, state, now);
                    continue;
                }
            } else if (iis_url_active(token, now)) {
                continue;
            }
            list[j].lease_token = token;
            list[j].last = read_url_state(&vf->last);
        } else
#endif
        {
            if (vf->running) continue;
            list[j].url_index = vf->url_index;
            list[j].last = vf->last;
        }
        list[j].instance_id = instance_id;
        list[j].generation = 0;
        list[j].config_path = strdup(vf->config_path);
        j++;
    }
#ifdef _WIN32
    if (iis) unlock_iis_urls();
    else
#endif
        log_mutex_unlock(LOG_URL_MUTEX);
    return j > 0 ? AM_SUCCESS : AM_NOT_FOUND;
}

void am_url_validator_publish(const struct url_validator_worker_data *worker,
        const am_config_t *config, int index) {
    if (log_handle == NULL || log_handle->area == NULL) return;
#ifdef _WIN32
    if (am_log_is_iis_worker()) {
        if (index >= 0 && index < config->naming_url_sz && ISVALID(config->naming_url[index])) {
            renew_iis_url(worker, config->naming_url[index], index);
        }
        return;
    }
#else
    (void) config;
#endif
    log_mutex_lock(LOG_URL_MUTEX);
    struct valid_url *vf = find_valid_url(worker->instance_id);
    if (vf != NULL && vf->running) {
        vf->url_index = index;
        vf->last = am_url_validator_now();
    }
    log_mutex_unlock(LOG_URL_MUTEX);
}

int am_url_validator_claim(struct url_validator_worker_data *worker) {
    int claimed = AM_FALSE;
    if (log_handle == NULL || log_handle->area == NULL) return AM_FALSE;

#ifdef _WIN32
    if (am_log_is_iis_worker()) {
        lock_iis_urls();
        struct valid_url *vf = find_valid_url(worker->instance_id);
        if (vf != NULL && read_url_state(&vf->last) == worker->last) {
            uint64_t state = read_url_state(&vf->iis_state);
            uint32_t token = (uint32_t) (state >> 32);
            uint64_t now = am_url_validator_now();
            struct iis_url_owner *owner = iis_url_owner(vf);
            am_bool_t owned = TO_BOOL(owner->token != 0 && token == owner->token);
            if (token == worker->lease_token && (owned ? !owner->running : !iis_url_active(token, now))) {
                uint32_t next = iis_url_deadline(token, now, TO_BOOL(!owned));
                if (change_iis_url(vf, state, next, (uint32_t) state)) {
                    if (!owned) owner->generation++;
                    owner->token = next;
                    owner->probe_until = 0;
                    worker->generation = owner->generation;
                    owner->running = AM_TRUE;
                    claimed = AM_TRUE;
                }
            }
        }
        unlock_iis_urls();
        return claimed;
    }
#endif
    log_mutex_lock(LOG_URL_MUTEX);
    struct valid_url *vf = find_valid_url(worker->instance_id);
    if (vf != NULL && !vf->running && (uint64_t) vf->last == worker->last) {
        vf->running = AM_TRUE;
        claimed = AM_TRUE;
    }
    log_mutex_unlock(LOG_URL_MUTEX);
    return claimed;
}

#ifdef _WIN32
int am_url_validator_begin_probe(const struct url_validator_worker_data *worker) {
    return !am_log_is_iis_worker() || renew_iis_url(worker, NULL, 0);
}

void am_url_validator_release_instances(void) {
    if (!am_log_is_iis_worker()) return;

    lock_iis_urls();
    for (int i = 0; i < AM_MAX_INSTANCES; i++) {
        struct valid_url *vf = &log_handle->area->valid[i];
        struct iis_url_owner *owner = &log_handle->iis->owners[i];
        if (owner->token != 0) {
            uint64_t state = read_url_state(&vf->iis_state);
            if ((uint32_t) (state >> 32) == owner->token)
                change_iis_url(vf, state, owner->token | IIS_URL_LEASE_RELEASED, (uint32_t) state);
            owner->token = 0;
            owner->running = AM_FALSE;
        }
    }
    unlock_iis_urls();
}
#endif

void am_url_validator_release(const struct url_validator_worker_data *worker) {
    if (log_handle == NULL || log_handle->area == NULL) return;

#ifdef _WIN32
    if (am_log_is_iis_worker()) {
        lock_iis_urls();
        struct valid_url *vf = find_valid_url(worker->instance_id);
        if (vf != NULL) {
            struct iis_url_owner *owner = iis_url_owner(vf);
            if (owner->generation == worker->generation) owner->running = AM_FALSE;
        }
        unlock_iis_urls();
        return;
    }
#endif
    log_mutex_lock(LOG_URL_MUTEX);
    struct valid_url *vf = find_valid_url(worker->instance_id);
    if (vf != NULL) vf->running = AM_FALSE;
    log_mutex_unlock(LOG_URL_MUTEX);
}

void am_agent_init_set_value(unsigned long instance_id, int val) {
    int i;
    if (log_handle == NULL || log_handle->area == NULL) {
        return;
    }
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        if (val == AM_UNKNOWN) {
            /* find the first empty slot */
            if (log_handle->area->init[i].instance_id == 0) {
                log_handle->area->init[i].in_progress = 0;
                log_handle->area->init[i].instance_id = instance_id;
                break;
            }
        } else {
            /* set/reset status value */
            if (log_handle->area->init[i].instance_id == instance_id) {
                log_handle->area->init[i].in_progress = val;
                break;
            }
        }
    }
}

int am_agent_init_get_value(unsigned long instance_id) {
    int i, status = AM_FALSE;
    if (log_handle == NULL || log_handle->area == NULL) {
        return status;
    }
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        /* get status value */
        if (log_handle->area->init[i].instance_id == instance_id) {
            status = log_handle->area->init[i].in_progress;
            break;
        }
    }
    return status;
}

void am_agent_instance_init_lock() {
    log_mutex_lock(LOG_INIT_MUTEX);
}

void am_agent_instance_init_unlock() {
    log_mutex_unlock(LOG_INIT_MUTEX);
}

#ifdef _WIN32

static int gettimeofday(struct timeval *tv, void *tz) {
    FILETIME ft;
    ULARGE_INTEGER tmp;

    if (tv == NULL) return -1;

    GetSystemTimeAsFileTime(&ft);

    /* GetSystemTimeAsFileTime returns the number of 100 nanosecond 
     * intervals since Jan 1, 1601 (UTC) 
     */
    tmp.LowPart = ft.dwLowDateTime;
    tmp.HighPart = ft.dwHighDateTime;

    /* convert to microseconds */
    tmp.QuadPart /= 10ULL;

    /* the UNIX epoch starts on Jan 1 1970 - need to subtract the difference 
     * in seconds from Jan 1 1601
     */
    tmp.QuadPart -= 11644473600000000ULL;

    /* finally change microseconds to seconds and place in the seconds value, 
     * the modulus picks up the microseconds
     */
    tv->tv_usec = (long) (tmp.QuadPart % 1000000LL);
    tv->tv_sec = (long) (tmp.QuadPart / 1000000LL);
    return 0;
}

#endif

char *log_header(int log_level, int *header_sz, const char *file, int line) {
    static AM_THREAD_LOCAL char header[160];
    char tz[6];
    size_t time_string_sz;
    struct tm now;
    struct timeval tv;
    const char *level;
    time_t rawtime;

    gettimeofday(&tv, NULL);
    rawtime = (time_t) tv.tv_sec;
    localtime_r(&rawtime, &now);

    switch (log_level) {
        case AM_LOG_LEVEL_AUDIT:
            level = "AUDIT";
            break;
        case AM_LOG_LEVEL_DEBUG:
            level = "DEBUG";
            break;
        case AM_LOG_LEVEL_ERROR:
            level = "ERROR";
            break;
        case AM_LOG_LEVEL_WARNING:
            level = "WARNING";
            break;
        default:
            level = "INFO";
            break;
    }
    /* format time */
    time_string_sz = strftime(header, sizeof (header), "%Y-%m-%d %H:%M:%S", &now);

    /* and time zone */
#ifdef _WIN32
#define LOG_HEADER_THREAD_ID "%d"
    TIME_ZONE_INFORMATION tz_info;
    GetTimeZoneInformation(&tz_info);
    snprintf(tz, sizeof (tz), "%03d%02d", -(tz_info.Bias) / 60, abs(-(tz_info.Bias) % 60));
    if (tz[0] == '0') {
        tz[0] = '+';
    }
#else
#define LOG_HEADER_THREAD_ID "%p"
    strftime(tz, sizeof (tz), "%z", &now);
#endif

    /* set all the data for the final log header */
    if (log_level == AM_LOG_LEVEL_DEBUG) {
        *header_sz = snprintf(header + time_string_sz, sizeof (header) - time_string_sz,
                ".%03ld %s %7.7s ["LOG_HEADER_THREAD_ID":%d][%s:%d] ",
                tv.tv_usec / 1000L, tz, level,
#ifdef _WIN32
                GetCurrentThreadId(),
#else
                (void *) (uintptr_t) pthread_self(),
#endif
                getpid(), NOTNULL(file), line);
    } else {
        *header_sz = snprintf(header + time_string_sz, sizeof (header) - time_string_sz,
                ".%03ld %s %7.7s ["LOG_HEADER_THREAD_ID":%d] ",
                tv.tv_usec / 1000L, tz, level,
#ifdef _WIN32
                GetCurrentThreadId(),
#else
                (void *) (uintptr_t) pthread_self(),
#endif
                getpid());
    }
    *header_sz += (int) time_string_sz;
    return header;
}
