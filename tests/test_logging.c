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
 * Copyright 2015 - 2016 ForgeRock AS.
 * Portions Copyright 2026 3A Systems, LLC.
 */

#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#ifdef SOLARIS
#include <sys/acl.h>
#endif

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "net_client.h"
#include "thread.h"
#include "cmocka.h"

struct log_range {
    int inst;
    long start, end;
};

#ifdef _WIN32
void am_worker_pool_init_reset(void);
void am_net_init_ssl_reset(void);

struct config_lookup {
    unsigned long instance;
    const char *path;
    am_config_t *config;
    int status;
};

static DWORD WINAPI lookup_config(LPVOID arg) {
    struct config_lookup *lookup = arg;
    lookup->status = am_get_agent_config_cache_or_local(lookup->instance, lookup->path, &lookup->config);
    return 0;
}

static void check_busy_config_cache(unsigned long instance) {
    const char *path = "temp-validator.conf";
    const char contents[] = "com.sun.identity.agents.config.repository.location = local\n"
            "com.sun.identity.agents.config.naming.url = http://localhost/am\n";
    struct config_lookup lookup = { instance, path, NULL, AM_ERROR };
    am_shm_t *segment = am_shm_create(get_global_name(AM_CONFIG_SHM_NAME, instance),
            4096, AM_FALSE, NULL, NULL);
    assert_non_null(segment);
    assert_int_equal(segment->error, AM_SUCCESS);
    assert_int_equal(write_file(path, contents, sizeof(contents) - 1), sizeof(contents) - 1);
    assert_int_equal(am_shm_lock(segment), AM_SUCCESS);
    HANDLE worker = CreateThread(NULL, 0, lookup_config, &lookup, 0, NULL);
    DWORD waited = worker != NULL ? WaitForSingleObject(worker, 5000) : WAIT_FAILED;
    am_shm_unlock(segment);
    if (worker != NULL) {
        WaitForSingleObject(worker, INFINITE);
        CloseHandle(worker);
    }
    am_shm_shutdown(segment);
    am_delete_file(path);
    assert_int_equal(waited, WAIT_OBJECT_0);
    assert_int_equal(lookup.status, AM_SUCCESS);
    assert_non_null(lookup.config);
    assert_int_equal(lookup.config->naming_url_sz, 1);
    assert_string_equal(lookup.config->naming_url[0], "http://localhost/am");
    am_config_free(&lookup.config);
}
#endif

/*
 * log unique messages within a range
 */
static void *log_procedure(void * params) {
    struct log_range * range = params;
    int i;

    for (i = range->start; i < range->end; i++) {
        AM_LOG_DEBUG(range->inst, "message %d", i);

        if (i % 10000 == 0)
            fprintf(stdout, "%d\n", i);
    }
    return NULL;
}

/* Exercise concurrent producers without saturating the bounded log queue. */
#define NTHREADS 8
#define NLOGS    32

/*
 * create threads which willl log messages in separate ranges
 */
static void test_threaded_logging(int instance, int nthreads, int nlogs) {
    am_thread_t *threads = calloc(nthreads, sizeof (am_thread_t));
    struct log_range *ranges = calloc(nthreads, sizeof (struct log_range));

    long t0 = clock();
    double dt;

    int i;

    for (i = 0; i < nthreads; i++) {
        ranges [i].inst = instance;
        ranges [i].start = i * nlogs;
        ranges [i].end = ranges [i].start + nlogs;
        AM_THREAD_CREATE(threads[i], log_procedure, ranges + i);
    }

    for (i = 0; i < nthreads; i++) {
        AM_THREAD_JOIN(threads[i]);
    }

    dt = ((double) (clock() - t0)) / CLOCKS_PER_SEC;
    fprintf(stdout, "%d log entries takes %lf secs\n", nthreads * nlogs, dt);

    free(threads);
    free(ranges);
}

/* The logger writes asynchronously. A marker confirms that prior writes have finished. */
static char *wait_for_log_marker(int instance, const char *path, const char *marker) {
    char *data = NULL;
    size_t size;
    time_t deadline = time(NULL) + 60;
    AM_LOG_DEBUG(instance, "%s", marker);
    do {
        free(data);
        data = load_file(path, &size);
        if (data != NULL && strstr(data, marker) != NULL) break;
        sleep(1);
    } while (time(NULL) < deadline);
    assert_non_null(data);
    assert_non_null(strstr(data, marker));
    return data;
}

static void verify_file(int instance, const char *path, int count) {
    unsigned char *seen = calloc(count, sizeof (*seen));
    char *data, *cursor, *line;
    int messages = 0;

    assert_non_null(seen);
    data = wait_for_log_marker(instance, path, "END OF LOG TEST");
    cursor = data;
    while ((line = am_strsep(&cursor, "\n")) != NULL) {
        char *message = strstr(line, "message ");
        if (message != NULL) {
            char *end;
            unsigned long id;
            message += strlen("message ");
            id = strtoul(message, &end, 10);
            assert_true(end != message && (*end == '\0' || *end == '\r'));
            assert_true(id < (unsigned long) count);
            assert_false(seen[id]);
            seen[id] = 1;
            ++messages;
        }
    }
    assert_int_equal(messages, count);
    free(data);
    free(seen);
}

#ifndef _WIN32
static void verify_log_rotation_failure(int marker_instance, const char *seed, size_t log_size) {
    char active[AM_PATH_SIZE];
    char *data;
    size_t size;
    unsigned long instance = (unsigned long) marker_instance + 2;

    /* The log name fits, but its numbered archive exceeds the component limit. */
    if (pathconf(".", _PC_NAME_MAX) != AM_PATH_SIZE - 1) {
        return;
    }
    memset(active, 'b', AM_PATH_SIZE - 2);
    active[AM_PATH_SIZE - 2] = '\0';
    assert_int_equal(write_file(active, seed, log_size), log_size);
    am_log_register_instance(instance, active, AM_LOG_LEVEL_DEBUG, (int) log_size,
            "temp-audit.log", 0, 0, "temp-agent.conf");
    data = wait_for_log_marker(marker_instance, "temp-debug.log", "ROTATION FAILURE PROCESSED");
    free(data);

    data = load_file(active, &size);
    assert_non_null(data);
    assert_true(size > log_size);
    assert_memory_equal(data, seed, log_size);
    free(data);
    am_delete_file(active);
}
enum log_rotation_state { LOG_RESERVED, LOG_PENDING, LOG_PUBLISHED, LOG_RENUMBERED, LOG_PRELINKED };

static void verify_log_rotation_recovery(int instance, enum log_rotation_state state, am_bool_t search_only) {
    const char previous[] = "previous archive";
    const char pending[] = "records from an interrupted rotation";
    const int log_size = 5 * 1024 * 1024;
    am_bool_t rotate_after_recovery = state == LOG_PENDING && search_only;
    char root[64], directory[80], stage[192], active[96];
    char staged[224], probe[224], reservation[224], candidate[224];
    char archive[sizeof (active) + 2];
    struct stat status;
    char *data;

    uuid(root, sizeof (root));
    snprintf(directory, sizeof (directory), "%s/logs", root);
    snprintf(stage, sizeof (stage), "%s/.openam-rotation-%lu/debug", directory, (unsigned long) geteuid());
    snprintf(staged, sizeof (staged), "%s/pending", stage);
    snprintf(probe, sizeof (probe), "%s/probe", stage);
    snprintf(reservation, sizeof (reservation), "%s/reservation", stage);
    snprintf(candidate, sizeof (candidate), "%s/archive", stage);
    snprintf(active, sizeof (active), "%s/debug", directory);
    snprintf(archive, sizeof (archive), "%s.1", active);
    assert_int_equal(am_make_path(stage, NULL), 0);
    assert_int_equal(chmod(stage, 0700), 0);
    *strrchr(stage, '/') = '\0';
    assert_int_equal(chmod(stage, 0700), 0);
    if (state == LOG_RESERVED) {
        int fd = open(reservation, O_CREAT | O_EXCL | O_WRONLY, 0600);
        assert_true(fd >= 0);
        assert_int_equal(close(fd), 0);
        assert_int_equal(link(reservation, staged), 0);
        assert_int_equal(write_file(active, pending, sizeof (pending) - 1), sizeof (pending) - 1);
        assert_int_equal(link(active, probe), 0);
    } else {
        assert_int_equal(write_file(staged, pending, sizeof (pending) - 1), sizeof (pending) - 1);
        if (state == LOG_PUBLISHED || state == LOG_RENUMBERED || state == LOG_PRELINKED) {
            char published_archive[sizeof (archive)];
            snprintf(published_archive, sizeof (published_archive), "%s.%d", active,
                    state == LOG_RENUMBERED ? 3 : 2);
            assert_int_equal(link(staged, published_archive), 0);
            if (state == LOG_PRELINKED) {
                /* Maintenance linked the active inode before rotation moved it into staging. */
                assert_int_equal(link(staged, probe), 0);
            } else if (search_only || state == LOG_RENUMBERED) {
                /* The worker recorded .2 before retention possibly moved it to .3. */
                assert_int_equal(symlink("debug.2", candidate), 0);
            }
        } else {
            assert_int_equal(write_file(archive, previous, sizeof (previous) - 1), sizeof (previous) - 1);
            assert_int_equal(link(staged, probe), 0);
        }
    }

    if (rotate_after_recovery) {
        char backup[sizeof (active)];
        int fd;

        /* This link predates rotation. A replacement active log is already full. */
        snprintf(backup, sizeof (backup), "%s/backup", root);
        assert_int_equal(link(staged, backup), 0);
        fd = open(active, O_CREAT | O_EXCL | O_WRONLY, 0600);
        assert_true(fd >= 0);
        assert_int_equal(ftruncate(fd, log_size), 0);
        assert_int_equal(close(fd), 0);
    }
    if (search_only) assert_int_equal(chmod(directory, 0300), 0);
    am_log_register_instance(instance, active, AM_LOG_LEVEL_DEBUG, rotate_after_recovery ? log_size : 0,
            "temp-audit.log", 0, 0, "temp-agent.conf");
    if (rotate_after_recovery) {
        data = wait_for_log_marker(AM_DEFAULT_AGENT_ID, "temp-debug.log", "ROTATION AFTER RECOVERY");
    } else {
        data = wait_for_log_marker(instance, active, "AFTER RESTART");
    }
    if (search_only) assert_int_equal(chmod(directory, 0700), 0);
    if (state == LOG_RESERVED) assert_non_null(strstr(data, pending));
    free(data);
    if (state == LOG_PENDING) {
        data = load_file(archive, NULL);
        assert_non_null(data);
        assert_string_equal(data, previous);
        free(data);
    } else {
        assert_false(file_exists(archive));
    }
    snprintf(archive, sizeof (archive), "%s.%d", active, state == LOG_RENUMBERED ? 3 : 2);
    if (state != LOG_RESERVED) {
        data = load_file(archive, NULL);
        assert_non_null(data);
        assert_string_equal(data, pending);
        free(data);
    } else {
        assert_false(file_exists(archive));
    }
    assert_false(file_exists(staged));
    assert_false(file_exists(probe));
    assert_false(file_exists(reservation));
    assert_int_equal(lstat(candidate, &status), -1);
    assert_int_equal(errno, ENOENT);
    snprintf(archive, sizeof (archive), "%s.%d", active, state == LOG_RENUMBERED ? 2 : 3);
    if (rotate_after_recovery) {
        assert_int_equal(stat(archive, &status), 0);
        assert_true(status.st_size > log_size);
    } else {
        assert_false(file_exists(archive));
    }
    assert_int_equal(am_delete_directory(root), 0);
}

static void verify_log_copy_recovery(int instance) {
    const char archived[] = "records from a completed copy";
    char root[64], stage[192], active[96], copy[224];
    char archive[sizeof (active) + 2];
    char *data;
    struct stat status;

    uuid(root, sizeof (root));
    snprintf(stage, sizeof (stage), "%s/.openam-rotation-%lu/debug", root, (unsigned long) geteuid());
    snprintf(copy, sizeof (copy), "%s/copy", stage);
    snprintf(active, sizeof (active), "%s/debug", root);
    snprintf(archive, sizeof (archive), "%s.1", active);
    assert_int_equal(am_make_path(stage, NULL), 0);
    assert_int_equal(chmod(stage, 0700), 0);
    *strrchr(stage, '/') = '\0';
    assert_int_equal(chmod(stage, 0700), 0);
    assert_int_equal(write_file(archive, archived, sizeof (archived) - 1), sizeof (archived) - 1);
    assert_int_equal(link(archive, copy), 0);

    am_log_register_instance(instance, active, AM_LOG_LEVEL_DEBUG, 0,
            "temp-audit.log", 0, 0, "temp-agent.conf");
    data = wait_for_log_marker(instance, active, "AFTER COPY RESTART");
    free(data);
    assert_false(file_exists(copy));
    assert_int_equal(stat(archive, &status), 0);
    assert_int_equal(status.st_nlink, 1);
    data = load_file(archive, NULL);
    assert_non_null(data);
    assert_string_equal(data, archived);
    free(data);
    assert_int_equal(am_delete_directory(root), 0);
}

#ifdef SOLARIS
static void add_log_collector_acl(const char *path, uid_t collector) {
    ace_t entries[16];
    int fd = open(path, O_RDONLY);
    int count;

    assert_true(fd >= 0);
    count = facl(fd, ACE_GETACL, ARRAY_SIZE(entries) - 1, entries + 1);
    assert_true(count > 0);
    entries[0] = (ace_t) {
        .a_who = collector,
        .a_access_mask = ACE_READ_DATA,
        .a_type = ACE_ACCESS_ALLOWED_ACE_TYPE
    };
    assert_int_equal(facl(fd, ACE_SETACL, count + 1, entries), 0);
    assert_int_equal(close(fd), 0);
}

static void assert_log_collector_acl(const char *path, uid_t collector) {
    ace_t entries[16];
    int fd = open(path, O_RDONLY);
    int count;

    assert_true(fd >= 0);
    count = facl(fd, ACE_GETACL, ARRAY_SIZE(entries), entries);
    assert_int_equal(close(fd), 0);
    assert_true(count > 0);
    assert_int_equal(entries[0].a_who, collector);
    assert_int_equal(entries[0].a_access_mask, ACE_READ_DATA);
    assert_int_equal(entries[0].a_flags, 0);
    assert_int_equal(entries[0].a_type, ACE_ACCESS_ALLOWED_ACE_TYPE);
}
#endif

static void verify_external_log_rotation(int instance) {
    const char before[] = "BEFORE EXTERNAL ROTATION";
    const char after[] = "AFTER EXTERNAL ROTATION";
    const char previous[] = "previous archive";
    char root[64], cwd[AM_PATH_SIZE], active[AM_PATH_SIZE + sizeof (root) + sizeof ("/debug")];
    char first[sizeof (active) + 2], second[sizeof (active) + 2];
    struct stat original, rotated, replacement;
    char *data;

    uuid(root, sizeof (root));
    assert_non_null(getcwd(cwd, sizeof (cwd)));
    snprintf(active, sizeof (active), "%s/%s/debug", cwd, root);
    snprintf(first, sizeof (first), "%s.1", active);
    snprintf(second, sizeof (second), "%s.2", active);
    assert_int_equal(mkdir(root, 0700), 0);
    assert_int_equal(write_file(active, before, sizeof (before) - 1), sizeof (before) - 1);
    assert_int_equal(chmod(active, 0640), 0);
#ifdef SOLARIS
    const uid_t collector = geteuid() == 60001 ? 60002 : 60001;
    add_log_collector_acl(active, collector);
#endif
    assert_int_equal(stat(active, &original), 0);
    assert_int_equal(write_file(first, previous, sizeof (previous) - 1), sizeof (previous) - 1);
    am_log_register_instance(instance, active, AM_LOG_LEVEL_DEBUG, AM_LOG_EXTERNAL_ROTATION,
            "temp-audit.log", 0, 0, "temp-agent.conf");
    free(wait_for_log_marker(instance, active, "ACTIVE DESCRIPTOR CACHED"));
    free(wait_for_log_marker(AM_DEFAULT_AGENT_ID, "temp-debug.log", "BEFORE ROTATOR START"));

    assert_int_equal(am_log_rotate_external(active), 0);
    assert_int_equal(stat(second, &rotated), 0);
    assert_true(original.st_dev == rotated.st_dev && original.st_ino == rotated.st_ino);
    assert_int_equal(stat(active, &replacement), 0);
    assert_true(replacement.st_ino != original.st_ino);
    assert_int_equal(replacement.st_uid, original.st_uid);
    assert_int_equal(replacement.st_gid, original.st_gid);
    assert_int_equal(replacement.st_mode & 0777, original.st_mode & 0777);
#ifdef SOLARIS
    assert_log_collector_acl(second, collector);
    assert_log_collector_acl(active, collector);
#endif

    data = wait_for_log_marker(instance, active, after);
    assert_null(strstr(data, before));
    free(data);
    data = load_file(second, NULL);
    assert_non_null(data);
    assert_non_null(strstr(data, before));
    assert_null(strstr(data, after));
    free(data);
    data = load_file(first, NULL);
    assert_non_null(data);
    assert_string_equal(data, previous);
    free(data);
    assert_int_equal(am_delete_directory(root), 0);
}
#endif

static void verify_log_rotation(int marker_instance, char active[AM_PATH_SIZE]) {
    const unsigned long instance = (unsigned long) marker_instance + 1;
    const char existing[] = "previous log archive";
    const size_t log_size = 5 * 1024 * 1024;
    char first[AM_PATH_SIZE + 2], second[AM_PATH_SIZE + 2];
    char *seed, *data;
    size_t size, prefix;
#ifndef _WIN32
    struct stat original, rotated;
#endif

#ifdef _WIN32
    prefix = GetCurrentDirectoryA(AM_PATH_SIZE, active);
    assert_true(prefix > 0);
#else
    assert_non_null(getcwd(active, AM_PATH_SIZE));
    prefix = strlen(active);
#endif
    assert_true(prefix < AM_PATH_SIZE - 2 - sizeof ("rotate-"));
    active[prefix++] = FILE_PATH_SEP[0];
    memcpy(active + prefix, "rotate-", sizeof ("rotate-") - 1);
    prefix += sizeof ("rotate-") - 1;
    memset(active + prefix, 'a', AM_PATH_SIZE - 2 - prefix);
    active[AM_PATH_SIZE - 2] = '\0';
    snprintf(first, sizeof (first), "%s.1", active);
    snprintf(second, sizeof (second), "%s.2", active);

    seed = malloc(log_size);
    assert_non_null(seed);
    memset(seed, 'x', log_size);
    assert_int_equal(write_file(active, seed, log_size), log_size);
#ifndef _WIN32
    assert_int_equal(chmod(active, 0240), 0);
    assert_int_equal(stat(active, &original), 0);
#endif
    assert_int_equal(write_file(first, existing, sizeof (existing) - 1), sizeof (existing) - 1);

    /* Registration writes the first entry and exceeds the rotation threshold. */
    am_log_register_instance(instance, active, AM_LOG_LEVEL_DEBUG, (int) log_size,
            "temp-audit.log", 0, 0, "temp-agent.conf");
    data = wait_for_log_marker(marker_instance, "temp-debug.log", "ROTATION PROCESSED");
    free(data);

    data = load_file(first, &size);
    assert_non_null(data);
    assert_string_equal(data, existing);
    free(data);
#ifndef _WIN32
    assert_int_equal(stat(second, &rotated), 0);
    assert_int_equal(rotated.st_mode & 0777, 0240);
    assert_int_equal(rotated.st_gid, original.st_gid);
    assert_int_equal(chmod(second, 0640), 0);
#endif
    data = load_file(second, &size);
    assert_non_null(data);
    assert_true(size > log_size);
    assert_memory_equal(data, seed, log_size);
    free(data);

    data = wait_for_log_marker((int) instance, active, "AFTER ROTATION");
    assert_true(strlen(data) < log_size);
    free(data);
    am_delete_file(first);
    am_delete_file(second);
#ifndef _WIN32
    verify_log_rotation_failure(marker_instance, seed, log_size);
#endif
    free(seed);
}

/*
 * log to a file with multiple threads and ensure that each message is present
 */
void test_logging(void **state) {
    int instance = AM_DEFAULT_AGENT_ID;
    char rotated_log[AM_PATH_SIZE];
    const char *config_path = "temp-agent.conf";

    assert_int_equal(am_log_cleanup(instance), AM_SUCCESS);
#ifdef _WIN32
    assert_int_equal(am_init_iis_worker(instance), AM_SUCCESS);
    check_busy_config_cache(instance);
    char long_config_path[MAX_PATH];
    memset(long_config_path, 'a', sizeof(long_config_path) - 1);
    long_config_path[sizeof(long_config_path) - 1] = '\0';
    config_path = long_config_path;
#else
    assert_int_equal(am_log_init(instance), AM_SUCCESS);
#endif

    am_delete_file("temp-debug.log");
    am_delete_file("temp-audit.log");

    am_log_register_instance(instance, "temp-debug.log", AM_LOG_LEVEL_DEBUG, 0,
            "temp-audit.log", AM_LOG_LEVEL_AUDIT, 0x100000, config_path);

#ifdef _WIN32
    struct url_validator_worker_data sites[AM_MAX_INSTANCES] = {0};
    assert_int_equal(am_url_validator_list(sites), AM_SUCCESS);
    assert_string_equal(sites[0].config_path, long_config_path);
    char *urls[] = {"http://first.example.test", "http://second.example.test", "http://third.example.test"};
    char *reordered_urls[] = {urls[0], urls[2], urls[1]};
    char *duplicate_urls[] = {urls[1], urls[1], urls[2]};
    char *other_urls[] = {urls[0], urls[2], "http://fourth.example.test"};
    am_config_t config = {0};
    config.naming_url_sz = 3;
    config.naming_url = urls;
    assert_true(am_url_validator_claim(&sites[0]));
    am_url_validator_publish(&sites[0], &config, 1);
    assert_int_equal(get_valid_url_index(instance, &config), 1);
    config.naming_url = reordered_urls;
    assert_int_equal(get_valid_url_index(instance, &config), 2);
    config.naming_url = duplicate_urls;
    assert_int_equal(get_valid_url_index(instance, &config), 1);
    config.naming_url = other_urls;
    assert_int_equal(get_valid_url_index(instance, &config), 0);
    config.naming_url = urls;
    am_url_validator_release_instances();

    struct url_validator_worker_data current[AM_MAX_INSTANCES] = {0};
    assert_int_equal(am_url_validator_list(current), AM_SUCCESS);
    assert_true(am_url_validator_claim(&current[0]));
    am_url_validator_publish(&sites[0], &config, 0);
    am_url_validator_release(&sites[0]);
    assert_true(am_url_validator_begin_probe(&current[0]));
    assert_int_equal(get_valid_url_index(instance, &config), 1);
    am_url_validator_release(&current[0]);
    free(sites[0].config_path);
    free(current[0].config_path);
#endif

    test_threaded_logging(instance, NTHREADS, NLOGS);

    verify_file(instance, "temp-debug.log", NTHREADS * NLOGS);

    verify_log_rotation(instance, rotated_log);
#ifndef _WIN32
    verify_log_rotation_recovery(instance + 3, LOG_RESERVED, AM_FALSE);
    verify_log_rotation_recovery(instance + 4, LOG_PENDING, AM_FALSE);
    verify_log_rotation_recovery(instance + 5, LOG_PUBLISHED, AM_FALSE);
#if defined(O_SEARCH) || defined(O_PATH)
    verify_log_rotation_recovery(instance + 6, LOG_PUBLISHED, AM_TRUE);
    verify_log_rotation_recovery(instance + 8, LOG_PENDING, AM_TRUE);
#endif
    verify_log_rotation_recovery(instance + 9, LOG_RENUMBERED, AM_FALSE);
    verify_log_rotation_recovery(instance + 10, LOG_PRELINKED, AM_FALSE);
    verify_log_copy_recovery(instance + 7);
    verify_external_log_rotation(instance + 11);
#endif

#ifdef _WIN32
    /* IIS unload must flush records already queued by this worker. */
    AM_LOG_DEBUG(instance, "%s", "IIS SHUTDOWN DEBUG");
    AM_LOG_AUDIT(instance, "%s", "IIS SHUTDOWN AUDIT");
    assert_int_equal(am_shutdown(instance), AM_SUCCESS);
    am_worker_pool_init_reset();
    am_net_init_ssl_reset();

    char *debug = load_file("temp-debug.log", NULL);
    char *audit = load_file("temp-audit.log", NULL);
    assert_non_null(debug);
    assert_non_null(audit);
    assert_non_null(strstr(debug, "IIS SHUTDOWN DEBUG"));
    assert_non_null(strstr(audit, "IIS SHUTDOWN AUDIT"));
    AM_FREE(debug, audit);
#else
    am_log_shutdown(instance);
#endif

    am_delete_file("temp-debug.log");
    am_delete_file("temp-audit.log");
    am_delete_file(rotated_log);
}
