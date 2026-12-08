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
 * Copyright 2015 ForgeRock AS.
 * Portions Copyright 2026 3A Systems, LLC.
 */

#include <stdio.h>
#include <string.h>
#include <setjmp.h>

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "net_client.h"
#include "thread.h"
#include "cmocka.h"

#ifdef _WIN32
#include <aclapi.h>
#endif

void am_net_init_ssl_reset(void);
#ifdef _WIN32
void am_worker_pool_init_reset(void);
#endif

static void test_log_callback(void *arg, char *name, int error) {
    int *pcount = arg;
    (*pcount)++;
    printf("%s -> error %d (%s)\n", name, error, strerror(error));
}

#ifndef _WIN32
static am_shm_t *open_config_segment(int instance, int new_segment) {
    int status;
    am_shm_t *shm = am_shm_create(get_global_name(AM_CONFIG_SHM_NAME, instance),
            4096, AM_FALSE, NULL, &status);
    assert_non_null(shm);
    assert_int_equal(shm->error, AM_SUCCESS);
    assert_int_equal(shm->init, new_segment);
    return shm;
}
#endif

#ifdef _WIN32
static void assert_shared_access(HANDLE handle, SE_OBJECT_TYPE type, DWORD access) {
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL acl = NULL;
    ACL_SIZE_INFORMATION info;
    DWORD flags;
    BYTE world_sid[SECURITY_MAX_SID_SIZE];
    BYTE authenticated_sid[SECURITY_MAX_SID_SIZE];
    DWORD world_size = sizeof(world_sid), authenticated_size = sizeof(authenticated_sid);
    BOOL found = FALSE;

    assert_true(CreateWellKnownSid(WinWorldSid, NULL, world_sid, &world_size));
    assert_true(CreateWellKnownSid(WinAuthenticatedUserSid, NULL, authenticated_sid, &authenticated_size));
    assert_true(GetHandleInformation(handle, &flags));
    assert_int_equal(flags & HANDLE_FLAG_INHERIT, 0);
    assert_int_equal(GetSecurityInfo(handle, type, DACL_SECURITY_INFORMATION,
            NULL, NULL, &acl, NULL, &descriptor), ERROR_SUCCESS);
    assert_non_null(acl);
    assert_true(GetAclInformation(acl, &info, sizeof(info), AclSizeInformation));
    for (DWORD i = 0; i < info.AceCount; i++) {
        ACCESS_ALLOWED_ACE *ace;
        assert_true(GetAce(acl, i, (void **) &ace));
        assert_int_equal(ace->Header.AceType, ACCESS_ALLOWED_ACE_TYPE);
        assert_false(EqualSid(&ace->SidStart, world_sid));
        assert_false(EqualSid(&ace->SidStart, authenticated_sid));
        if (ace->Mask == (access | READ_CONTROL)) {
            found = TRUE;
        }
    }
    assert_true(found);
    LocalFree(descriptor);
}

static void check_windows_shared_access(int instance) {
    int status;
    am_shm_t *shm = am_shm_create(get_global_name(AM_CONFIG_SHM_NAME, instance),
            4096, AM_FALSE, NULL, &status);
    assert_non_null(shm);
    assert_int_equal(shm->error, AM_SUCCESS);
    assert_int_equal(shm->init, AM_FALSE);
    assert_shared_access(shm->h[0], SE_KERNEL_OBJECT, SYNCHRONIZE);
    assert_shared_access(shm->h[1], SE_FILE_OBJECT, FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE);
    assert_shared_access(shm->h[2], SE_KERNEL_OBJECT, FILE_MAP_READ | FILE_MAP_WRITE);
    assert_shared_access(shm->h[3], SE_KERNEL_OBJECT, FILE_MAP_READ | FILE_MAP_WRITE);
    am_shm_shutdown(shm);
}
#endif

void test_init_cleanup(void **state) {
    int instance = AM_DEFAULT_AGENT_ID;
    int clearup_count;
#ifndef _WIN32
    am_shm_t *config_segment;
#endif

    clearup_count = 0;
    assert_int_equal(am_remove_shm_and_locks(instance, test_log_callback, &clearup_count), AM_SUCCESS);
    assert_int_equal(clearup_count, 0);

#ifdef _WIN32
    assert_int_equal(am_init_worker(instance), AM_SUCCESS);
    check_windows_shared_access(instance);
#else
    assert_int_equal(am_init(instance), AM_SUCCESS);
    /* Keep a mapping open to test cleanup after the agent has stopped. */
    config_segment = open_config_segment(instance, AM_FALSE);
#endif
    assert_int_equal(am_shutdown(instance), AM_SUCCESS);
#ifdef _WIN32
    am_worker_pool_init_reset();
#endif
    clearup_count = 0;
    assert_int_equal(am_remove_shm_and_locks(instance, test_log_callback, &clearup_count), AM_SUCCESS);
    assert_int_equal(clearup_count, 0);
#ifndef _WIN32
    am_shm_shutdown(open_config_segment(instance, AM_TRUE));
    am_shm_shutdown(config_segment);
#endif
    am_net_init_ssl_reset();

    clearup_count = 0;
    assert_int_equal(am_remove_shm_and_locks(instance, test_log_callback, &clearup_count), AM_SUCCESS);
    assert_int_equal(clearup_count, 0);
}

void test_cache_init_after_destroy(void **state) {
    int instance = AM_DEFAULT_AGENT_ID;

    assert_int_equal(am_cache_init(instance), AM_SUCCESS);
    am_cache_destroy();
    assert_int_equal(am_cache_init(instance), AM_SUCCESS);
    assert_int_equal(am_cache_shutdown(), AM_SUCCESS);
}

#if defined(__linux__)
/* Override realtime and capture the mutex deadline only in the calling test thread. */
static AM_THREAD_LOCAL struct timespec *shm_lock_deadline;

int __real_clock_gettime(clockid_t clock_id, struct timespec *time);
int __real_pthread_mutex_timedlock(pthread_mutex_t *mutex, const struct timespec *deadline);

int __wrap_clock_gettime(clockid_t clock_id, struct timespec *time) {
    if (shm_lock_deadline != NULL && clock_id == CLOCK_REALTIME) {
        time->tv_sec = 42;
        time->tv_nsec = 950000000L;
        return 0;
    }
    return __real_clock_gettime(clock_id, time);
}

int __wrap_pthread_mutex_timedlock(pthread_mutex_t *mutex, const struct timespec *deadline) {
    if (shm_lock_deadline != NULL) {
        *shm_lock_deadline = *deadline;
    }
    return __real_pthread_mutex_timedlock(mutex, deadline);
}

struct shm_lock_attempt {
    am_shm_t *segment;
    int status;
    double elapsed;
};

static void *wait_for_shm_lock(void *arg) {
    struct shm_lock_attempt *attempt = arg;
    struct timespec start, end;

    clock_gettime(CLOCK_MONOTONIC, &start);
    attempt->status = am_shm_lock_timeout(attempt->segment, 100);
    clock_gettime(CLOCK_MONOTONIC, &end);
    attempt->elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1e9;
    if (attempt->status == AM_SUCCESS) {
        am_shm_unlock(attempt->segment);
    }
    return NULL;
}
#endif

void test_shm_lock_waits_until_timeout(void **state) {
#if defined(__linux__)
    pthread_t waiter;
    int status;
    struct shm_lock_attempt attempt;

    attempt.segment = am_shm_create(get_global_name("test_shm_lock_timeout", getpid()),
            4096, AM_FALSE, NULL, &status);
    assert_non_null(attempt.segment);
    assert_int_equal(attempt.segment->error, AM_SUCCESS);
    assert_int_equal(am_shm_lock(attempt.segment), AM_SUCCESS);
    assert_int_equal(pthread_create(&waiter, NULL, wait_for_shm_lock, &attempt), 0);
    /* Keep the mutex busy until the waiter returns. */
    assert_int_equal(pthread_join(waiter, NULL), 0);
    am_shm_unlock(attempt.segment);
    am_shm_shutdown(attempt.segment);

    assert_int_equal(attempt.status, AM_ETIMEDOUT);
    assert_true(attempt.elapsed >= 0.09);
#else
    skip();
#endif
}

void test_shm_lock_timeout_carries_nanoseconds(void **state) {
#if defined(__linux__)
    struct timespec deadline = {0, 0};
    int status;
    am_shm_t *segment = am_shm_create(get_global_name("test_shm_lock_deadline", getpid()),
            4096, AM_FALSE, NULL, &status);
    assert_non_null(segment);
    assert_int_equal(segment->error, AM_SUCCESS);

    shm_lock_deadline = &deadline;
    status = am_shm_lock_timeout(segment, 100);
    shm_lock_deadline = NULL;

    if (status == AM_SUCCESS) {
        am_shm_unlock(segment);
    }
    am_shm_shutdown(segment);

    assert_int_equal(deadline.tv_sec, 43);
    assert_int_equal(deadline.tv_nsec, 50000000L);
    assert_int_equal(status, AM_SUCCESS);
#else
    skip();
#endif
}
