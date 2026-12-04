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
