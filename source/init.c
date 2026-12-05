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
 * Copyright 2014 - 2015 ForgeRock AS.
 * Portions Copyright 2026 3A Systems, LLC.
 */

#include "platform.h"
#include "am.h"
#include "net_client.h"
#include "utility.h"

/*
 * Initialising the agent:
 *
 * On Unix, where fork is used by the webserver to spawn a new child (worker) process, there is a
 * main-process-init and a child-process init. Whereas on windows there is no main process (fork is not
 * available) - all processes are equal and must be dealt with appropriately. Thus the difference in
 * init calls to get agent bootstrapped in different environments, i.e. for unix (and it's variants) we
 * call this function am_init.  For Windows, call am_init_worker.
 */
int am_init(int id) {
    int rv = AM_SUCCESS;
#ifndef _WIN32
    do {
        am_net_init();
        am_worker_pool_init_main();
        rv = am_log_init(id);
        if (rv != 0)
            break;
        rv = am_configuration_init(id);
        if (rv != 0)
            break;
        rv = am_audit_init(id);
        if (rv != 0)
            break;
        rv = am_audit_processor_init();
        if (rv != 0)
            break;
        rv = am_url_validator_init();
        if (rv != 0)
            break;
        rv = am_cache_init(id);
        if (rv != 0)
            break;
        rv = am_cache_worker_init();
    } while (0);
#endif
    return rv;
}

static int init_worker(int id, am_bool_t iis) {
    int rv = AM_SUCCESS;
    do {
#ifdef _WIN32
        am_net_init();
        am_worker_pool_init();
        rv = iis ? am_log_init_iis(id) : am_log_init(id);
        if (rv != 0)
            break;
        rv = am_configuration_init(id);
        if (rv != 0)
            break;
        rv = am_audit_init(id);
        if (rv != 0)
            break;
        rv = am_cache_init(id);
        if (rv != 0)
            break;
        rv = am_cache_worker_init();
        if (rv != AM_SUCCESS || !iis)
            break;
        rv = am_audit_processor_init();
        if (rv != AM_SUCCESS)
            break;
        rv = am_url_validator_init();
#else
        (void) iis;
        am_worker_pool_init();
#endif
    } while (0);
    return rv;
}

int am_init_worker(int id) {
    return init_worker(id, AM_FALSE);
}

#ifdef _WIN32
int am_init_iis_worker(int id) {
    return init_worker(id, AM_TRUE);
}
#endif

int am_shutdown(int id) {
#ifdef _WIN32
    am_url_validator_stop();
    am_audit_processor_shutdown();
    am_cache_worker_shutdown();
    am_worker_pool_shutdown();
    am_url_validator_shutdown();
    am_audit_shutdown();
#else
    am_url_validator_shutdown();
    am_audit_processor_shutdown();
    am_audit_shutdown();
    am_worker_pool_shutdown_main();
    am_cache_worker_shutdown();
#endif
    am_cache_shutdown();
    am_configuration_shutdown();
    am_log_shutdown(id);
    am_net_shutdown();
    return 0;
}

void am_restart_workers() {
#ifdef _WIN32
    am_cache_worker_init();
    am_audit_processor_init();
    am_url_validator_init();
#endif
}

int am_shutdown_worker() {
    am_worker_pool_shutdown();
    return 0;
}

/*
 * Remove all shared memory and semaphore resources that might be left open if the agent terminates
 * abnormally
 */
am_status_t am_remove_shm_and_locks(int id, void (*log_cb)(void *arg, char *name, int error), void *cb_arg) {
    int status;
    int errors = 0;

    if (am_cache_cleanup(id)) {
        errors++;
    }

    status = am_shm_delete(get_global_name(AM_AUDIT_SHM_NAME, id));
    if (status) {
        log_cb(cb_arg, AM_AUDIT_SHM_NAME, status);
        errors++;
    }

    status = am_shm_delete(get_global_name(AM_CONFIG_SHM_NAME, id));
    if (status) {
        log_cb(cb_arg, AM_CONFIG_SHM_NAME, status);
        errors++;
    }

    status = am_log_cleanup(id);
    if (status) {
        log_cb(cb_arg, AM_LOG_SHM_NAME, status);
        errors++;
    }

    return errors ? AM_ERROR : AM_SUCCESS;
}
