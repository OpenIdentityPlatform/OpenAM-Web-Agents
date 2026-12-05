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

/* The logger writes asynchronously. Wait for the marker queued after all producers join. */
static void verify_file(int instance, const char *path, int count) {
    const char *marker = "END OF LOG TEST";
    unsigned char *seen = calloc(count, sizeof (*seen));
    char *data = NULL, *cursor, *line;
    size_t size;
    time_t deadline = time(NULL) + 60;
    int messages = 0;

    assert_non_null(seen);
    AM_LOG_DEBUG(instance, "%s", marker);
    do {
        free(data);
        data = load_file(path, &size);
        if (data != NULL && strstr(data, marker) != NULL) break;
        sleep(1);
    } while (time(NULL) < deadline);
    assert_non_null(data);
    assert_non_null(strstr(data, marker));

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

/*
 * log to a file with multiple threads and ensure that each message is present
 */
void test_logging(void **state) {
    int instance = AM_DEFAULT_AGENT_ID;
    const char *config_path = "temp-agent.conf";

    assert_int_equal(am_log_cleanup(instance), AM_SUCCESS);
#ifdef _WIN32
    assert_int_equal(am_init_iis_worker(instance), AM_SUCCESS);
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
    assert_true(am_url_validator_claim(&sites[0]));
    am_url_validator_publish(&sites[0], 1);
    am_url_validator_release_instances();

    struct url_validator_worker_data current[AM_MAX_INSTANCES] = {0};
    assert_int_equal(am_url_validator_list(current), AM_SUCCESS);
    assert_true(am_url_validator_claim(&current[0]));
    am_url_validator_publish(&sites[0], 0);
    am_url_validator_release(&sites[0]);
    assert_true(am_url_validator_refresh(&current[0]));
    assert_int_equal(get_valid_url_index(instance), 1);
    am_url_validator_release(&current[0]);
    free(sites[0].config_path);
    free(current[0].config_path);
#endif

    test_threaded_logging(instance, NTHREADS, NLOGS);

    verify_file(instance, "temp-debug.log", NTHREADS * NLOGS);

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
}
