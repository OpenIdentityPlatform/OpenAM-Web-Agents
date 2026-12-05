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
 * Copyright 2016 ForgeRock AS.
 * Portions Copyright 2026 3A Systems, LLC.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "list.h"
#include "thread.h"
#include "cmocka.h"

struct am_audit_transfer {
    unsigned long instance_id;
    const char *message;
    const char *server_id;
};

#define INSTANCE_ID 1
#define NUM_ENTRIES 4500 /* this value will require one shared memory resize op */
#define MESSAGE_TEMPLATE "user %d - got access ticket"

static int proc = 0;

am_status_t extract_audit_entries(unsigned long instance_id,
        am_status_t (*callback)(const char *openam, int count, const struct am_audit_transfer *batch, void *arg),
        void *arg, int ratio, double (*elapsed_seconds)(am_timer_t *));
am_status_t assemble_audit_batch(int count, const struct am_audit_transfer *batch, char **message);

static am_status_t count_formatted_entries(const char *openam, int count, const struct am_audit_transfer *batch, void *arg) {
    char *message = NULL;
    assert_int_equal(assemble_audit_batch(count, batch, &message), AM_SUCCESS);
    free(message);

    proc += count;

    return AM_SUCCESS;
}

static void drain_audit_entries(int expected) {
    while (proc < expected) {
        int before = proc;
        assert_int_equal(extract_audit_entries(INSTANCE_ID, count_formatted_entries, NULL, 50, am_timer_elapsed), AM_SUCCESS);
        assert_true(proc > before);
    }
    assert_int_equal(proc, expected);
}

static void init_audit(void) {
    am_config_t conf;
    char *am[] = {"http://localhost/am"};
    memset(&conf, 0, sizeof (am_config_t));
    conf.instance_id = INSTANCE_ID;
    conf.config = "agent.conf";
    conf.naming_url_sz = 1;
    conf.naming_url = am;

    assert_int_equal(am_audit_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
    assert_int_equal(am_audit_register_instance(&conf), AM_SUCCESS);
    proc = 0;
}

void test_audit_shm(void **state) {
    int i;
    init_audit();

    printf("adding %d entries\n", NUM_ENTRIES);

    for (i = 0; i < NUM_ENTRIES;) {
        int status = am_add_remote_audit_entry(INSTANCE_ID, "AGENT_TOKEN", "01", "remote-file.log",
                "USER_TOKEN", MESSAGE_TEMPLATE, i);
#ifdef __APPLE__
        /* Darwin fixes each POSIX shared memory object's size at creation. */
        if (status == AM_ENOMEM) {
            assert_true(proc < i);
            drain_audit_entries(i);
            continue;
        }
#endif
        assert_int_equal(status, AM_SUCCESS);
        i++;
    }

    drain_audit_entries(NUM_ENTRIES);
    printf("extracted %d entries\n", proc);

    assert_int_equal(proc, NUM_ENTRIES);

    am_audit_shutdown();
}

static am_status_t check_formatted_batch(const char *openam, int count, const struct am_audit_transfer *batch, void *arg) {
    static const char expected[] =
            "<Request><![CDATA[<logRecWrite reqid=\"2\"><log logName=\"audit-100%%.log\" sid=\"AGENT_TOKEN\"></log>"
            "<logRecord><level>800</level><recMsg>YXVkaXQgbWVzc2FnZQ==</recMsg><logInfoMap><logInfo>"
            "<infoKey>LoginIDSid</infoKey><infoValue>NEWER</infoValue></logInfo></logInfoMap></logRecord></logRecWrite>]]></Request>"
            "<Request><![CDATA[<logRecWrite reqid=\"1\"><log logName=\"audit.log\" sid=\"AGENT_TOKEN\"></log>"
            "<logRecord><level>800</level><recMsg>YXVkaXQgbWVzc2FnZQ==</recMsg><logInfoMap><logInfo>"
            "<infoKey>LoginIDSid</infoKey><infoValue>OLDER</infoValue></logInfo></logInfoMap></logRecord></logRecWrite>]]></Request>";
    char *message = NULL;

    assert_int_equal(count, 2);
    assert_int_equal(assemble_audit_batch(count, batch, &message), AM_SUCCESS);
    assert_non_null(message);
    assert_string_equal(message, expected);
    free(message);
    proc += count;
    return AM_SUCCESS;
}

void test_audit_batch_preserves_literal_data(void **state) {
    init_audit();
    assert_int_equal(am_add_remote_audit_entry(INSTANCE_ID, "AGENT_TOKEN", "01",
            "audit.log", "OLDER", "audit message"), AM_SUCCESS);
    assert_int_equal(am_add_remote_audit_entry(INSTANCE_ID, "AGENT_TOKEN", "01",
            "audit-100%%.log", "NEWER", "audit message"), AM_SUCCESS);
    assert_int_equal(extract_audit_entries(INSTANCE_ID, check_formatted_batch, NULL, 50, am_timer_elapsed), AM_SUCCESS);
    assert_int_equal(proc, 2);
    am_audit_shutdown();
}

static am_status_t check_delivered_entries(const char *openam, int count, const struct am_audit_transfer *batch, void *arg) {
    int i;
    for (i = 0; i < count; i++) {
        const char *server_id = batch[i].server_id;
        check_expected_ptr(server_id);
    }
    proc += count;
    return AM_SUCCESS;
}

static double two_seconds_elapsed(am_timer_t *timer) {
    return 2.0;
}

void test_audit_throttle_delivers_partial_batch(void **state) {
    const char *ids[] = {"a", "b", "c", "d", "e"};
    size_t i;
    init_audit();
    for (i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        assert_int_equal(am_add_remote_audit_entry(INSTANCE_ID, "AGENT_TOKEN", ids[i],
                "remote-file.log", "USER_TOKEN", "audit message"), AM_SUCCESS);
        expect_string(check_delivered_entries, server_id, ids[i]);
    }

    /* At one entry per second, the third entry in two seconds exceeds the limit. */
    assert_int_equal(extract_audit_entries(INSTANCE_ID, check_delivered_entries, NULL, 1, two_seconds_elapsed), AM_SUCCESS);
    assert_int_equal(proc, 3);
    assert_int_equal(extract_audit_entries(INSTANCE_ID, check_delivered_entries, NULL, 1, two_seconds_elapsed), AM_SUCCESS);
    assert_int_equal(proc, 5);
    am_audit_shutdown();
}

static am_status_t reject_audit_entries(const char *openam, int count, const struct am_audit_transfer *batch, void *arg) {
    return AM_ERROR;
}

void test_audit_dispatch_failure_keeps_records(void **state) {
    init_audit();
    assert_int_equal(am_add_remote_audit_entry(INSTANCE_ID, "AGENT_TOKEN", "01",
            "audit.log", "USER_TOKEN", "audit message"), AM_SUCCESS);

    assert_int_equal(extract_audit_entries(INSTANCE_ID, reject_audit_entries, NULL, 50, am_timer_elapsed), AM_ERROR);
    drain_audit_entries(1);
    am_audit_shutdown();
}
