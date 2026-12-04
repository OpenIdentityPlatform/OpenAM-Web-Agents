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
#include "list.h"
#include "cmocka.h"

void am_net_init_ssl_reset();

static am_net_options_t test_net_options(void) {
    am_net_options_t options = {0};
    options.keepalive = options.local = AM_TRUE;
    options.cert_ca_file = getenv("AM_TEST_CA_FILE");
    return options;
}

void test_single_request(void **state) {
    const char *openam_url = getenv("AM_TEST_OPENAM_URL");
    int rv, httpcode = 0;
    am_net_options_t options = test_net_options();

    assert_non_null(openam_url);
    am_net_init();
    rv = am_url_validate(0, openam_url, &options, &httpcode);
    am_net_shutdown();
    am_net_init_ssl_reset();

    assert_int_equal(rv, AM_SUCCESS);
    assert_in_range(httpcode, 200, 399);
}

void test_multiple_requests(void **state) {
    const char *openam_url = getenv("AM_TEST_OPENAM_URL");
    const char *agent_user = getenv("AM_TEST_AGENT_USER");
    const char *agent_password = getenv("AM_TEST_AGENT_PASSWORD");
    const char *agent_realm = getenv("AM_TEST_AGENT_REALM");
    char *agent_token = NULL;
    struct am_namevalue *agent_session = NULL;
    char *profile_xml = NULL;
    size_t profile_xml_sz = 0;
    am_net_options_t options = test_net_options();
    int login_status, logout_status = AM_ERROR;
    int has_session;

    assert_non_null(openam_url);
    assert_non_null(agent_user);
    assert_non_null(agent_password);
    am_net_init();
    login_status = am_agent_login(0, openam_url, agent_user, agent_password,
            agent_realm ? agent_realm : "/", NULL, &options,
            &agent_token, &profile_xml, &profile_xml_sz, &agent_session);
    has_session = agent_session != NULL;
    if (login_status == AM_SUCCESS) {
        logout_status = am_agent_logout(0, openam_url, agent_token, &options);
    }
    am_net_shutdown();
    am_net_init_ssl_reset();
    AM_FREE(agent_token, profile_xml);
    delete_am_namevalue_list(&agent_session);

    assert_int_equal(login_status, AM_SUCCESS);
    assert_true(has_session);
    assert_int_equal(logout_status, AM_SUCCESS);
}
