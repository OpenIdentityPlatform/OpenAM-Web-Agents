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

#include <stdarg.h>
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

static unsigned int network_diagnostic_count;

static void check_network_diagnostic(const char *format, ...) {
    char message[4096];
    va_list args;

    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);

    assert_null(strstr(message, getenv("AM_TEST_AGENT_PASSWORD")));
    assert_null(strstr(message, "fixture-context"));
    assert_null(strstr(message, "fixture-session"));
    if (strstr(message, "status code: 200") != NULL) {
        ++network_diagnostic_count;
    }
}

void test_multiple_requests(void **state) {
    const char *openam_url = getenv("AM_TEST_OPENAM_URL");
    const char *agent_user = getenv("AM_TEST_AGENT_USER");
    const char *agent_password = getenv("AM_TEST_AGENT_PASSWORD");
    const char *agent_realm = getenv("AM_TEST_AGENT_REALM");
    int using_fixture = getenv("AM_TEST_OPENAM_FIXTURE") != NULL;
    char *agent_token = NULL;
    struct am_namevalue *agent_session = NULL;
    char *profile_xml = NULL;
    size_t profile_xml_sz = 0;
    am_net_options_t options = test_net_options();
    int login_status, logout_status = AM_ERROR;
    int has_session;
    int has_fixture_sid = 0;

    assert_non_null(openam_url);
    assert_non_null(agent_user);
    assert_non_null(agent_password);
    if (using_fixture) {
        network_diagnostic_count = 0;
        options.log = check_network_diagnostic;
    }
    am_net_init();
    login_status = am_agent_login(0, openam_url, agent_user, agent_password,
            agent_realm ? agent_realm : "/", NULL, &options,
            &agent_token, &profile_xml, &profile_xml_sz, &agent_session);
    has_session = agent_session != NULL;
    if (using_fixture) {
        const struct am_namevalue *attribute;
        for (attribute = agent_session; attribute != NULL; attribute = attribute->next) {
            if (strcmp(attribute->n, "sid") == 0) {
                has_fixture_sid = strcmp(attribute->v, "fixture-session") == 0;
                break;
            }
        }
    }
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
    if (using_fixture) {
        assert_true(has_fixture_sid);
        assert_true(network_diagnostic_count > 0);
    }
}

static void check_receive_status(const char *scenario, int expected, int expected_httpcode) {
    const char *receive_url = getenv("AM_TEST_RECEIVE_URL");
    am_net_options_t options = test_net_options();
    char *url = NULL;
    int validate, logout, audit, httpcode = 0;

    if (receive_url == NULL) skip();
    am_asprintf(&url, "%s/%s", receive_url, scenario);
    assert_non_null(url);

    am_net_init();
    validate = am_url_validate(0, url, &options, &httpcode);
    logout = am_agent_logout(0, url, "fixture-session", &options);
    audit = am_agent_audit_request(0, url, "<Log/>", &options);
    am_net_shutdown();
    am_net_init_ssl_reset();
    free(url);

    assert_int_equal(validate, expected);
    assert_int_equal(httpcode, expected_httpcode);
    assert_int_equal(logout, expected);
    assert_int_equal(audit, expected);
}

void test_receive_eof_before_response(void **state) {
    check_receive_status("eof", AM_EOF, 0);
}

void test_receive_timeout_before_response(void **state) {
    check_receive_status("timeout", AM_ETIMEDOUT, 0);
}

void test_url_probe_deadline(void **state) {
#ifdef _WIN32
    const char *receive_url = getenv("AM_TEST_RECEIVE_URL");
    const char *healthy_url = getenv("AM_TEST_OPENAM_URL");
    am_net_options_t options = test_net_options();
    char *slow_url = NULL;
    char *named_url = NULL;
    int httpcode = 0;

    if (receive_url == NULL || healthy_url == NULL) skip();
    am_asprintf(&slow_url, "%s/timeout", receive_url);
    assert_non_null(slow_url);
    const char *loopback = strstr(healthy_url, "://127.0.0.1:");
    if (loopback != NULL) {
        am_asprintf(&named_url, "%.*s://localhost%s", (int) (loopback - healthy_url),
                healthy_url, loopback + strlen("://127.0.0.1"));
        assert_non_null(named_url);
        healthy_url = named_url;
    }
    options.cert_trust = AM_TRUE;

    am_net_init();
    uint64_t start = GetTickCount64();
    options.deadline_ms = start + 500;
    int slow_status = am_url_validate(0, slow_url, &options, &httpcode);
    uint64_t elapsed = GetTickCount64() - start;
    /* Allow for Windows CI latency while exercising the hostname resolver. */
    options.deadline_ms = GetTickCount64() + 10000;
    int healthy_status = am_url_validate(0, healthy_url, &options, &httpcode);
    am_net_shutdown();
    am_net_init_ssl_reset();
    AM_FREE(slow_url, named_url);

    assert_int_equal(slow_status, AM_ETIMEDOUT);
    assert_true(elapsed < 3000);
    assert_int_equal(healthy_status, AM_SUCCESS);
    assert_int_equal(httpcode, 200);
#else
    skip();
#endif
}

void test_receive_complete_response_before_close(void **state) {
    check_receive_status("complete", AM_SUCCESS, 200);
}

void test_receive_close_delimited_response(void **state) {
    check_receive_status("close-delimited", AM_SUCCESS, 200);
}

void test_receive_header_size_limit(void **state) {
    check_receive_status("headers-at-limit", AM_SUCCESS, 200);
    check_receive_status("headers-over-limit", AM_EPROTO, 0);
    check_receive_status("header-name-over-limit", AM_EPROTO, 0);
}

void test_receive_chunked_response_after_continue(void **state) {
    check_receive_status("chunked-after-continue", AM_SUCCESS, 200);
}

void test_receive_response_after_proxy_connect(void **state) {
    const char *openam_url = getenv("AM_TEST_OPENAM_URL");
    am_net_options_t options = test_net_options();
    struct url origin;
    int status, httpcode = 0;

    if (getenv("AM_TEST_OPENAM_FIXTURE") == NULL) skip();
    assert_int_equal(parse_url(openam_url, &origin), AM_SUCCESS);
    if (origin.ssl) skip();

    options.proxy_host = origin.host;
    options.proxy_port = origin.port;
    am_net_init();
    status = am_url_validate(0, openam_url, &options, &httpcode);
    am_net_shutdown();
    am_net_init_ssl_reset();

    assert_int_equal(status, AM_SUCCESS);
    assert_int_equal(httpcode, 200);
}

static void run_logout_worker(const char *receive_url, const char *scenario, const char *token) {
    struct logout_worker_data *work = calloc(1, sizeof (*work));
    assert_non_null(work);
    work->token = strdup(token);
    am_asprintf(&work->openam, "%s/%s", receive_url, scenario);
    work->options = malloc(sizeof (*work->options));
    assert_non_null(work->token);
    assert_non_null(work->openam);
    assert_non_null(work->options);
    *work->options = test_net_options();
    if (work->options->cert_ca_file != NULL) {
        work->options->cert_ca_file = strdup(work->options->cert_ca_file);
        assert_non_null(work->options->cert_ca_file);
    }
    session_logout_worker(work);
}

static int logout_cache_status(am_request_t *request, const char *token) {
    struct am_namevalue *session = NULL;
    struct am_policy_result *policy = NULL;
    uint64_t timestamp = 0;
    int status = am_get_session_policy_cache_entry(request, token, &policy, &session, &timestamp);
    delete_am_namevalue_list(&session);
    delete_am_policy_result_list(&policy);
    return status;
}

void test_logout_removes_cached_session_after_response(void **state) {
    const char *const failures[] = { "eof", "unavailable", "forbidden", "logout-exception" };
    const char *receive_url = getenv("AM_TEST_RECEIVE_URL");
    const char *token = "fixture-logout-cache";
    struct am_namevalue value = { .ns = 3, .vs = 5, .n = "uid", .v = "agent" };
    am_config_t config = { .token_cache_valid = 60 };
    am_request_t request = { .conf = &config };
    am_request_t sibling = { .instance_id = 1, .conf = &config };
    int after_failure[ARRAY_SIZE(failures)], sibling_after_failure[ARRAY_SIZE(failures)];
    int after_success, sibling_after_success;
    size_t i;

    if (receive_url == NULL) skip();
    am_cache_destroy();
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
    assert_int_equal(am_add_session_policy_cache_entry(&request, token, NULL, &value), AM_SUCCESS);
    assert_int_equal(am_add_session_policy_cache_entry(&sibling, token, NULL, &value), AM_SUCCESS);

    am_net_init();
    for (i = 0; i < ARRAY_SIZE(failures); i++) {
        run_logout_worker(receive_url, failures[i], token);
        after_failure[i] = logout_cache_status(&request, token);
        sibling_after_failure[i] = logout_cache_status(&sibling, token);
    }
    run_logout_worker(receive_url, "complete", token);
    after_success = logout_cache_status(&request, token);
    sibling_after_success = logout_cache_status(&sibling, token);
    am_net_shutdown();
    am_net_init_ssl_reset();
    am_cache_destroy();

    for (i = 0; i < ARRAY_SIZE(failures); i++) {
        assert_int_equal(after_failure[i], AM_SUCCESS);
        assert_int_equal(sibling_after_failure[i], AM_SUCCESS);
    }
    assert_int_equal(after_success, AM_NOT_FOUND);
    assert_int_equal(sibling_after_success, AM_NOT_FOUND);
}
