/*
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
 * Copyright 2026 3A Systems, LLC.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "cmocka.h"

typedef am_return_t (*request_state_fn)(am_request_t *);
void am_test_get_state_funcs(request_state_fn const **states, int *count);

static request_state_fn get_state(int index) {
    request_state_fn const *states;
    int count;

    am_test_get_state_funcs(&states, &count);
    assert_true(index < count);
    return states[index];
}

void test_url_validation_with_pcre2_pattern(void **state) {
    am_config_t conf = { .url_check_regex = "(?<=https?://)example[.]test/images$" };
    am_request_t request = { .conf = &conf, .overridden_url = "https://example.test/images" };
    request_state_fn validate_url = get_state(1);

    assert_int_equal(validate_url(&request), AM_OK);
    request.overridden_url = "https://example.test/home";
    assert_int_equal(validate_url(&request), AM_FAIL);
    assert_int_equal(request.status, AM_FORBIDDEN);
}

void test_url_validation_rejects_invalid_regex(void **state) {
    am_config_t conf = { .url_check_regex = "(" };
    am_request_t request = { .conf = &conf, .overridden_url = "https://example.test/images" };

    assert_int_equal(get_state(1)(&request), AM_FAIL);
    assert_int_equal(request.status, AM_FORBIDDEN);
}

void test_regex_match_preserves_newline_and_capture_behavior(void **state) {
    assert_int_equal(match(0, "\r", "^.$"), AM_FAIL);
    assert_int_equal(match(0, "\r", "(*LF)^.$"), AM_OK);
    assert_int_equal(match(0, "images", "^(images)$"), AM_OK);
}

void test_not_enforced_invalid_regex_uses_list_result(void **state) {
    am_config_map_t entry = { .name = "0", .value = "(" };
    am_config_t conf = {
        .not_enforced_map = &entry, .not_enforced_map_sz = 1,
        .not_enforced_regex_enable = AM_TRUE
    };
    am_request_t request = { .conf = &conf, .overridden_url = "https://example.test/images" };
    request_state_fn handle_not_enforced = get_state(5);

    assert_int_equal(handle_not_enforced(&request), AM_OK);
    assert_int_equal(request.not_enforced, AM_FALSE);

    conf.not_enforced_invert = AM_TRUE;
    assert_int_equal(handle_not_enforced(&request), AM_QUIT);
    assert_int_equal(request.not_enforced, AM_TRUE);
}

void test_xml_configuration_extracts_regex_map_groups(void **state) {
    const char xml[] = "<identitydetails>"
        "<attribute name=\"" AM_AGENTS_CONFIG_ATTR_PROFILE_MAP "\">"
        "<value>[mail] = X-Email</value><value>[cn]=X-Name</value>"
        "</attribute></identitydetails>";
    am_config_t *conf = am_parse_config_xml(0, xml, sizeof xml - 1, AM_FALSE);

    assert_non_null(conf);
    assert_int_equal(conf->profile_attr_map_sz, 2);
    assert_string_equal(conf->profile_attr_map[0].name, "mail");
    assert_string_equal(conf->profile_attr_map[0].value, "X-Email");
    assert_string_equal(conf->profile_attr_map[1].name, "cn");
    assert_string_equal(conf->profile_attr_map[1].value, "X-Name");
    am_config_free(&conf);
}

void test_pdp_request_extracts_key_from_query(void **state) {
    am_config_t conf = { 0 };
    am_request_t request = {
        .conf = &conf,
        .url = {
            .path = "/dummypost/ampostpreserve",
            .query = "?key=12345678-1234-1234-1234-123456789abc&other=value"
        }
    };

    assert_int_equal(get_state(5)(&request), AM_QUIT);
    assert_int_equal(request.is_dummypost_url, AM_TRUE);
    assert_string_equal(request.url.query, "?12345678-1234-1234-1234-123456789abc");
}
