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

#include <stdio.h>
#include <string.h>
#include <setjmp.h>

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "cmocka.h"

typedef am_return_t (* am_state_func_t)(am_request_t *);

void am_test_get_state_funcs(am_state_func_t const ** func_array_p, int * func_array_len_p);
void am_net_init();
void am_net_shutdown();
void am_worker_pool_init_reset();
void am_net_init_ssl_reset();

#define TOKEN_NAME "C-name"
#define TEST_TOKEN_VALUE "AQIC5wM2LY4Sfcyro187TdQ7LJIs373_tJP4Lb2VXBv-Qoc.*AAJTSQACMDEAAlNLABM5MjExNjg2Nzk3Mjg3MjI4MDA2*"

/**
 * Compare only the prefix against the string.
 * Return the result of strncmp, so 0 means no differences, etc.
 */
int compare_prefix(char* prefix, char* string) {
    return strncmp(prefix, string, strlen(prefix));
}

static am_status_t am_get_url_encoded_token_url(struct am_request* request)
{
    char* path = "/d/e/f;1=2";

    char* token = TEST_TOKEN_VALUE;

    char* url = NULL;
    am_asprintf(&url, "http://a.b.c:80/%s?g=h&%s=%s&i=j", path, TOKEN_NAME, token);
    
    request->orig_url = url;
    
    return AM_SUCCESS;
}

static am_status_t get_valid_path_url(struct am_request* request)
{
    /* an unnormalised path */
    char* path = "/x/y/../../d/e/f";
    char* token = TEST_TOKEN_VALUE;
    
    char* url = NULL;
    am_asprintf(&url, "http://a.b.c:80/%s?g=h&%s=%s&i=j", path, TOKEN_NAME, token);
    request->orig_url = url;
    
    return AM_SUCCESS;
}

static am_status_t get_invalid_path_url(struct am_request* request)
{
    /* the original intention was to check that the normalisation threw out this path */
    char* path = "/x/../../../d/e/f";
    char* token = TEST_TOKEN_VALUE;
    
    char* url = NULL;
    am_asprintf(&url, "http://a.b.c:80/%s?g=h&%s=%s&i=j", path, TOKEN_NAME, token);
    request->orig_url = url;
    
    return AM_SUCCESS;
}


static am_status_t am_get_SAML_post_url(struct am_request* request)
{
    /* note that the parser does not accept namespaces and it does not normalize character content.*/
    
    char* saml =
    "<x xmlns:saml=\"http:/w3c.org/nonsense#id\">"
    "<saml:NameIdentifier>"TEST_TOKEN_VALUE"</saml:NameIdentifier>"
    "</x>";
    
    char* url = NULL;
    size_t len = strlen(saml);
    char* base64XML = base64_encode(saml, &len);
    
    am_asprintf(&url, "http://a.b.c:80/d/e/f?g=h&LARES=%s&i=j", base64XML);
    
    request->orig_url = url;
    
    return AM_SUCCESS;
}

/*****************************************************************************************************/

void test_setup_with_simple_token(void **state) {

    am_state_func_t const* func_array = NULL;
    int array_len = 0;    
    am_state_func_t setup;
    
    struct ctx {
        void *dummy;
    } ctx;
    
    am_config_t config = {
        .instance_id            = 0,
        .agenturi               = "https://www.override.com:90/am",
        
        .override_protocol      = AM_TRUE,
        .override_host          = AM_TRUE,
        .override_port          = AM_FALSE,
        
        .cookie_name            = TOKEN_NAME,
        
        .resolve_client_host    = 0,
    };
    
    am_request_t request = {
        .instance_id            = 0,
        .conf                   = &config,
        .ctx                    = &ctx,
        .am_get_request_url_f   = am_get_url_encoded_token_url,
        
        .client_ip              = "209.173.53.167",
        .client_host            = "d.e.f",
        
        .method                 = AM_REQUEST_GET,
        .token                  = NULL,
    };
    
    am_test_get_state_funcs(&func_array, &array_len);
    setup = func_array [0];
    
    am_net_init();
    
    assert_int_equal(setup(&request), AM_OK);
    assert_int_equal(compare_prefix("https://www.override.com:80/d/e/f", request.overridden_url), 0);
    assert_string_equal(TEST_TOKEN_VALUE, request.token);
    
    am_net_shutdown();
    am_net_init_ssl_reset();
}



void test_setup_with_valid_path(void **state) {

    am_state_func_t const* func_array = NULL;
    int array_len = 0;
    am_state_func_t setup;
    
    struct ctx {
        void *dummy;
    } ctx;
        
    am_config_t config = {
        .instance_id            = 0,
        .agenturi               = "https://www.override.com:90/am",
        
        .override_protocol      = AM_TRUE,
        .override_host          = AM_TRUE,
        .override_port          = AM_FALSE,
        
        .cookie_name            = TOKEN_NAME,
        
        .resolve_client_host    = 0,
    };
    
    am_request_t request = {
        .instance_id            = 0,
        .conf                   = &config,
        .ctx                    = &ctx,
        .am_get_request_url_f   = get_valid_path_url,
        
        .client_ip              = "2001:5c0:9168:0:0:0:0:1",
        .client_host            = "d.e.f:8090",
        
        .method                 = AM_REQUEST_GET,
        .token                  = NULL,
    };
    
    am_test_get_state_funcs(&func_array, &array_len);
    setup = func_array [0];
    
    am_net_init();
    
    assert_int_equal(setup(&request), AM_OK);
    assert_int_equal(compare_prefix("https://www.override.com:80/d/e/f", request.overridden_url), 0);
    assert_string_equal("/d/e/f", request.url.path);
    assert_string_equal("?g=h&i=j", request.url.query);
    assert_string_equal(TEST_TOKEN_VALUE, request.token);
    
    am_net_shutdown();
    am_net_init_ssl_reset();
}



void test_setup_with_invalid_path(void **state) {

    am_state_func_t const* func_array = NULL;
    int array_len = 0;
    am_state_func_t setup;
    
    struct ctx {
        void *dummy;
    } ctx;
    
    am_config_t config = {
        .instance_id            = 0,
        .agenturi               = "https://www.override.com:90/am",
        
        .override_protocol      = AM_TRUE,
        .override_host          = AM_TRUE,
        .override_port          = AM_FALSE,
        
        .cookie_name            = TOKEN_NAME,
        
        .resolve_client_host    = 0,
    };
    
    am_request_t request = {
        .instance_id            = 0,
        .conf                   = &config,
        .ctx                    = &ctx,
        .am_get_request_url_f   = get_invalid_path_url,
        
        .client_ip              = "2001:5c0:9168:0:0:0:0:1",
        .client_host            = "d.e.f:8080",
        
        .method                 = AM_REQUEST_GET,
        .token                  = NULL,
    };
    
    am_test_get_state_funcs(&func_array, &array_len);
    setup = func_array [0];
    
    am_net_init();
  
    /* this should fail because the invalid path tried to refer outside of the root */
    assert_int_equal(setup(&request), AM_SUCCESS);
    
    /* however, we have accepted the URL and the resulting path is this: */
    assert_string_equal(request.url.path, "/d/e/f");
    
    am_net_shutdown();
    am_net_init_ssl_reset();
}


void test_setup_with_SAML_token(void **state) {

    am_state_func_t const* func_array = NULL;
    int array_len = 0;
    am_state_func_t setup;
    
    struct ctx {
        void *dummy;
    } ctx;
    
    am_config_t config = {
        .instance_id            = 0,
        .agenturi               = "https://www.override.com:90/am",
        
        .override_protocol      = AM_TRUE,
        .override_host          = AM_FALSE,
        .override_port          = AM_TRUE,
        
        .cookie_name            = TOKEN_NAME,
        
        .cdsso_enable           = 1,
        
        .resolve_client_host    = 0,
    };
    
    am_request_t request = {
        .instance_id            = 0,
        .conf                   = &config,
        
        .ctx                    = &ctx,
        .am_get_request_url_f   = am_get_SAML_post_url,
        
        .client_ip              = "209.173.53.167,09.173.53.168",
        .client_host            = "d.e.f:37289423,g.h.i",
        
        .method                 = AM_REQUEST_POST,
        .content_type           = "application/xml",
        .token                  = NULL,
    };
    
    am_test_get_state_funcs(&func_array, &array_len);
    setup = func_array [0];
    
    am_net_init();
    
    assert_int_equal(setup(&request), AM_OK);
    assert_int_equal(compare_prefix("https://a.b.c:90/d/e/f", request.overridden_url), 0);
    assert_string_equal(TEST_TOKEN_VALUE, request.token);
    assert_string_equal("209.173.53.167", request.client_ip);
    assert_string_equal("d.e.f", request.client_host);
    
    am_net_shutdown();
    am_net_init_ssl_reset();
}



void test_setup_with_resolve_host(void **state) {

    am_state_func_t const* func_array = NULL;
    int array_len = 0;
    am_state_func_t setup;
    struct sockaddr_in6 loopback = {0};
    char loopback_host[NI_MAXHOST];
    
    struct ctx {
        void *dummy;
    } ctx;
    
    am_config_t config = {
        .instance_id            = 0,
        .agenturi               = "https://www.override.com:90/am",
        
        .override_protocol      = AM_TRUE,
        .override_host          = AM_TRUE,
        .override_port          = AM_FALSE,
        
        .cookie_name            = TOKEN_NAME,
        
        .resolve_client_host    = 1,
    };
    
    am_request_t request = {
        .instance_id            = 0,
        .conf                   = &config,
        .ctx                    = &ctx,
        .am_get_request_url_f   = get_valid_path_url,
        
        .client_ip              = "::1,2001:db8::1",
        .client_host            = "supplied.invalid",
        
        .method                 = AM_REQUEST_GET,
        .token                  = NULL,
    };
    
    am_test_get_state_funcs(&func_array, &array_len);
    setup = func_array [0];
    
    am_net_init();
    /* The canonical loopback name varies across operating systems. */
    loopback.sin6_family = AF_INET6;
    assert_int_equal(INETPTON(AF_INET6, "::1", &loopback.sin6_addr), 1);
    assert_int_equal(getnameinfo((struct sockaddr *) &loopback, sizeof(loopback),
            loopback_host, sizeof(loopback_host), NULL, 0, NI_NAMEREQD), 0);
    
    assert_int_equal(setup(&request), AM_OK);
    assert_int_equal(compare_prefix("https://www.override.com:80/d/e/f", request.overridden_url), 0);
    assert_string_equal("/d/e/f", request.url.path);
    assert_string_equal("?g=h&i=j", request.url.query);
    assert_string_equal("::1", request.client_ip);
    assert_string_equal(loopback_host, request.client_host);
    assert_string_equal(TEST_TOKEN_VALUE, request.token);
    
    am_net_shutdown();
    am_net_init_ssl_reset();
}

static am_status_t read_post_data(am_request_t *request) {
    request->post_data_sz = 3;
    return AM_SUCCESS;
}

static am_status_t fail_to_restore_post_data(am_request_t *request) {
    (void)request;
    return AM_FILE_ERROR;
}

void test_validate_token_stops_on_post_restore_failure(void **state) {
    am_state_func_t const *func_array = NULL;
    int array_len = 0;
    am_config_t config = {
        .cdsso_enable = AM_TRUE,
        .cookie_name = TOKEN_NAME,
    };
    am_request_t request = {
        .conf = &config,
        .method = AM_REQUEST_POST,
        .am_get_post_data_f = read_post_data,
        .am_set_post_data_f = fail_to_restore_post_data,
    };

    (void)state;
    am_test_get_state_funcs(&func_array, &array_len);
    assert_int_equal(func_array[3](&request), AM_FAIL);
    assert_int_equal(request.status, AM_FILE_ERROR);
}

static am_status_t unexpected_post_replay(am_request_t *request, const char *text, const char *content_type) {
    (void)request;
    (void)text;
    (void)content_type;
    fail_msg("A POST replay response was sent without a restored body");
    return AM_ERROR;
}

static am_status_t fail_to_restore_pdp_data(am_request_t *request) {
    int *restore_calls = request->ctx;
    ++*restore_calls;
    return AM_FILE_ERROR;
}

void test_pdp_distinguishes_restore_failure_from_missing_entry(void **state) {
    char key[37];
    char *cached_url = NULL, *cached_file = NULL, *cached_content_type = NULL;
    int cached_method, restore_calls = 0, calls_after_restore;
    am_state_func_t const *func_array = NULL;
    int array_len = 0;
    am_config_t config = { .pdp_cache_valid = 60 };
    am_request_t request = {
        .conf = &config,
        .ctx = &restore_calls,
        .status = AM_SUCCESS,
        .is_dummypost_url = AM_TRUE,
        .am_set_post_data_f = fail_to_restore_pdp_data,
        .am_set_custom_response_f = unexpected_post_replay,
    };
    am_status_t restore_status, missing_file_status, cache_status;

    (void)state;
    uuid(key, sizeof (key));
    snprintf(request.url.query, sizeof (request.url.query), "?%s", key);
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
    assert_int_equal(write_file(key, "a=b", 3), 3);
    assert_int_equal(am_add_pdp_cache_entry(&request, key, "http://example.test/",
            key, "application/x-www-form-urlencoded", AM_REQUEST_POST), AM_SUCCESS);
    am_test_get_state_funcs(&func_array, &array_len);

    assert_int_equal(func_array[array_len - 1](&request), AM_OK);
    restore_status = request.status;
    calls_after_restore = restore_calls;
    am_request_free(&request);
    request.post_data_fn = NULL;
    assert_int_equal(unlink(key), 0);

    request.status = AM_SUCCESS;
    assert_int_equal(am_add_pdp_cache_entry(&request, key, "http://example.test/",
            key, "application/x-www-form-urlencoded", AM_REQUEST_POST), AM_SUCCESS);
    assert_int_equal(func_array[array_len - 1](&request), AM_OK);
    missing_file_status = request.status;
    cache_status = am_get_pdp_cache_entry(&request, key, &cached_url, &cached_file,
            &cached_content_type, &cached_method);
    AM_FREE(cached_url, cached_file, cached_content_type);

    request.status = AM_SUCCESS;
    assert_int_equal(func_array[array_len - 1](&request), AM_OK);
    assert_int_equal(am_cache_shutdown(), AM_SUCCESS);

    assert_int_equal(restore_status, AM_ERROR);
    assert_int_equal(calls_after_restore, 1);
    assert_int_equal(missing_file_status, AM_NOT_FOUND);
    assert_int_equal(cache_status, AM_NOT_FOUND);
    assert_int_equal(request.status, AM_NOT_FOUND);
    assert_int_equal(restore_calls, 1);
}
