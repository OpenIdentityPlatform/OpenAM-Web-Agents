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
 * Copyright 2014 - 2016 ForgeRock AS.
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
#include "agent_cache.h"
#include "cmocka.h"

void* am_parse_policy_xml(unsigned long instance_id, const char* xml, size_t xml_sz, int scope);
void am_worker_pool_init_reset();
void am_net_init_ssl_reset();

void agent_memory_print(pid_t pid);

int am_purge_caches(unsigned long instance_id, time_t expiry_time);
void dump_cache_memory(void);

char* policy_xml = "<PolicyService version='1.0' revisionNumber='60'>"
    "<PolicyResponse requestId='4' issueInstant='1424783306343' >"
    " <ResourceResult name='http://vb2.local.com:80/testwebsite'>"
    "  <PolicyDecision>"
    "   <ResponseAttributes> <!-- these can have multiple (0..n) value elements -->"
    "    <AttributeValuePair>"
    "     <Attribute name='Attributes,key:0,0'/> <Value>Attributes,value:0,0,0</Value> <Value>Attributes,value:0,0,1</Value>"
    "     </AttributeValuePair>"
    "    <AttributeValuePair>"
    "     <Attribute name='Attributes,key:0,1'/> <Value>Attributes,value:0,1,0</Value>"
    "    </AttributeValuePair>"
    "   </ResponseAttributes>"

    "   <ActionDecision timeToLive='1234'> <!-- these can have no value elements, which defaults to ? -->"
    "    <AttributeValuePair>"
    "     <Attribute name='PUT'/> <Value>deny</Value>"
    "    </AttributeValuePair>"
    "    <Advices>"
    "     <AttributeValuePair>"
    "      <Attribute name='Advices,key:0,0'/> <Value>Advices,value:0,0,0</Value>"
    "     </AttributeValuePair>"
    "     <AttributeValuePair>"
    "      <Attribute name='Advices,key:0,1'/> <Value>Advices,value:0,1,0</Value>"
    "     </AttributeValuePair>"
    "    </Advices>"
    "   </ActionDecision>"

    "   <ActionDecision timeToLive='5678'>"
    "    <AttributeValuePair>"
    "     <Attribute name='GET'/> <Value>allow</Value>"
    "    </AttributeValuePair>"
    "    <Advices>"
    "     <AttributeValuePair>"
    "      <Attribute name='Advices,key:0,0'/> <Value>Advices,value:0,0,0</Value>"
    "     </AttributeValuePair>"
    "     <AttributeValuePair>"
    "      <Attribute name='Advices,key:0,1'/> <Value>Advices,value:0,1,0</Value>"
    "     </AttributeValuePair>"
    "    </Advices>"
    "    </ActionDecision>"

    "    <ActionDecision timeToLive='9012'>"
    "     <AttributeValuePair>"
    "      <Attribute name='POST'/> <Value>allow</Value>"
    "     </AttributeValuePair>"
    "     <Advices>"
    "      <AttributeValuePair>"
    "       <Attribute name='Advices,key:0,0'/> <Value>Advices,value:0,0,0</Value>"
    "      </AttributeValuePair>"
    "      <AttributeValuePair>"
    "       <Attribute name='Advices,key:0,1'/> <Value>Advices,value:0,1,0</Value>"
    "      </AttributeValuePair>"
    "      <AttributeValuePair>"
    "       <Attribute name='Advices,key:0,2'/> <Value>Advices,value:0,2,0</Value>"
    "      </AttributeValuePair>"
    "     </Advices>"
    "    </ActionDecision>"

    "    <ResponseDecisions>"
    "     <AttributeValuePair>"
    "      <Attribute name='Decision,key:0,0'/> <Value>Decision,value:0,0,0</Value>"
    "     </AttributeValuePair>"
    "     <AttributeValuePair>"
    "      <Attribute name='Decision,key:0,1'/> <Value>Decision,value:0,1,0</Value>"
    "     </AttributeValuePair>"
    "     <AttributeValuePair>"
    "      <Attribute name='Decision,key:0,2'/> <Value>Decision,value:0,2,0</Value>"
    "     </AttributeValuePair>"
    "    </ResponseDecisions>"
    "   </PolicyDecision>"
    " </ResourceResult>"
    "</PolicyResponse>"
    "</PolicyService>";


char* policy_for_url =
    "<PolicyService version=\"1.0\" revisionNumber=\"60\">"
    "    <PolicyResponse requestId=\"4\" issueInstant=\"9999999999999\" >"
    "        <ResourceResult name=\"%s\">"
    "            <PolicyDecision>"
    "                <ResponseAttributes>"
    "                </ResponseAttributes>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"POST\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"PATCH\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"GET\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"DELETE\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"OPTIONS\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"HEAD\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "                <ActionDecision timeToLive=\"9999999999999999999\">"
    "                    <AttributeValuePair>"
    "                        <Attribute name=\"PUT\"/>"
    "                        <Value>allow</Value>"
    "                    </AttributeValuePair>"
    "                    <Advices>"
    "                    </Advices>"
    "                </ActionDecision>"
    "            </PolicyDecision>"
    "        </ResourceResult>"
    "   </PolicyResponse>"
    "</PolicyService>";


char* pll = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
    "<ResponseSet vers='1.0' svcid='poicy' reqid='48'>"
    "  <Response><![CDATA[%s]]></Response>"
    "</ResponseSet>";


/**
 * Substitute our chosen URL into the "policy for url" string above.  That way we can pretend
 * we're getting different responses for different URLs. All the values are "allow" anyway.
 */
static char* get_policy_for_url(const char* url) {
    char* buff1 = NULL;
    char* result = NULL;
    
    am_asprintf(&buff1, policy_for_url, url);
    if (buff1 == NULL) {
        return NULL;
    }
    
    am_asprintf(&result, pll, buff1);
    am_free(buff1);
    
    return result;
}

static void test_namevalue_pair(const char* prefix, struct am_namevalue* nvp)
{
    int key_policy_seq, key_attr_seq;
    int value_policy_seq, value_attr_seq, value_value_seq;
    
    char* key_format = NULL;
    char* value_format = NULL;

    am_asprintf(&key_format, "%s%s", prefix, ",key:%d,%d");
    am_asprintf(&value_format, "%s%s", prefix, ",value:%d,%d,%d");
    
    assert_int_equal(sscanf(nvp->n, key_format, &key_policy_seq, &key_attr_seq), 2);
    assert_int_equal(sscanf(nvp->v, value_format, &value_policy_seq, &value_attr_seq, &value_value_seq), 3);
    assert_int_equal(key_policy_seq, value_policy_seq);
    assert_int_equal(key_attr_seq, value_attr_seq);
    
    free(key_format);
    free(value_format);
}

static int test_attributes(const char * prefix, struct am_namevalue * head)
{
    struct am_namevalue * nvp;
    int count = 0;
    for (nvp = head; nvp; nvp = nvp->next) {
        test_namevalue_pair(prefix, nvp);
        count++;
    }
    return count;
}

static void test_policy_structure(struct am_policy_result * result)
{
    struct am_policy_result* r = result;
    struct am_action_decision* ad = r != NULL ? r->action_decisions : NULL;
    
    assert_non_null(r);

    assert_string_equal(r->resource, "http://vb2.local.com:80/testwebsite");
    assert_int_equal(test_attributes("Attributes", r->response_attributes), 3);
    assert_int_equal(test_attributes("Decision", r->response_decisions), 3);
    
    assert_non_null(ad);
    
    assert_string_equal(am_method_num_to_str(ad->method), "PUT");
    assert_string_equal(ad->action ? "allow" : "deny", "deny");
    assert_int_equal(ad->ttl, 1234);
    assert_int_equal(test_attributes("Advices", ad->advices), 2);

    ad = ad->next;
    
    assert_non_null(ad);

    assert_string_equal(am_method_num_to_str(ad->method), "GET");
    assert_string_equal(ad->action ? "allow" : "deny", "allow");
    assert_int_equal(ad->ttl, 5678);
    
    assert_int_equal(test_attributes("Advices", ad->advices), 2);

    ad = ad->next;

    assert_non_null(ad);

    assert_string_equal(am_method_num_to_str(ad->method), "POST");
    assert_string_equal(ad->action ? "allow" : "deny", "allow");
    assert_int_equal(ad->ttl, 9012);
    assert_int_equal(test_attributes("Advices", ad->advices), 3);

    delete_am_policy_result_list(&result);
}

/***************************************************************************************************/

void test_policy_result_reader(void **state) {

    size_t size;
    char* buffer = NULL;
    struct am_policy_result* result;

    am_asprintf(&buffer, pll, policy_xml);
    size = strlen(pll);
    result = am_parse_policy_xml(0l, buffer, size, 0);

    free(buffer);

    test_policy_structure(result);
}

static void test_log_callback(void *arg, char *name, int error) {
    int *pcount = arg;
    (*pcount)++;
    printf("%s -> error %d (%s)\n", name, error, strerror(error));
}

static void cleardown() {
    int clearup_count = 0;

    am_cache_destroy();
}

void test_policy_cache_simple(void **state) {
    
    am_config_t config = { .token_cache_valid = 100 };
    am_request_t request = { .conf = &config } ;
    char* buffer = NULL;
    struct am_policy_result * result;
    uint64_t ets;
    struct am_policy_result * r = NULL;
    struct am_namevalue * session = NULL;
    
    request.conf = &config;
    
    am_asprintf(&buffer, pll, policy_xml);
    result = am_parse_policy_xml(0l, buffer, strlen(buffer), 0);
    
    free(buffer);
    
    // destroy the cache, if it exists
    cleardown();
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
        
    am_add_session_policy_cache_entry(&request, "Policy-key", result, NULL);
    delete_am_policy_result_list(&result);

    am_get_session_policy_cache_entry(&request, "Policy-key", &r, &session, &ets);
    
    am_cache_shutdown();
    
    test_policy_structure(r);
}


void test_policy_cache_separates_agent_instances(void **state) {
    am_config_t config = { .token_cache_valid = 60, .pdp_cache_valid = 60 };
    am_request_t first = { .instance_id = 101, .conf = &config };
    am_request_t second = { .instance_id = 102, .conf = &config };
    struct am_namevalue alice = { .n = "uid", .v = "alice", .ns = 3, .vs = 5 };
    struct am_namevalue bob = { .n = "uid", .v = "bob", .ns = 3, .vs = 3 };
    struct am_namevalue *session = NULL;
    struct am_policy_result *policy = NULL;
    uint64_t timestamp = 0;
    char *url = NULL, *file = NULL, *type = NULL;
    int method;

    (void) state;
    am_cache_destroy();
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);

    assert_int_equal(am_add_session_policy_cache_entry(&first, "session", NULL, &alice), AM_SUCCESS);
    assert_int_equal(am_get_session_policy_cache_entry(&second, "session", &policy, &session,
            &timestamp), AM_NOT_FOUND);
    assert_int_equal(am_add_session_policy_cache_entry(&second, "session", NULL, &bob), AM_SUCCESS);
    assert_int_equal(am_remove_session_policy_cache_entry(first.instance_id, "session"), AM_SUCCESS);
    assert_int_equal(am_get_session_policy_cache_entry(&second, "session", &policy, &session,
            &timestamp), AM_SUCCESS);
    assert_non_null(session);
    assert_string_equal(session->v, "bob");
    delete_am_namevalue_list(&session);

    assert_int_equal(am_add_pdp_cache_entry(&first, "session", "/first", "0", "text/plain",
            AM_REQUEST_POST), AM_SUCCESS);
    assert_int_equal(am_get_pdp_cache_entry(&second, "session", &url, &file, &type, &method),
            AM_NOT_FOUND);
    assert_int_equal(am_remove_pdp_cache_entry(second.instance_id, "session"), AM_SUCCESS);

    assert_int_equal(am_add_session_policy_cache_entry(&first, "session", NULL, &alice), AM_SUCCESS);
    assert_int_equal(am_add_session_policy_cache_entry(&second, "session:other", NULL, &bob), AM_SUCCESS);
    am_invalidate_session_cache_entries("session");
    assert_int_equal(am_get_session_policy_cache_entry(&first, "session", &policy, &session,
            &timestamp), AM_NOT_FOUND);
    assert_int_equal(am_get_session_policy_cache_entry(&second, "session", &policy, &session,
            &timestamp), AM_NOT_FOUND);
    assert_int_equal(am_get_session_policy_cache_entry(&second, "session:other", &policy, &session,
            &timestamp), AM_SUCCESS);
    assert_non_null(session);
    assert_string_equal(session->v, "bob");
    delete_am_namevalue_list(&session);
    assert_int_equal(am_get_pdp_cache_entry(&first, "session", &url, &file, &type, &method),
            AM_SUCCESS);
    assert_string_equal(url, "/first");
    AM_FREE(url, file, type);
    assert_int_equal(am_cache_shutdown(), AM_SUCCESS);
}


const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789*";


void create_random_cache_key(char * buffer, size_t size)
{
    int i;
    size_t count = size - 1;
    size_t len = sizeof(alphabet) - 1;
    
    for (i = 0; i < count; i++) {
        buffer[i] = alphabet[rand() % len];
    }
    buffer[count] = 0;
}

static int test_cache_with_seed(int seed, int test_size, am_request_t * request, struct am_policy_result * result, am_bool_t error)
{
    int i;
    char key[16];
    int capacity = test_size;
    
    /* create initial entries */
    srand(seed);
    for(i = 0; i < test_size; i++) {
        create_random_cache_key(key, sizeof(key));
        if (am_add_session_policy_cache_entry(request, key, result, NULL) != AM_SUCCESS) {
            printf("test_cache_with_seed: capacity is %d\n", i);
            capacity = i;
            break;
        }
        if (i % 10000 == 0)
            printf("loaded %d..\n", i);
    }
    
    /* should refresh the whole lot */
    srand(seed);
    for(i = 0; i < capacity; i++) {
        create_random_cache_key(key, sizeof(key));
        if (error)
           assert_int_equal(am_add_session_policy_cache_entry(request, key, result, NULL), AM_SUCCESS);
        else
           am_add_session_policy_cache_entry(request, key, result, NULL);

        if (i % 10000 == 0)
            printf("reloaded %d..\n", i);
    }
    
    /* read them all back */
    srand(seed);
    for(i = 0; i < capacity; i++) {
        uint64_t ets;
        struct am_policy_result * r = NULL;
        struct am_namevalue * session = NULL;
        
        create_random_cache_key(key, sizeof(key));
        if (error) {
            assert_int_equal(am_get_session_policy_cache_entry(request, key, &r, &session, &ets), AM_SUCCESS);
            test_policy_structure(r);
        } else if (am_get_session_policy_cache_entry(request, key, &r, &session, &ets) == AM_SUCCESS) {
            test_policy_structure(r);
        }

        if (i % 10000 == 0)
            printf("read %d..\n", i);
    }
    return capacity;
}

static int test_cache(int test_size, am_request_t * request, struct am_policy_result * result) {
    return test_cache_with_seed(543542, test_size, request, result, AM_TRUE);
}


static void test_cache_keys(int test_size, char** keys, am_request_t* request, struct am_policy_result* result)
{
    int i;

    /* create initial entries */
    for(i = 0; i < test_size; i++) {
        assert_int_equal(am_add_session_policy_cache_entry(request, keys [i], result, NULL), AM_SUCCESS);
    }
    
    /* should refresh the whole lot */
    for(i = 0; i < test_size; i++) {
        assert_int_equal(am_add_session_policy_cache_entry(request, keys [i], result, NULL), AM_SUCCESS);
    }
    
    /* read them all back */
    for(i = 0; i < test_size; i++) {
        uint64_t ets;
        struct am_policy_result * r = NULL;
        struct am_namevalue * session = NULL;
        
        assert_int_equal(am_get_session_policy_cache_entry(request, keys [i], &r, &session, &ets), AM_SUCCESS);
        test_policy_structure(r);
    }
}



void test_policy_cache_many_entries(void **state) {

    const int test_size = 198;
    char* buffer = NULL;
    struct am_policy_result * result;
    
    am_config_t config;
    am_request_t request;
    
    memset(&config, 0, sizeof(am_config_t));
    config.token_cache_valid = 6000;
    memset(&request, 0, sizeof(am_request_t));
    request.conf = &config;
    
    am_asprintf(&buffer, pll, policy_xml);
    result = am_parse_policy_xml(0l, buffer, strlen(buffer), 0);
    
    free(buffer);
    
    // destroy the cache, if it exists
    cleardown();
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
        
    test_cache(test_size, &request, result);
    
    delete_am_policy_result_list(&result);
    
    am_cache_destroy();
}

void test_policy_cache_purge_many_entries(void **state) {
    const int count = 4096;
    am_config_t config = { .token_cache_valid = 0 };
    am_request_t request = { .conf = &config };
    struct am_policy_result *result, *cached = NULL;
    struct am_namevalue *session = NULL;
    char *buffer = NULL, key[32];
    uint64_t ets;
    int i;

    am_asprintf(&buffer, pll, policy_xml);
    result = am_parse_policy_xml(0, buffer, strlen(buffer), 0);
    free(buffer);
    assert_non_null(result);

    cleardown();
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
    for (i = 0; i < count; ++i) {
        snprintf(key, sizeof(key), "expire-%d", i);
        assert_int_equal(am_add_session_policy_cache_entry(&request, key, result, NULL), AM_SUCCESS);
    }
    config.token_cache_valid = 6000;
    assert_int_equal(am_add_session_policy_cache_entry(&request, "keep", result, NULL), AM_SUCCESS);

    /* Expiry is inclusive of the insertion second for zero-TTL entries. */
    sleep(1);
    cache_purge_expired_entries(getpid());
    cache_garbage_collect();
    for (i = 0; i < count; ++i) {
        snprintf(key, sizeof(key), "expire-%d", i);
        assert_int_equal(am_get_session_policy_cache_entry(&request, key, &cached, &session, &ets), AM_NOT_FOUND);
    }
    assert_int_equal(am_get_session_policy_cache_entry(&request, "keep", &cached, &session, &ets), AM_SUCCESS);
    test_policy_structure(cached);
    delete_am_policy_result_list(&result);
    am_cache_shutdown();
}

void test_policy_cache_purge_during_insert(void **state) {
    const int max_entries = 4096 * 10000;
    char key[16];
    char *buffer = NULL;
    struct am_policy_result *result, *cached = NULL;
    struct am_namevalue *session = NULL;
    uint64_t ets;
    int loaded, status;
    am_config_t config = { .token_cache_valid = 0 };
    am_request_t request = { .conf = &config };

    am_asprintf(&buffer, pll, policy_xml);
    result = am_parse_policy_xml(0l, buffer, strlen(buffer), 0);
    free(buffer);
    assert_non_null(result);

    cleardown();
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);

    /* Fill the cache until an insertion fails. Even a replacement needs a
     * spare allocation, since the new value is created before the old one is freed. */
    for (loaded = 0; loaded < max_entries; loaded++) {
        snprintf(key, sizeof(key), "key-%d", loaded);
        status = am_add_session_policy_cache_entry(&request, key, result, NULL);
        if (status != AM_SUCCESS) break;
    }
    assert_true(loaded >= 100 && loaded < max_entries);
    assert_int_equal(status, AM_ERROR);

    /* The cache uses whole seconds and keeps entries through the expiry second. */
    sleep(1);
    cache_purge_expired_entries(getpid());
    cache_garbage_collect();
    assert_int_equal(am_get_session_policy_cache_entry(&request, "key-0", &cached, &session, &ets), AM_NOT_FOUND);

    /* Retry the failed insertion and exercise replacement and readback after the purge. */
    config.token_cache_valid = 6000;
    assert_int_equal(am_add_session_policy_cache_entry(&request, key, result, NULL), AM_SUCCESS);
    assert_int_equal(am_get_session_policy_cache_entry(&request, key, &cached, &session, &ets), AM_SUCCESS);
    test_policy_structure(cached);
    assert_int_equal(test_cache_with_seed(321213, loaded / 2, &request, result, AM_TRUE), loaded / 2);

    delete_am_policy_result_list(&result);
    am_cache_shutdown();
}



/**
 * Now vary the incoming URL a bit and check we can get the same values out.
 */
void test_policy_cache_with_many_different_entries_single_session(void **state) {
    
    int                         i;
    char*                       buffer = NULL;
    struct am_policy_result *   policy_result;
    char                        fake_session[64];
    char*                       urls[] = {
        "http://agent.a-example.com:8080/allowed.html",
        "http://agent.b-example.com:8080/allowed.html?attr1=value1",
        "http://agent.c-example.com:8080/also-allowed.html",
        "http://agent.d-example.com:8080/allow.php",
        "http://agent.c-example.com:8080/also-allowed.html",
        "http://agent.e-example.com:8080/allowed/index.html",
        "http://agent.a-example.com:8080/allowed.html",
    };
    am_config_t                 config;
    am_request_t                request;
    
    // destroy the cache, if it exists
    cleardown();
    
    assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);
    create_random_cache_key(fake_session, sizeof(fake_session));
    
    /**
     * Add the URLS above into the cache via the same session id
     */
    for (i = 0; i < sizeof(urls)/sizeof(urls[0]); i++) {
        memset(&config, 0, sizeof(am_config_t));
        memset(&request, 0, sizeof(am_request_t));
        config.token_cache_valid = 10000;
        request.conf = &config;

        request.conf = &config;
        
        buffer = get_policy_for_url(urls[i]);
        policy_result = am_parse_policy_xml(0l, buffer, strlen(buffer), 0);
        free(buffer);
        
        assert_int_equal(am_add_session_policy_cache_entry(&request, fake_session, policy_result, NULL), AM_SUCCESS);
        delete_am_policy_result_list(&policy_result);
    }
    
    /**
     * Check we can retrieve the URLs above from the cache via the same session id
     */
    for (i = 0; i < sizeof(urls)/sizeof(urls[0]); i++) {
        uint64_t ets;
        struct am_policy_result * r = NULL;
        struct am_policy_result * result = NULL;
        struct am_namevalue * session = NULL;

        memset(&config, 0, sizeof(am_config_t));
        memset(&request, 0, sizeof(am_request_t));
        request.conf = &config;
        request.orig_url = urls[i];
                
        if (am_get_session_policy_cache_entry(&request, fake_session, &r, &session, &ets) == AM_SUCCESS) {
            
            am_bool_t found = AM_FALSE;
            for (result = r; result != NULL; result = result->next) {
                if (strcmp(result->resource, urls[i]) == 0) {
                    found = AM_TRUE;
                }
            }
            
            delete_am_policy_result_list(&r);

            if (found == AM_FALSE) {
                AM_LOG_ERROR(0, "Failed to match policy for URL %s, although results retrieved", urls[i]);
            }
            
            assert_int_equal(found, AM_TRUE);
        } else {
            AM_LOG_ERROR(0, "Failed to retrieve policy for URL %s", urls[i]);
        }
    }
        
    am_cache_shutdown();
}



struct test_cache_params {
    int test_size;
    int iterations;
    am_request_t * request;
    struct am_policy_result * result;
};

static void* test_cache_procedure(void * params)
{
    int i;
    struct test_cache_params * p = params;

    for (i = 0; i < p->iterations; i++) {
        test_cache_with_seed(47329847, p->test_size, p->request, p->result, AM_FALSE);
    }
    
    return 0;
}

static void* test_gc_procedure(void * params)
{
    volatile int *state = params;

    while (*state)
    {
        printf("*************gc start\n");
        cache_purge_expired_entries(getpid());
        printf("*************gc end\n");
#if defined _WIN32
        Sleep(500);
#else 
        usleep(500000);
#endif
    }

    printf("gc thread exiting\n");

    cache_purge_expired_entries(getpid());
    cache_garbage_collect();

    return 0;
}

void test_policy_cache_multithread(void **state) {
    
    am_config_t config;
    am_request_t request;
    char* buffer = NULL;
    struct am_policy_result* result;
    /* this must be slightly less than the maximum because re-use of shm chunks might use more space */
#define TEST_SIZE  4096*100
    int i;

    cleardown();
    
    memset(&config, 0, sizeof (am_config_t));
    config.token_cache_valid = 1;
    memset(&request, 0, sizeof (am_request_t));
    request.conf = &config;

    am_asprintf(&buffer, pll, policy_xml);
    result = am_parse_policy_xml(0l, buffer, strlen(buffer), 0);

    free(buffer);
    
    assert_non_null(result);
    
    if (result != NULL) {
        struct test_cache_params params = {
            .test_size = TEST_SIZE,

            .iterations = 1,

            .request = &request,
            .result = result,
        };

        long t0 = clock();
#define NTHREADS 4
        am_thread_t threads [NTHREADS];

        am_thread_t gc_thread;
        int gc_state = 1;

        double dt;
        
        assert_int_equal(am_cache_init(AM_DEFAULT_AGENT_ID), AM_SUCCESS);

        fprintf(stdout, "info: started multithreaded cache tests.. ");
        fflush(stdout);

        AM_THREAD_CREATE(gc_thread, test_gc_procedure, &gc_state);

        for (i = 0; i < NTHREADS; i++) {
            AM_THREAD_CREATE(threads[i], test_cache_procedure, &params);
        }

        for (i = 0; i < NTHREADS; i++) {
            AM_THREAD_JOIN(threads[i]);
        }

// wait for objects to expire
sleep(5);
        gc_state = 0;
        AM_THREAD_JOIN(gc_thread);

agent_memory_print(getpid());

        dt = ((double) (clock() - t0)) / CLOCKS_PER_SEC;
        fprintf(stdout, "finished after %lf secs\n", dt);

        assert_int_equal(am_cache_shutdown(), AM_SUCCESS);

        delete_am_policy_result_list(&result);
    }
    
    am_cache_destroy();
}


/**
 * This is an internal test of the mechanism for replaying a given number of randomly generated strings
 */
void test_key_creation(void **state) {

#define TEST_SIZE_1 10
    char* keys[TEST_SIZE_1];
    char key[64];
    int i;
    
    srand(543542);
    for(i = 0; i < TEST_SIZE_1; i++) {
        create_random_cache_key(key, sizeof(key));
        keys[i] = strdup(key);
    }
    
    srand(543542);
    for(i = 0; i < TEST_SIZE_1; i++) {
        create_random_cache_key(key, sizeof(key));
        assert_string_equal(key, keys[i]);
        free(keys[i]);
    }
}
