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

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "list.h"
#include "agent_cache.h"

/*
 * Session and Policy response attribute cache
 * ===============================================================
 * key: 'session:instance id:token value', bucket selected by token
 * 
 * Policy Change event cache
 * ===============================================================
 * key: AM_POLICY_CHANGE_KEY
 * 
 * PDP cache:
 * ===============================================================
 * key: 'instance id:uuid value'
 * 
 */

#define key_ln(blob)                    *(uint32_t *)(((char *)(blob)) + 1)
#define key_addr(blob)                   (((char *)(blob)) + 1 + sizeof(uint32_t))

#define SESSION_KEY_PREFIX              "session:"
#define AM_CACHE_GC_INTERVAL            "AM_CACHE_GC_INTERVAL"
#define AM_CACHE_GC_DEFAULT_INTERVAL    3

static am_timer_event_t                 *cache_timer = NULL;

static void cache_cleanup_event(void *arg) {
    pid_t pid;

    if (is_agent_memory_ready() == AM_SUCCESS && is_agent_cache_ready() == AM_SUCCESS) {
        pid = getpid();
        cache_readlock_total_barrier(pid); /* check that all rw locks can go past 0 locks */
        cache_purge_expired_entries(pid); /* purge expired cache entries, then deleted entries */
        cache_garbage_collect();
        cache_stats();
    }
}

int am_cache_worker_init() {

    unsigned int                         interval = AM_CACHE_GC_DEFAULT_INTERVAL;     /* seconds */
     
    char                                *env = getenv(AM_CACHE_GC_INTERVAL);

    if (ISVALID(env)) {
        char                            *endp = NULL;
        unsigned int                     v = strtol(env, &endp, 0);

        if (env < endp && *endp == '\0' && 0 < v) {
            interval = v;
        }
    }

    if (cache_timer != NULL) {
        return AM_SUCCESS;
    }

    cache_timer = am_create_timer_event(AM_TIMER_EVENT_RECURRING, interval, NULL, cache_cleanup_event);

    if (cache_timer == NULL) {
        return AM_ENOMEM;
    }

    if (cache_timer->error != 0) {
        return AM_ERROR;
    }

    am_start_timer_event(cache_timer);

    return AM_SUCCESS;

}

void am_cache_worker_shutdown() {

    am_close_timer_event(cache_timer);
    cache_timer = NULL;

}


/*
 * boolean test of equality between two msgpac blobs, a and b, which have been serialised such that the
 * key (ln, data) appears immediately after a header as layed out above
 *
 */
static int key_equality(void *a, void *b) {

    uint32_t                             len = key_ln(a);

    return len == key_ln(b) && memcmp(key_addr(a), key_addr(b), ntohl(len)) == 0;

}

/* Use the whole key for identity. Place copies of a session in the same bucket for revocation. */
static uint32_t write_instance_key(struct cache_object_ctx *ctx, unsigned long instance,
        const char *key, am_bool_t session) {
    char *scoped_key = NULL;
    uint32_t hash;

    if (am_asprintf(&scoped_key, "%s%lu:%s", session ? SESSION_KEY_PREFIX : "", instance, key) < 0) {
        ctx->error = AM_ENOMEM;
        return 0;
    }

    cache_object_write_key(ctx, scoped_key);
    hash = am_hash(session ? key : scoped_key);
    free(scoped_key);
    return hash;
}

/*
 * delete cache entry. 
 *
 */
static int remove_instance_cache_entry(unsigned long instance, const char *key, am_bool_t session) {

    struct cache_object_ctx              ctx;

    int                                  status = AM_SUCCESS;

    uint32_t                             hash;

    cache_object_ctx_init(&ctx);
    hash = write_instance_key(&ctx, instance, key, session);

    if (ctx.error) {
        status = ctx.error;
    } else {
        cache_delete(hash, ctx.data, key_equality);
    }

    cache_object_ctx_destroy(&ctx);
    return status;

}

int am_remove_pdp_cache_entry(unsigned long instance, const char *key) {
    return remove_instance_cache_entry(instance, key, AM_FALSE);
}

int am_remove_session_policy_cache_entry(unsigned long instance, const char *key) {
    return remove_instance_cache_entry(instance, key, AM_TRUE);
}

struct session_token_key {
    const char *token;
    size_t length;
};

static int session_token_matches(void *data, void *candidate) {
    const struct session_token_key *session = data;
    const char *key = key_addr(candidate);
    const char *end = key + ntohl(key_ln(candidate));
    const size_t prefix_size = sizeof(SESSION_KEY_PREFIX) - 1;
    const char *separator;

    if ((size_t)(end - key) <= prefix_size || memcmp(key, SESSION_KEY_PREFIX, prefix_size) != 0) {
        return 0;
    }

    separator = memchr(key + prefix_size, ':', end - key - prefix_size);
    return separator != NULL && (size_t)(end - separator - 1) == session->length &&
            memcmp(separator + 1, session->token, session->length) == 0;
}

void am_invalidate_session_cache_entries(const char *token) {
    if (ISVALID(token)) {
        /* Identify the session by its full opaque token across profiles in this shared cache. */
        struct session_token_key session = { token, strlen(token) };
        cache_delete(am_hash(token), &session, session_token_matches);
    }
}

/*
 * get (readlocked) memory in shared cache
 *
 */
static int cache_fetch_readable(uint32_t hash, struct cache_object_ctx *key,
        void **data_addr, uint32_t *sz_addr) {
    if (key->error) {
        return key->error;
    }
    if (cache_get_readlocked_ptr(hash, data_addr, sz_addr, key->data, time(NULL), key_equality)) {
        return AM_NOT_FOUND;
    }
    return AM_SUCCESS;
}

static int cache_fetch_instance_readable(unsigned long instance, const char *key, am_bool_t session,
        uint32_t *hash, void **data_addr, uint32_t *sz_addr) {
    struct cache_object_ctx ctx;
    int status;

    cache_object_ctx_init(&ctx);
    *hash = write_instance_key(&ctx, instance, key, session);
    status = cache_fetch_readable(*hash, &ctx, data_addr, sz_addr);
    cache_object_ctx_destroy(&ctx);
    return status;
}

/*
 * get validation time in for all policies
 *
 */
int am_check_policy_cache_epoch(uint64_t policy_created) {

    struct cache_object_ctx              ctx;
    int                                  status;

    uint32_t                             hash = am_hash(AM_POLICY_CHANGE_KEY);

    void                                *shm_data;                                    /* pointer into hash table */
    uint32_t                             shm_data_sz;

    uint64_t                             epoch_start;

    cache_object_ctx_init(&ctx);
    cache_object_write_key(&ctx, (char *)AM_POLICY_CHANGE_KEY);
    status = cache_fetch_readable(hash, &ctx, &shm_data, &shm_data_sz);
    cache_object_ctx_destroy(&ctx);
    if (status) {
        if (status == AM_NOT_FOUND) {
            return AM_SUCCESS;                                                        /* no epoch set */
        }
        return status;
    }

    cache_object_ctx_init_data(&ctx, shm_data, (size_t)shm_data_sz);
    cache_object_skip_key(&ctx);
    am_policy_epoch_deserialise(&ctx, &epoch_start);

    cache_release_readlocked_ptr(hash);

    status = ctx.error;
    cache_object_ctx_destroy(&ctx);

    if (status) {
        return status;
    }

    if (policy_created < epoch_start) {
        return AM_ETIMEDOUT;                                                          /* policy crated before the epoch */
    }

    return status;

}

/*
 * set validation time for all policies
 *
 */
int am_set_policy_cache_epoch(uint64_t epoch_start) {

    struct cache_object_ctx              ctx;
    int                                  status;

    uint32_t                             hash = am_hash(AM_POLICY_CHANGE_KEY);

    cache_object_ctx_init(&ctx);
    cache_object_write_key(&ctx, (char *)AM_POLICY_CHANGE_KEY);
    am_policy_epoch_serialise(&ctx, epoch_start);

    if (ctx.error) {
        status = ctx.error;
    } else if (cache_add(hash, ctx.data, ctx.data_size, ~0, key_equality)) {
        status = AM_ERROR;                                                            /* failure here is significant */
    } else {
        status = AM_SUCCESS;
    }

    cache_object_ctx_destroy(&ctx);
    return status;

}

/*
 * deserialise cached pdp data entry
 *
 */
int am_get_pdp_cache_entry(am_request_t *request, const char *key, char **url, char **file, char **content_type, int *method) {

    struct cache_object_ctx              ctx;
    int                                  status;

    uint32_t                             hash;

    void                                *shm_data;                                    /* pointer into hash table */
    uint32_t                             shm_data_sz;

    status = cache_fetch_instance_readable(request->instance_id, key, AM_FALSE, &hash, &shm_data, &shm_data_sz);
    if (status != AM_SUCCESS) {
        return status;
    }

    cache_object_ctx_init_data(&ctx, shm_data, (size_t)shm_data_sz);
    cache_object_skip_key(&ctx);
    am_pdp_entry_deserialise(&ctx, url, file, content_type, method);

    cache_release_readlocked_ptr(hash);

    status = ctx.error;
    cache_object_ctx_destroy(&ctx);

    return status;

}

/*
 * cache serialised pdp data
 *
 */
int am_add_pdp_cache_entry(am_request_t *request, const char *key, const char *url, const char *file, const char *content_type, int method) {

    struct cache_object_ctx              ctx;
    int                                  status;

    uint32_t                             hash;

    int64_t                              expires = time(NULL) + request->conf->pdp_cache_valid;

    cache_object_ctx_init(&ctx);
    hash = write_instance_key(&ctx, request->instance_id, key, AM_FALSE);
    am_pdp_entry_serialise(&ctx, url, file, content_type, method);

    if (ctx.error) {
        status = ctx.error;
    } else if (cache_add(hash, ctx.data, ctx.data_size, expires, key_equality)) {
        status = AM_ERROR;                                                            /* failure here is significant */
    } else {
        status = AM_SUCCESS;
    }

    cache_object_ctx_destroy(&ctx);
    return status;

}

/*
 * get ttl for session
 *
 */
static int get_session_ttl(am_request_t *request, struct am_namevalue *session) {

    int                                  ttl = request->conf->token_cache_valid;
    int                                  max_caching = get_ttl_value(session, "maxcaching", ttl, AM_TRUE);
    int                                  timeleft = get_ttl_value(session, "timeleft", ttl, AM_FALSE);

    if (max_caching < ttl) {
        ttl = max_caching;
    }

    if (timeleft < ttl) {
        ttl = timeleft;
    }

    return ttl;

}

/*
 * deserialise cached policy and session data
 *
 */
int am_get_session_policy_cache_entry(am_request_t *request, const char *key, struct am_policy_result **policy, struct am_namevalue **session, uint64_t *ts) {

    uint32_t                             hash;

    struct cache_object_ctx              ctx;
    int                                  status;

    void                                *shm_data;                                    /* pointer into hash table */
    uint32_t                             shm_data_sz;

    status = cache_fetch_instance_readable(request->instance_id, key, AM_TRUE, &hash, &shm_data, &shm_data_sz);
    if (status != AM_SUCCESS) {
        return status;
    }

    cache_object_ctx_init_data(&ctx, shm_data, (size_t)shm_data_sz);
    cache_object_skip_key(&ctx);
    *policy = am_policy_result_deserialise(&ctx);
    *session = am_name_value_deserialise(&ctx);

    cache_release_readlocked_ptr(hash);

    status = ctx.error;
    cache_object_ctx_destroy(&ctx);

    return status;

}

/*
 * cache policy and session data, add existing policies for other resources, overriding existing policies for the same resources
 *
 */
int am_add_session_policy_cache_entry(am_request_t *request, const char *key, struct am_policy_result *policy, struct am_namevalue *session) {

    int                                  status;

    uint32_t                             hash;

    struct am_policy_result             *merged = policy;

    struct cache_object_ctx              ctx;

    void                                *shm_data;                                    /* pointer into hash table */
    uint32_t                             shm_data_sz;

    struct cache_object_ctx              cached_ctx;

    cache_object_ctx_init(&ctx);
    hash = write_instance_key(&ctx, request->instance_id, key, AM_TRUE);
    status = cache_fetch_readable(hash, &ctx, &shm_data, &shm_data_sz);
    if (status == AM_SUCCESS) {
        struct am_policy_result         *cached;

        cache_object_ctx_init_data(&cached_ctx, shm_data, (size_t)shm_data_sz);
        cache_object_skip_key(&cached_ctx);
        cached = am_policy_result_deserialise(&cached_ctx);                            /* read cached policy */

        cache_release_readlocked_ptr(hash);

        status = cached_ctx.error;
        cache_object_ctx_destroy(&cached_ctx);

        if (status) {
            cache_object_ctx_destroy(&ctx);
            return status;                                                            /* serialisation problem */
        }

        while (cached) {                                                              /* add existing policies, new ones override */
            struct am_policy_result     *p;

            for (p = policy; p; p = p->next) {
                if (strcmp(cached->resource, p->resource) == 0)
                    break;
            }

            struct am_policy_result     *next = cached->next;

            if (p) {
                cached->next = 0;                                                     /* discard existing policy */
                delete_am_policy_result_list(&cached);
            } else {
                cached->next = merged;                                                /* merge (prepend) existing policy */
                merged = cached;
            }

            cached = next;
        }
    } else if (status != AM_NOT_FOUND) {
        cache_object_ctx_destroy(&ctx);
        return status;
    }

    int                                  ttl = get_session_ttl(request, session);

    am_policy_result_serialise(&ctx, merged);
    am_name_value_serialise(&ctx, session);

    if (ctx.error) {
        status = ctx.error;
    } else if (cache_add(hash, ctx.data, ctx.data_size, time(NULL) + ttl, key_equality)) {
        status = AM_ERROR;
    } else {
        status = AM_SUCCESS;
    }

    cache_object_ctx_destroy(&ctx);

    while (merged != policy) {                                                        /* free merged policy */
        struct am_policy_result         *next = merged->next;

        merged->next = 0;
        delete_am_policy_result_list(&merged);

        merged = next;
    }

    return status;

}

int am_cache_init(int instance) {
    return cache_initialise(instance);
}

int am_cache_shutdown() {
    cache_shutdown(AM_FALSE);
    return 0;
}

void am_cache_destroy() {
    cache_shutdown(AM_TRUE);
#ifdef UNIT_TEST
    cache_cleanup(AM_DEFAULT_AGENT_ID);
#endif
}

int am_cache_cleanup(int instance) {
    return cache_cleanup(instance);
}
