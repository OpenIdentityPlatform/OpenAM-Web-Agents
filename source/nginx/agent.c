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

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_thread_pool.h>

#include "platform.h"
#include "am.h"
#ifndef PCRE2_CODE_UNIT_WIDTH
#define PCRE2_CODE_UNIT_WIDTH 8
#endif
#include "utility.h"
#include "varnish_post_file.h"

typedef struct {
    ngx_int_t instance;
    ngx_flag_t used;
    ngx_array_t profiles;
} agent_main_conf;

typedef struct {
    ngx_flag_t enabled;
    ngx_str_t path;
    ngx_str_t pool_name;
    ngx_thread_pool_t *pool;
    unsigned long id;
} agent_loc_conf;

typedef struct {
    char *name;
    char *value;
} agent_header;

typedef struct {
    const u_char *mem;
    int fd;
    off_t offset;
    size_t size;
} agent_body_part;

/* The nginx thread exclusively owns this pool between post and completion.
 * Body ranges remain immutable while r->main->blocked pins their request. */
typedef struct {
    ngx_pool_t *pool;
    agent_loc_conf *conf;
    ngx_array_t input, changes, output, body;
    size_t body_size;
    char *url, *peer, *method, *cookies;
    char *user, *location, *response, *content_type;
    char *temporary;
    int replay_fd;
    size_t replay_size;
    int new_method;
    ngx_int_t result;
    am_status_t error;
    ngx_http_headers_in_t *original_headers;
    void *published_headers;
    unsigned replay:1;
} agent_job;

typedef struct {
    ngx_thread_task_t *task;
    agent_job *job;
    ngx_http_request_t *request;
    ngx_flag_t reading, ready;
} agent_ctx;

static int shared_ready, worker_ready, private_id;
static ngx_int_t shared_instance;

extern ngx_module_t ngx_http_openam_module;
static ngx_int_t agent_handler(ngx_http_request_t *r);
static ngx_int_t agent_get_user(ngx_http_request_t *r,
        ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t agent_postconfiguration(ngx_conf_t *cf);
static ngx_int_t agent_variables(ngx_conf_t *cf);
static void *agent_main_create(ngx_conf_t *cf);
static void *agent_loc_create(ngx_conf_t *cf);
static char *agent_merge(ngx_conf_t *cf, void *parent, void *child);
static ngx_int_t agent_master_init(ngx_cycle_t *cycle);
static ngx_int_t agent_worker_init(ngx_cycle_t *cycle);
static void agent_worker_exit(ngx_cycle_t *cycle);
static void agent_master_exit(ngx_cycle_t *cycle);

#define AGENT_LOC (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF)
static ngx_command_t agent_commands[] = {
    { ngx_string("openam_agent"), AGENT_LOC | NGX_CONF_FLAG,
      ngx_conf_set_flag_slot, NGX_HTTP_LOC_CONF_OFFSET, offsetof(agent_loc_conf, enabled), NULL },
    { ngx_string("openam_agent_configuration"), AGENT_LOC | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET, offsetof(agent_loc_conf, path), NULL },
    { ngx_string("openam_threadpool"), AGENT_LOC | NGX_CONF_TAKE1,
      ngx_conf_set_str_slot, NGX_HTTP_LOC_CONF_OFFSET, offsetof(agent_loc_conf, pool_name), NULL },
    { ngx_string("openam_agent_instance"), NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1,
      ngx_conf_set_num_slot, NGX_HTTP_MAIN_CONF_OFFSET, offsetof(agent_main_conf, instance), NULL },
    ngx_null_command
};

static ngx_http_module_t agent_module_ctx = {
    agent_variables, agent_postconfiguration,
    agent_main_create, NULL, NULL, NULL, agent_loc_create, agent_merge
};

ngx_module_t ngx_http_openam_module = {
    NGX_MODULE_V1, &agent_module_ctx, agent_commands, NGX_HTTP_MODULE,
    NULL, agent_master_init, agent_worker_init, NULL, NULL, agent_worker_exit,
    agent_master_exit, NGX_MODULE_V1_PADDING
};

static void *agent_main_create(ngx_conf_t *cf) {
    agent_main_conf *c = ngx_pcalloc(cf->pool, sizeof(*c));
    if (c == NULL || ngx_array_init(&c->profiles, cf->pool, 2, sizeof(agent_loc_conf *)) != NGX_OK)
        return NULL;
    c->instance = NGX_CONF_UNSET;
    return c;
}

static void *agent_loc_create(ngx_conf_t *cf) {
    agent_loc_conf *c = ngx_pcalloc(cf->pool, sizeof(*c));
    if (c != NULL) c->enabled = NGX_CONF_UNSET;
    return c;
}

static char *agent_merge(ngx_conf_t *cf, void *parent, void *child) {
    agent_loc_conf *p = parent, *c = child, **profiles;
    agent_main_conf *m = ngx_http_conf_get_module_main_conf(cf, ngx_http_openam_module);
    ngx_uint_t i;

    ngx_conf_merge_value(c->enabled, p->enabled, 0);
    ngx_conf_merge_str_value(c->path, p->path, "");
    ngx_conf_merge_str_value(c->pool_name, p->pool_name, "default");
    if (c->path.len && c->path.data[0] != '/')
        return "openam_agent_configuration requires an absolute path";
    if (!c->enabled) return NGX_CONF_OK;
    if (c->path.len >= AM_BOOTSTRAP_PATH_SIZE)
        return "openam_agent_configuration exceeds the agent bootstrap path limit";
    if (c->path.len == 0 || access((char *)c->path.data, R_OK) == -1) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "openam_agent on requires a readable openam_agent_configuration: \"%V\"", &c->path);
        return NGX_CONF_ERROR;
    }
    c->pool = ngx_thread_pool_add(cf, &c->pool_name);
    if (c->pool == NULL) return NGX_CONF_ERROR;
    c->id = am_instance_id((char *)c->path.data);
    if (c->id == 0) return "invalid configuration instance ID";
    m->used = 1;
    profiles = m->profiles.elts;
    for (i = 0; i < m->profiles.nelts; i++) {
        if (profiles[i]->id == c->id) {
            if (ngx_strcmp(profiles[i]->path.data, c->path.data) != 0)
                return "OpenAM configuration paths have colliding instance IDs";
            return NGX_CONF_OK;
        }
    }
    profiles = ngx_array_push(&m->profiles);
    if (profiles == NULL) return NGX_CONF_ERROR;
    *profiles = c;
    return NGX_CONF_OK;
}

static ngx_int_t agent_variables(ngx_conf_t *cf) {
    ngx_str_t name = ngx_string("openam_user");
    ngx_http_variable_t *v = ngx_http_add_variable(cf, &name, NGX_HTTP_VAR_NOCACHEABLE);
    if (v == NULL) return NGX_ERROR;
    v->get_handler = agent_get_user;
    return NGX_OK;
}

static ngx_int_t agent_postconfiguration(ngx_conf_t *cf) {
    ngx_http_core_main_conf_t *cm = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
    agent_main_conf *m = ngx_http_conf_get_module_main_conf(cf, ngx_http_openam_module);
    ngx_http_handler_pt *h;
    if (ngx_process == NGX_PROCESS_SINGLE && !ngx_is_init_cycle(cf->cycle->old_cycle)
            && (worker_ready || m->used)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "nginx cannot reload OpenAM thread pools in master_process off mode; restart nginx");
        return NGX_ERROR;
    }
    if (m->instance > INT_MAX || (shared_ready && m->used && m->instance != shared_instance)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
            "openam_agent_instance must fit in an int and must be retained on reload");
        return NGX_ERROR;
    }
    h = ngx_array_push(&cm->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) return NGX_ERROR;
    *h = agent_handler;
    return NGX_OK;
}

static ngx_int_t agent_get_user(ngx_http_request_t *r, ngx_http_variable_value_t *v, uintptr_t data) {
    agent_ctx *ctx = ngx_http_get_module_ctx(r, ngx_http_openam_module);
    v->no_cacheable = 1;
    if (ctx == NULL || !ctx->ready || ctx->job->result != NGX_DECLINED || ctx->job->user == NULL) {
        v->not_found = 1;
    } else {
        v->not_found = 0;
        v->valid = 1;
        v->data = (u_char *)ctx->job->user;
        v->len = strlen(ctx->job->user);
    }
    return NGX_OK;
}


/* Only the master creates and closes the shared mappings. nginx calls this
 * before daemonizing and again on HUP. Both operations must be thread-free. */
static ngx_int_t agent_master_init(ngx_cycle_t *cycle) {
    agent_main_conf *m = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_openam_module);
    int rc, id;
    if (ngx_test_config || m == NULL || !m->used || shared_ready) return NGX_OK;
    shared_instance = m->instance;
    id = m->instance == NGX_CONF_UNSET ? -(int)ngx_pid : (int)m->instance;
    am_shm_use_inherited();
    rc = am_configuration_init_inherited(id);
    if (rc == AM_SUCCESS) rc = am_cache_init(id);
    if (rc != AM_SUCCESS) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0, "OpenAM shared state initialization failed (%d)", rc);
        return NGX_ERROR;
    }
    shared_ready = 1;
    return NGX_OK;
}

static ngx_int_t agent_worker_init(ngx_cycle_t *cycle) {
    agent_main_conf *m = ngx_http_cycle_get_module_main_conf(cycle, ngx_http_openam_module);
    int rc;
    if ((ngx_process != NGX_PROCESS_WORKER && ngx_process != NGX_PROCESS_SINGLE)
            || m == NULL || !m->used) return NGX_OK;
    private_id = -(int)ngx_pid;
    am_net_init();
    rc = am_log_init(private_id);
    if (rc == AM_SUCCESS) rc = am_audit_init(private_id);
    if (rc == AM_SUCCESS) rc = am_init_worker(private_id);
    if (rc == AM_SUCCESS) rc = am_audit_processor_init();
    if (rc == AM_SUCCESS) rc = am_url_validator_init();
    if (rc == AM_SUCCESS && ngx_worker == 0) rc = am_cache_worker_init();
    if (rc != AM_SUCCESS) {
        ngx_log_error(NGX_LOG_EMERG, cycle->log, 0, "OpenAM worker initialization failed (%d)", rc);
        return NGX_ERROR;
    }
    worker_ready = 1;
    return NGX_OK;
}

static void agent_worker_exit(ngx_cycle_t *cycle) {
    if (!worker_ready) return;
    am_url_validator_stop();
    am_audit_processor_shutdown();
    if (ngx_worker == 0) am_cache_worker_shutdown();
    am_worker_pool_drain();
    am_shutdown_worker();
    am_url_validator_shutdown();
    am_audit_shutdown();
    am_log_shutdown(private_id);
    am_net_shutdown();
    worker_ready = 0;
}

static void agent_master_exit(ngx_cycle_t *cycle) {
    if (shared_ready) {
        am_cache_shutdown();
        am_configuration_shutdown();
        shared_ready = 0;
    }
}

static char *copy_bytes(ngx_pool_t *pool, const void *data, size_t n) {
    char *s = ngx_pnalloc(pool, n + 1);
    if (s != NULL) {
        if (n) memcpy(s, data, n);
        s[n] = '\0';
    }
    return s;
}

static char *copy_string(agent_job *j, const char *s) {
    char *v = copy_bytes(j->pool, s, strlen(s));
    if (v == NULL) j->error = AM_ENOMEM;
    return v;
}

static int field_name(const char *p) {
    if (ISINVALID(p)) return 0;
    for (; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                (*p >= '0' && *p <= '9') || strchr("!#$%&'*+-.^_`|~", *p))) return 0;
    return 1;
}

static int field_value(const char *p) {
    if (p) for (; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if ((c < 32 && c != '\t') || c == 127) return 0;
    }
    return 1;
}

static am_status_t save_header(agent_job *j, ngx_array_t *headers, const char *key, const char *value) {
    agent_header *h;
    if (!field_name(key) || !field_value(value)) return j->error = AM_EINVAL;
    h = ngx_array_push(headers);
    if (h == NULL) return j->error = AM_ENOMEM;
    h->name = copy_string(j, key);
    h->value = value ? copy_string(j, value) : NULL;
    return j->error;
}

static int header_matches(ngx_str_t key, const char *name);

static const char *get_header(am_request_t *q, const char *name) {
    agent_job *j = q->ctx;
    ngx_str_t key;
    agent_header *changes = j->changes.elts, *h = j->input.elts;
    ngx_uint_t i;
    key.data = (u_char *)name;
    key.len = strlen(name);
    if (!strcasecmp(name, "Cookie")) return j->cookies;
    for (i = j->changes.nelts; i > 0; i--)
        if (header_matches(key, changes[i-1].name)) return changes[i-1].value;
    for (i = 0; i < j->input.nelts; i++)
        if (strcasecmp(h[i].name, name) == 0) return h[i].value;
    return NULL;
}

static am_status_t set_header(am_request_t *q, const char *name, const char *value) {
    agent_job *j = q->ctx;
    if (strcasecmp(name, "Host") == 0 || strcasecmp(name, "Content-Length") == 0 ||
            strcasecmp(name, "Transfer-Encoding") == 0 || strcasecmp(name, "Connection") == 0)
        return j->error = AM_EINVAL;
    if (strcasecmp(name, "Cookie") == 0) j->cookies = value ? copy_string(j, value) : NULL;
    return save_header(j, &j->changes, name, ISVALID(value) ? value : NULL);
}

/* Set-Cookie is a response field. Forward just its name/value to upstream,
 * replacing every copy of a client-supplied cookie of the same name. */
static am_status_t update_cookie(agent_job *j, const char *name, size_t name_len,
        const char *pair, size_t pair_len) {
    const char *entry = NOTNULL(j->cookies), *end, *next;
    size_t old_len = strlen(entry);
    char *cookies, *p;
    if (old_len > SIZE_MAX - 2 || pair_len > SIZE_MAX - old_len - 2) return j->error = AM_ENOMEM;
    p = cookies = ngx_pnalloc(j->pool, old_len + pair_len + 2);
    if (p == NULL) return j->error = AM_ENOMEM;
    for (; *entry; entry = next) {
        const char *s = entry;
        while (*s == ' ' || *s == '\t') s++;
        end = strchr(s, ';');
        if (end == NULL) end = s + strlen(s);
        next = *end ? end + 1 : end;
        while (end > s && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if (end == s || ((size_t)(end - s) > name_len && s[name_len] == '=' &&
                memcmp(s, name, name_len) == 0)) continue;
        if (p != cookies) *p++ = ';';
        memcpy(p, s, end - s);
        p += end - s;
    }
    if (pair_len) {
        if (p != cookies) *p++ = ';';
        memcpy(p, pair, pair_len);
        p += pair_len;
    }
    *p = 0;
    j->cookies = cookies;
    return save_header(j, &j->changes, "Cookie", p == cookies ? NULL : cookies);
}

static am_status_t set_cookie(am_request_t *q, const char *header) {
    agent_job *j = q->ctx;
    const char *end = strchr(header, ';'), *eq = strchr(header, '=');
    if (end == NULL) end = header + strlen(header);
    if (eq == NULL || eq == header || eq >= end) return j->error = AM_EINVAL;
    if (save_header(j, &j->output, "Set-Cookie", header) != AM_SUCCESS) return j->error;
    return update_cookie(j, header, eq - header, header, eq + 1 == end ? 0 : (size_t)(end - header));
}

static am_status_t add_header(am_request_t *q, const char *name, const char *value) {
    agent_job *j = q->ctx;
    return ISVALID(value) ? save_header(j, &j->output, name, value) : set_cookie(q, name);
}

static am_status_t get_url(am_request_t *q) {
    agent_job *j = q->ctx;
    q->orig_url = j->url;
    return AM_SUCCESS;
}

static am_status_t set_user(am_request_t *q, const char *name) {
    agent_job *j = q->ctx;
    if (ISVALID(q->token) && field_value(name)) j->user = copy_string(j, name);
    return j->error;
}

static am_status_t set_method(am_request_t *q) {
    agent_job *j = q->ctx;
    j->new_method = q->method;
    return AM_SUCCESS;
}

/* Read either an in-memory nginx buffer or its spill file. pread leaves the
 * nginx file position alone for the eventual upstream request. */
static int body_read(agent_body_part *b, size_t pos, void *out, size_t len) {
    char *p = out;
    if (b->fd < 0) {
        memcpy(out, b->mem + pos, len);
        return 0;
    }
    while (len) {
        ssize_t n = pread(b->fd, p, len, b->offset + pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        pos += n;
        len -= n;
    }
    return 0;
}

static am_status_t get_body(am_request_t *q) {
    agent_job *j = q->ctx;
    agent_body_part *parts = j->body.elts;
    char prefix[6], buf[16384], uuid_key[37];
    size_t pos, need, got = 0;
    ngx_uint_t i;
    FILE *f;
    if (q->post_data || q->post_data_fn || !j->body_size) return AM_SUCCESS;
    for (i = 0; i < j->body.nelts && got < sizeof(prefix); i++) {
        need = MIN(sizeof(prefix) - got, parts[i].size);
        if (body_read(&parts[i], 0, prefix + got, need)) return j->error = AM_FILE_ERROR;
        got += need;
    }
    if (got == sizeof(prefix) && memcmp(prefix, "LARES=", sizeof(prefix)) == 0) {
        q->post_data = malloc(j->body_size + 1);
        if (q->post_data == NULL) return j->error = AM_ENOMEM;
        for (i = 0, pos = 0; i < j->body.nelts; pos += parts[i++].size) {
            if (body_read(&parts[i], 0, q->post_data + pos, parts[i].size))
                return j->error = AM_FILE_ERROR;
        }
        q->post_data[pos] = 0;
    } else {
        if (ISINVALID(q->conf->pdp_dir)) return j->error = AM_FILE_ERROR;
        uuid(uuid_key, sizeof(uuid_key));
        if (am_asprintf(&q->post_data_fn, "%s/%s", q->conf->pdp_dir, uuid_key) < 0)
            return j->error = AM_ENOMEM;
        f = open_post_preservation_file(q->post_data_fn);
        if (!f) return j->error = AM_FILE_ERROR;
        j->temporary = copy_string(j, q->post_data_fn);
        if (!j->temporary) {
            fclose(f);
            unlink(q->post_data_fn);
            return j->error;
        }
        for (i = 0; i < j->body.nelts && j->error == AM_SUCCESS; i++) {
            for (pos = 0; pos < parts[i].size; pos += need) {
                need = MIN(sizeof(buf), parts[i].size - pos);
                if (body_read(&parts[i], pos, buf, need) || fwrite(buf, 1, need, f) != need) {
                    j->error = AM_FILE_ERROR;
                    break;
                }
            }
        }
        if (fclose(f) != 0) j->error = AM_FILE_ERROR;
    }
    q->post_data_sz = j->body_size;
    return j->error;
}

static am_status_t transfer_file(am_request_t *q, const char *path) {
    agent_job *j = q->ctx;
    /* The PDP cache now owns the preservation file. */
    if (!path) j->temporary = NULL;
    return AM_SUCCESS;
}

static am_status_t set_body(am_request_t *q) {
    agent_job *j = q->ctx;
    struct stat st;
    if (q->status != AM_PDP_DONE) return AM_SUCCESS; /* nginx kept the original buffers */
    j->replay_fd = open(q->post_data_fn, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (j->replay_fd == -1 || fstat(j->replay_fd, &st) || !S_ISREG(st.st_mode)
            || st.st_size < 0 || (uintmax_t)st.st_size > SIZE_MAX
            || (size_t)st.st_size != q->post_data_sz)
        return j->error = AM_FILE_ERROR;
    j->replay_size = (size_t)st.st_size;
    if (unlink(q->post_data_fn) != 0) return j->error = AM_FILE_ERROR;
    return AM_SUCCESS;
}

static ngx_int_t status_code(am_status_t status) {
    switch (status) {
        case AM_SUCCESS: case AM_DONE: case AM_PDP_DONE: case AM_NOTIFICATION_DONE:
            return NGX_HTTP_OK;
        case AM_REDIRECT: case AM_INTERNAL_REDIRECT: return NGX_HTTP_MOVED_TEMPORARILY;
        case AM_ACCESS_DENIED: case AM_FORBIDDEN: return NGX_HTTP_FORBIDDEN;
        case AM_NOT_FOUND: return NGX_HTTP_NOT_FOUND;
        case AM_BAD_REQUEST: return NGX_HTTP_BAD_REQUEST;
        case AM_NOT_IMPLEMENTED: return NGX_HTTP_NOT_IMPLEMENTED;
        default: return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
}

static am_status_t json_response(am_request_t *q, const char *text, const char *type) {
    agent_job *j = q->ctx;
    char *payload = NULL, *escaped = NULL, *ctype = NULL, *bytes = NULL, *encoded = NULL;
    int code = (int)status_code(q->status);
    j->result = code;
    switch (q->status) {
        case AM_REDIRECT: case AM_INTERNAL_REDIRECT:
            escaped = am_json_escape(text, NULL);
            if (escaped) am_asprintf(&payload,
                "{\"error\":{\"errors\":[{\"message\":\"%s\",\"location\":%s}],\"code\":%d}}",
                am_strerror(q->status), escaped, code);
            j->result = is_http_status(q->conf->json_url_response_code)
                ? q->conf->json_url_response_code : NGX_HTTP_FORBIDDEN;
            break;
        case AM_PDP_DONE:
            escaped = am_json_escape(q->post_data_url, NULL);
            ctype = am_json_escape(NOTNULL(type), NULL);
            if (j->replay_size) {
                agent_body_part b = { NULL, j->replay_fd, 0, j->replay_size };
                size_t len = j->replay_size;
                bytes = malloc(len);
                if (bytes && body_read(&b, 0, bytes, len) == 0) encoded = base64_encode(bytes, &len);
            } else encoded = strdup("");
            if (escaped && ctype && encoded) am_asprintf(&payload,
                "{\"error\":{\"errors\":[{\"message\":\"%s\",\"location\":%s,\"type\":%s,\"data\":\"%s\"}],\"code\":%d}}",
                am_strerror(q->status), escaped, ctype, encoded, code);
            break;
        default:
            escaped = am_json_escape(NOTNULL(text), NULL);
            if (escaped) am_asprintf(&payload, "{\"error\":{\"errors\":[{\"message\":%s,\"data\":\"%s\"}],\"code\":%d}}",
                escaped, am_strerror(q->status), code);
    }
    if (payload) j->response = copy_string(j, payload);
    else j->error = AM_ENOMEM;
    j->content_type = "application/json";
    free(payload);
    free(escaped);
    free(ctype);
    free(encoded);
    free(bytes);
    return j->error;
}

static am_status_t custom_response(am_request_t *q, const char *text, const char *type) {
    agent_job *j = q->ctx;
    if (!text || !field_value(type)) return j->error = AM_EINVAL;
    /* The notification worker deletes its copy after parsing it. */
    if (strcmp(text, "OK") == 0 && q->post_data_fn) j->temporary = NULL;
    if (q->is_json_url) return json_response(q, text, type);
    j->result = status_code(q->status);
    switch (q->status) {
        case AM_REDIRECT:
            return save_header(j, &j->output, "Location", text);
        case AM_PDP_DONE:
            if (q->post_data_url == NULL) return j->error = AM_EINVAL;
            j->replay = 1;
            j->new_method = q->method;
            j->location = copy_string(j, q->post_data_url);
            j->content_type = copy_string(j, NOTNULL(type));
            if (q->post_data_sz == 0 && !q->post_data_fn) {
                /* The core duplicates the URL for its empty-PDP branch. */
                am_free((char *)q->post_data_url);
                q->post_data_url = NULL;
            }
            break;
        case AM_INTERNAL_REDIRECT:
            j->location = copy_string(j, text);
            break;
        default:
            j->response = copy_string(j, text);
            j->content_type = copy_string(j, ISVALID(type) ? type : "text/html");
            j->result = NGX_HTTP_OK;
    }
    return j->error;
}

/* Remove mapped identity fields even on public URLs where the common engine
 * deliberately skips attribute fetching. Untrusted copies must never reach an
 * upstream or participate in header-based policy checks as trusted identity. */
static void strip_attributes(am_request_t *q, am_config_map_t *map, int n, int mode) {
    agent_job *j = q->ctx;
    int i;
    for (i = 0; i < n && j->error == AM_SUCCESS; i++) {
        const char *name = map[i].value;
        if (mode == AM_SET_ATTRS_AS_HEADER) {
            set_header(q, name, NULL);
        } else if (mode == AM_SET_ATTRS_AS_COOKIE && name) {
            char *key = NULL;
            am_asprintf(&key, "%s%s", NOTNULL(q->conf->cookie_prefix), name);
            if (!key) j->error = AM_ENOMEM;
            else update_cookie(j, key, strlen(key), NULL, 0);
            am_free(key);
        }
    }
}

static void agent_work(void *data, ngx_log_t *log) {
    agent_ctx *ctx = data;
    agent_job *j = ctx->job;
    am_request_t q;
    am_config_t *boot;
    const char *path = (char *)j->conf->path.data;
    const char *ip = NULL, *host = NULL;
    unsigned long id = j->conf->id;
    int rc;
    memset(&q, 0, sizeof(q));
    j->result = NGX_HTTP_FORBIDDEN;
    /* Parse as the worker's uid even when an instance is cached. */
    boot = am_get_config_file(id, path);
    if (!boot || ISINVALID(boot->user) || ISINVALID(boot->pass) || ISINVALID(boot->realm) ||
        boot->naming_url_sz == 0 || !boot->naming_url || ISINVALID(boot->naming_url[0])) {
        am_config_free(&boot);
        return;
    }
    if (ISVALID(boot->debug_file) && ISVALID(boot->audit_file))
        am_log_register_instance(id, boot->debug_file, boot->debug_level, boot->debug,
                                 boot->audit_file, boot->audit_level, boot->audit, path);
    am_config_free(&boot);
    rc = am_get_agent_config(id, path, &q.conf);
    if (rc != AM_SUCCESS || !q.conf || !q.conf->config || strcmp(q.conf->config, path) != 0) {
        am_config_free(&q.conf);
        return;
    }
    q.status = AM_ERROR;
    q.instance_id = id;
    q.ctx = j;
    q.method = am_method_str_to_num(j->method);
    q.content_type = get_header(&q, "Content-Type");
    if (ISVALID(q.conf->client_ip_header)) ip = get_header(&q, q.conf->client_ip_header);
    if (ISVALID(q.conf->client_hostname_header)) host = get_header(&q, q.conf->client_hostname_header);
    q.client_ip = (char *)(ISVALID(ip) ? ip : j->peer);
    q.client_host = (char *)host;
    strip_attributes(&q, q.conf->profile_attr_map, q.conf->profile_attr_map_sz, q.conf->profile_attr_fetch);
    strip_attributes(&q, q.conf->session_attr_map, q.conf->session_attr_map_sz, q.conf->session_attr_fetch);
    strip_attributes(&q, q.conf->response_attr_map, q.conf->response_attr_map_sz, q.conf->response_attr_fetch);
    q.cookies = j->cookies;
    q.am_get_request_url_f = get_url;
    q.am_get_post_data_f = get_body;
    q.am_set_post_data_f = set_body;
    q.am_set_post_data_filename_f = transfer_file;
    q.am_get_request_header_f = get_header;
    q.am_set_user_f = set_user;
    q.am_set_method_f = set_method;
    q.am_set_header_in_request_f = set_header;
    q.am_add_header_in_response_f = add_header;
    q.am_set_cookie_f = set_cookie;
    q.am_set_custom_response_f = custom_response;
    j->result = NGX_DECLINED;
    if (j->error == AM_SUCCESS && q.method != AM_REQUEST_UNKNOWN) am_process_request(&q);
    if (j->result == NGX_DECLINED && q.status != AM_SUCCESS) {
        j->result = status_code(q.status);
        if (q.is_json_url) json_response(&q, "", NULL);
        else if (j->result == NGX_HTTP_OK) j->result = NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    if (j->temporary) unlink(j->temporary);
    if (j->error != AM_SUCCESS) {
        j->result = NGX_HTTP_INTERNAL_SERVER_ERROR;
        j->response = NULL;
        j->location = NULL;
        j->output.nelts = 0;
    }
    /* setup_request_data replaces these borrowed strings with heap copies. */
    if (q.client_ip == ip || q.client_ip == j->peer) q.client_ip = NULL;
    if (q.client_host == host) q.client_host = NULL;
    am_config_free(&q.conf);
    am_request_free(&q);
}

static ngx_int_t snapshot_url(ngx_http_request_t *r, agent_job *j) {
    ngx_http_core_srv_conf_t *cscf;
    ngx_str_t host = r->headers_in.server;
    const char *scheme = "http";
    ngx_uint_t port = r->port;
    uintptr_t escapes;
    u_char *p;
#if (NGX_SSL || NGX_COMPAT)
    if (r->connection->ssl) scheme = "https";
#endif
    if (!host.len) {
        cscf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);
        host = cscf->server_name;
    }
    if (!host.len || !r->uri.len || r->uri.data[0] != '/') return NGX_HTTP_BAD_REQUEST;
    if (!port) {
        if (ngx_connection_local_sockaddr(r->connection, NULL, 0) != NGX_OK) return NGX_ERROR;
        port = ngx_inet_get_port(r->connection->local_sockaddr);
    }
    /* Check the same normalized path nginx will route, including rewrites.
     * Escape it again before giving it to the core URL parser. */
    escapes = ngx_escape_uri(NULL, r->uri.data, r->uri.len, NGX_ESCAPE_URI);
    if (host.len + r->uri.len + escapes * 2 + r->args.len + 16 > AM_URL_MAX_LENGTH)
        return NGX_HTTP_REQUEST_URI_TOO_LARGE;
    p = ngx_pnalloc(j->pool, host.len + r->uri.len + escapes * 2 + r->args.len + 20);
    if (!p) return NGX_ERROR;
    j->url = (char *)p;
    p = ngx_sprintf(p, "%s://%V", scheme, &host);
    if (port) p = ngx_sprintf(p, ":%ui", port);
    if (escapes) p = (u_char *)ngx_escape_uri(p, r->uri.data, r->uri.len, NGX_ESCAPE_URI);
    else p = ngx_cpymem(p, r->uri.data, r->uri.len);
    if (r->args.len) {
        *p++ = '?';
        p = ngx_cpymem(p, r->args.data, r->args.len);
    }
    *p = 0;
    return NGX_OK;
}

static ngx_int_t snapshot(ngx_http_request_t *r, agent_job *j) {
    ngx_list_part_t *part;
    ngx_table_elt_t *h;
    ngx_uint_t i;
    size_t len = 0;
    char *p;
    ngx_chain_t *cl;
    ngx_int_t rc = snapshot_url(r, j);
    if (rc != NGX_OK) return rc;
    j->peer = copy_bytes(j->pool, r->connection->addr_text.data, r->connection->addr_text.len);
    j->method = copy_bytes(j->pool, r->method_name.data, r->method_name.len);
    if (!j->peer || !j->method) return NGX_ERROR;
    for (part = &r->headers_in.headers.part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            agent_header *a;
            if (!h[i].hash) continue;
            a = ngx_array_push(&j->input);
            if (!a) return NGX_ERROR;
            a->name = copy_bytes(j->pool, h[i].key.data, h[i].key.len);
            a->value = copy_bytes(j->pool, h[i].value.data, h[i].value.len);
            if (!a->name || !a->value) return NGX_ERROR;
            if (!strcasecmp(a->name, "Cookie")) len += h[i].value.len + 2;
        }
    }
    if (len) {
        agent_header *a = j->input.elts;
        p = j->cookies = ngx_pnalloc(j->pool, len + 1);
        if (!p) return NGX_ERROR;
        for (i = 0; i < j->input.nelts; i++) {
            if (strcasecmp(a[i].name, "Cookie") != 0) continue;
            if (p != j->cookies) { *p++ = ';'; *p++ = ' '; }
            p = (char *)ngx_cpymem(p, a[i].value, strlen(a[i].value));
        }
        *p = 0;
    }
    if (r->request_body) for (cl = r->request_body->bufs; cl; cl = cl->next) {
        ngx_buf_t *b = cl->buf;
        off_t n = ngx_buf_size(b);
        agent_body_part *dst;
        if (n == 0) continue;
        if (n < 0 || (uintmax_t)n >= SIZE_MAX - j->body_size) return NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
        dst = ngx_array_push(&j->body);
        if (!dst) return NGX_ERROR;
        dst->mem = b->pos;
        dst->fd = ngx_buf_in_memory(b) ? -1 : b->file->fd;
        dst->offset = b->file_pos;
        dst->size = (size_t)n;
        j->body_size += dst->size;
    }
    return NGX_OK;
}

static int header_matches(ngx_str_t key, const char *name) {
    size_t i;
    if (strlen(name) != key.len) return 0;
    for (i = 0; i < key.len; i++) {
        int a = key.data[i], b = (unsigned char)name[i];
        if (a == '_') a = '-';
        if (b == '_') b = '-';
        if (ngx_tolower(a) != ngx_tolower(b)) return 0;
    }
    return 1;
}

static ngx_table_elt_t *append_header(ngx_pool_t *pool, ngx_list_t *list, const char *name, const char *value) {
    ngx_table_elt_t *h = ngx_list_push(list);
    if (!h) return NULL;
    h->key.data = (u_char *)name;
    h->key.len = strlen(name);
    h->value.data = (u_char *)value;
    h->value.len = strlen(value);
    h->lowcase_key = ngx_pnalloc(pool, h->key.len);
    if (!h->lowcase_key) return NULL;
    h->hash = ngx_hash_strlow(h->lowcase_key, h->key.data, h->key.len);
    h->next = NULL;
    return h;
}

static void invalidate_variables(ngx_http_request_t *r) {
    static const ngx_str_t names[] = {
        ngx_string("openam_user"), ngx_string("content_type"),
        ngx_string("content_length"), ngx_string("request_method")
    };
    ngx_http_core_main_conf_t *cm = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    ngx_http_variable_t *v = cm->variables.elts;
    ngx_uint_t i;
    for (i = 0; i < cm->variables.nelts; i++) {
        ngx_str_t k = v[i].name;
        int invalidate = (k.len >= 5 && ngx_strncmp(k.data, "http_", 5) == 0) ||
                (k.len >= 7 && ngx_strncmp(k.data, "cookie_", 7) == 0);
        size_t n;
        for (n = 0; !invalidate && n < ARRAY_SIZE(names); n++) {
            invalidate = k.len == names[n].len && ngx_strncmp(k.data, names[n].data, k.len) == 0;
        }
        if (invalidate)
            ngx_memzero(&r->variables[i], sizeof(r->variables[i]));
    }
}

static ngx_int_t apply_headers(ngx_http_request_t *r, ngx_array_t *changes) {
    ngx_list_t list;
    ngx_list_part_t *part;
    ngx_table_elt_t *h, *copy;
    ngx_http_header_t *known;
    agent_header *ch = changes->elts;
    ngx_uint_t i, k;
    if (!changes->nelts) return NGX_OK;
    /* proxy, FastCGI and uwsgi walk the actual list. Marking a header's
     * hash zero is insufficient, and would mutate a parent subrequest. */
    if (ngx_list_init(&list, r->pool, 16, sizeof(*h)) != NGX_OK) return NGX_ERROR;
    for (part = &r->headers_in.headers.part; part; part = part->next) {
        h = part->elts;
        for (i = 0; i < part->nelts; i++) {
            for (k = 0; k < changes->nelts; k++)
                if (header_matches(h[i].key, ch[k].name)) break;
            if (k != changes->nelts) continue;
            copy = ngx_list_push(&list);
            if (!copy) return NGX_ERROR;
            *copy = h[i];
        }
    }
    for (i = 0; i < changes->nelts; i++) {
        ngx_str_t name;
        name.data = (u_char *)ch[i].name;
        name.len = strlen(ch[i].name);
        for (k = i + 1; k < changes->nelts; k++)
            if (header_matches(name, ch[k].name)) break;
        if (k != changes->nelts) continue;
        h = ch[i].value ? append_header(r->pool, &list, ch[i].name, ch[i].value) : NULL;
        if (ch[i].value && !h) return NGX_ERROR;
        for (known = ngx_http_headers_in; known->name.len; known++) {
            if (header_matches(known->name, ch[i].name)) {
                *(ngx_table_elt_t **)((u_char *)&r->headers_in + known->offset) = h;
                break;
            }
        }
    }
    r->headers_in.headers = list;
    if (list.last == &list.part) r->headers_in.headers.last = &r->headers_in.headers.part;
    invalidate_variables(r);
    return NGX_OK;
}

static ngx_int_t restore_body(ngx_http_request_t *r, agent_job *j) {
    ngx_buf_t *b;
    ngx_chain_t *cl;
    ngx_http_request_body_t *rb;
    char *length;
    ngx_array_t framing;
    if (ngx_array_init(&framing, j->pool, 3, sizeof(agent_header)) != NGX_OK) return NGX_ERROR;
    if (j->new_method == AM_REQUEST_GET) {
        r->method = NGX_HTTP_GET;
        ngx_str_set(&r->method_name, "GET");
    } else if (j->new_method == AM_REQUEST_POST) {
        r->method = NGX_HTTP_POST;
        ngx_str_set(&r->method_name, "POST");
    } else if (j->new_method == AM_REQUEST_PUT) {
        r->method = NGX_HTTP_PUT;
        ngx_str_set(&r->method_name, "PUT");
    } else return NGX_ERROR;
    length = ngx_pnalloc(j->pool, NGX_OFF_T_LEN + 1);
    if (!length) return NGX_ERROR;
    ngx_sprintf((u_char *)length, "%O%Z", (off_t)j->replay_size);
    if (save_header(j, &framing, "Content-Length", length) != AM_SUCCESS ||
        save_header(j, &framing, "Transfer-Encoding", NULL) != AM_SUCCESS ||
        (j->replay && save_header(j, &framing, "Content-Type", j->content_type) != AM_SUCCESS))
        return NGX_ERROR;
    if (apply_headers(r, &framing) != NGX_OK) return NGX_ERROR;
    r->headers_in.content_length_n = (off_t)j->replay_size;
    r->headers_in.chunked = 0;
    rb = ngx_pcalloc(r->pool, sizeof(*rb));
    if (!rb) return NGX_ERROR;
    r->request_body = rb;
    r->preserve_body = 1;
    if (!j->replay_size) return NGX_OK;
    cl = ngx_alloc_chain_link(r->pool);
    b = ngx_calloc_buf(r->pool);
    if (!cl || !b) return NGX_ERROR;
    b->file = ngx_pcalloc(r->pool, sizeof(*b->file));
    if (!b->file) return NGX_ERROR;
    b->file->fd = j->replay_fd;
    b->file->log = r->connection->log;
    b->in_file = 1;
    b->file_last = (off_t)j->replay_size;
    b->last_buf = r == r->main;
    b->last_in_chain = 1;
    cl->buf = b;
    cl->next = NULL;
    rb->bufs = cl;
    return NGX_OK;
}

static ngx_int_t apply(ngx_http_request_t *r, agent_job *j) {
    ngx_uint_t i, flags = NGX_HTTP_LOG_UNSAFE;
    agent_header *out = j->output.elts;
    ngx_str_t uri, args = ngx_null_string;
    if (j->result == NGX_DECLINED || j->location) {
        if ((j->replay || j->new_method) && restore_body(r, j) != NGX_OK) return NGX_ERROR;
        if (j->changes.nelts) {
            j->original_headers = ngx_palloc(r->pool, sizeof(*j->original_headers));
            if (!j->original_headers) return NGX_ERROR;
            *j->original_headers = r->headers_in;
            if (j->original_headers->headers.last == &r->headers_in.headers.part)
                j->original_headers->headers.last = &j->original_headers->headers.part;
            if (apply_headers(r, &j->changes) != NGX_OK) return NGX_ERROR;
            j->published_headers = r->headers_in.headers.part.elts;
        }
    }
    for (i = 0; i < j->output.nelts; i++) {
        ngx_table_elt_t *h = append_header(r->pool, &r->headers_out.headers, out[i].name, out[i].value);
        if (!h) return NGX_ERROR;
        if (!strcasecmp(out[i].name, "Location")) r->headers_out.location = h;
    }
    if (j->location) {
        uri.data = (u_char *)j->location;
        uri.len = strlen(j->location);
        if (uri.len == 0 || uri.data[0] != '/' || (uri.len > 1 && uri.data[1] == '/') ||
            ngx_http_parse_unsafe_uri(r, &uri, &args, &flags) != NGX_OK) return NGX_HTTP_BAD_REQUEST;
        ngx_http_finalize_request(r, ngx_http_internal_redirect(r, &uri, &args));
        return NGX_DONE;
    }
    if (j->response) {
        ngx_chain_t cl;
        ngx_int_t rc;
        ngx_buf_t *b = ngx_calloc_buf(r->pool);
        if (!b) return NGX_ERROR;
        b->memory = 1;
        b->pos = (u_char *)j->response;
        b->last = b->pos + strlen(j->response);
        b->last_buf = (r == r->main);
        b->last_in_chain = 1;
        r->headers_out.status = (ngx_uint_t)j->result;
        r->headers_out.content_type.data = (u_char *)j->content_type;
        r->headers_out.content_type.len = strlen(j->content_type);
        r->headers_out.content_length_n = b->last - b->pos;
        rc = ngx_http_send_header(r);
        if (rc == NGX_OK && !r->header_only) {
            cl.buf = b;
            cl.next = NULL;
            rc = ngx_http_output_filter(r, &cl);
        }
        ngx_http_finalize_request(r, rc);
        return NGX_DONE;
    }
    return j->result;
}

static void agent_complete(ngx_event_t *ev) {
    agent_ctx *ctx = ev->data;
    ngx_http_request_t *r = ctx->request;
    ngx_connection_t *c = r->connection;
    ngx_http_set_log_request(c->log, r);
    r->main->blocked--;
    if (r->done || r->main->terminated) {
        r->aio = 0;
        c->write->handler(c->write);
        return;
    }
    if (ctx != ngx_http_get_module_ctx(r, ngx_http_openam_module)) return;
    r->aio = 0;
    ctx->ready = 1;
    r->write_event_handler(r);
    ngx_http_run_posted_requests(c);
}

static void agent_cleanup(void *data) {
    agent_job *j = data;
    if (j->replay_fd != -1) close(j->replay_fd);
    ngx_destroy_pool(j->pool);
}

static void body_ready(ngx_http_request_t *r) {
    agent_ctx *ctx = ngx_http_get_module_ctx(r, ngx_http_openam_module);
    ctx->reading = 0;
    r->preserve_body = 1;
    r->write_event_handler = ngx_http_core_run_phases;
    ngx_http_core_run_phases(r);
}

static ngx_int_t detach_variables(ngx_http_request_t *r) {
    ngx_http_core_main_conf_t *cm;
    ngx_http_variable_value_t *vars;
    size_t bytes;
    if (!r->parent || r->variables != r->parent->variables) return NGX_OK;
    cm = ngx_http_get_module_main_conf(r, ngx_http_core_module);
    bytes = cm->variables.nelts * sizeof(*r->variables);
    vars = ngx_palloc(r->pool, bytes);
    if (!vars) return NGX_ERROR;
    ngx_memcpy(vars, r->variables, bytes);
    r->variables = vars;
    return NGX_OK;
}

/* An internal redirect clears module contexts, and a subrequest initially
 * shares its parent's header list and indexed variables. Present the incoming
 * identity again when policy switches to a different profile. Body framing
 * for a PDP replay was applied separately and survives the switch. */
static ngx_int_t enter_location(ngx_http_request_t *r, agent_loc_conf *c) {
    ngx_pool_cleanup_t *cl;
    if (c->enabled && detach_variables(r) != NGX_OK) return NGX_ERROR;
    for (cl = r->pool->cleanup; cl; cl = cl->next) {
        agent_job *previous;
        if (cl->handler != agent_cleanup) continue;
        previous = cl->data;
        if (previous->published_headers != r->headers_in.headers.part.elts ||
            !previous->original_headers) continue;
        if (c->enabled && c->id == previous->conf->id) break;
        if (!c->enabled && detach_variables(r) != NGX_OK) return NGX_ERROR;
        r->headers_in = *previous->original_headers;
        if (r->headers_in.headers.last == &previous->original_headers->headers.part)
            r->headers_in.headers.last = &r->headers_in.headers.part;
        invalidate_variables(r);
    }
    return NGX_OK;
}

static ngx_int_t agent_handler(ngx_http_request_t *r) {
    agent_loc_conf *c = ngx_http_get_module_loc_conf(r, ngx_http_openam_module);
    agent_ctx *ctx;
    agent_job *j;
    ngx_int_t rc;
    ngx_pool_cleanup_t *cleanup;
    ngx_pool_t *pool;
    ngx_thread_task_t *task;
    ctx = ngx_http_get_module_ctx(r, ngx_http_openam_module);
    if (!ctx && shared_ready && enter_location(r, c) != NGX_OK) return NGX_ERROR;
    if (!c->enabled) return NGX_DECLINED;
    if (!worker_ready || !c->pool) return NGX_HTTP_SERVICE_UNAVAILABLE;
    if (ctx) {
        if (ctx->ready) return apply(r, ctx->job);
        if (ctx->reading || ctx->task->event.active) return NGX_DONE;
    } else {
        task = ngx_thread_task_alloc(r->pool, sizeof(*ctx));
        if (!task) return NGX_ERROR;
        ctx = task->ctx;
        ngx_memzero(ctx, sizeof(*ctx));
        ctx->task = task;
        ctx->request = r;
        cleanup = ngx_pool_cleanup_add(r->pool, sizeof(*j));
        if (!cleanup) return NGX_ERROR;
        pool = ngx_create_pool(4096, ngx_cycle->log);
        if (!pool) return NGX_ERROR;
        ctx->job = j = cleanup->data;
        ngx_memzero(j, sizeof(*j));
        j->pool = pool;
        j->conf = c;
        j->replay_fd = -1;
        cleanup->handler = agent_cleanup;
        if (ngx_array_init(&j->input, pool, 16, sizeof(agent_header)) != NGX_OK ||
            ngx_array_init(&j->changes, pool, 8, sizeof(agent_header)) != NGX_OK ||
            ngx_array_init(&j->output, pool, 4, sizeof(agent_header)) != NGX_OK ||
            ngx_array_init(&j->body, pool, 2, sizeof(agent_body_part)) != NGX_OK) return NGX_ERROR;
        ngx_http_set_ctx(r, ctx, ngx_http_openam_module);
        if (r == r->main && !r->request_body && !r->discard_body &&
            (r->method == NGX_HTTP_POST || r->method == NGX_HTTP_PUT) &&
            (r->headers_in.content_length_n > 0 || r->headers_in.chunked)) {
            ctx->reading = 1;
            rc = ngx_http_read_client_request_body(r, body_ready);
            if (rc >= NGX_HTTP_SPECIAL_RESPONSE) return rc;
            ngx_http_finalize_request(r, NGX_DONE);
            return NGX_DONE;
        }
    }
    if (r->main->blocked >= NGX_HTTP_MAX_BLOCKED) return NGX_HTTP_SERVICE_UNAVAILABLE;
    rc = snapshot(r, ctx->job);
    if (rc != NGX_OK) return rc;
    ctx->task->handler = agent_work;
    ctx->task->event.handler = agent_complete;
    ctx->task->event.data = ctx;
    if (ngx_thread_task_post(c->pool, ctx->task) != NGX_OK) return NGX_HTTP_SERVICE_UNAVAILABLE;
    r->main->blocked++;
    r->aio = 1;
    r->write_event_handler = ngx_http_core_run_phases;
    return NGX_DONE;
}
