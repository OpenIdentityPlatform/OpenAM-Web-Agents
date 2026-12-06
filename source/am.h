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

#ifndef AM_H
#define AM_H

/**
 * This is our representation of "boolean".  Try to avoid boolean itself as although supposed to be part of the language
 * for some time now, it seems to be a grey area.  This is needed by log.h.
 */
typedef enum {
    AM_FALSE = 0,
    AM_TRUE
} am_bool_t;

#define TO_BOOL(x) (((x)==0) ? AM_FALSE : AM_TRUE)

#include "error.h"
#include "log.h"
#include "config.h"

#ifndef AM_URI_SIZE
#define AM_URI_SIZE                 4096
#endif

#ifndef AM_PATH_SIZE
#define AM_PATH_SIZE                256
#endif

#ifdef _WIN32
/* IIS converts Win32 paths to UTF-8 before passing them to the agent. */
#define AM_BOOTSTRAP_PATH_SIZE      (4 * MAX_PATH)
#else
#define AM_BOOTSTRAP_PATH_SIZE      AM_PATH_SIZE
#endif

#ifndef AM_HOST_SIZE
#define AM_HOST_SIZE                256
#endif

#ifndef AM_PROTO_SIZE
#define AM_PROTO_SIZE               6
#endif

/* Maximum input accepted by parse_url, including scheme, host, port and path. */
#define AM_URL_MAX_LENGTH (AM_PROTO_SIZE + AM_HOST_SIZE + 6 + AM_URI_SIZE)

#ifndef AM_HASH_TABLE_KEY_SIZE
#define AM_HASH_TABLE_KEY_SIZE      128
#endif

#ifndef AM_MAX_TOKEN_LENGTH
#define AM_MAX_TOKEN_LENGTH         4096 /* this is the maximum length of a cookie */
#endif

#ifndef AM_HASH_TABLE_SIZE
#define AM_HASH_TABLE_SIZE          6151 /* must be a prime */
#endif

#ifndef AM_SHARED_MAX_SIZE
#define AM_SHARED_MAX_SIZE          0x7FFFF000 /* maximum shared memory pool allocation */
#endif

#ifndef AM_SHARED_MAX_SIZE_VAR      
#define AM_SHARED_MAX_SIZE_VAR      "AM_MAX_SHARED_POOL_SIZE" /* env var used to limit resizable pool maximum size */
#endif

#ifndef AM_MAX_INSTANCES
#define AM_MAX_INSTANCES            32 /* max number of agent configuration instances */
#endif

#ifndef AM_NET_POOL_TIMEOUT
#define AM_NET_POOL_TIMEOUT         4 /* seconds */
#endif

#ifdef _WIN32
#define AM_IIS_URL_PROBE_TIMEOUT_MS 90000
#endif

#ifndef AM_NET_CONNECT_TIMEOUT
#define AM_NET_CONNECT_TIMEOUT      4 /* seconds */
#endif

#ifndef AM_MAX_THREADS_POOL
#define AM_MAX_THREADS_POOL         AM_MAX_INSTANCES
#endif

#ifndef AM_LOG_QUEUE_SIZE
#define AM_LOG_QUEUE_SIZE           16384 /* must be a power of two */
#endif

#ifndef AM_LOG_MESSAGE_SIZE
#define AM_LOG_MESSAGE_SIZE         8192
#endif

/* Default agent id.
 * Used in: a) unit tests, 
 * b) webserver environments which do not support multiple server instances.
 */
#ifdef UNIT_TEST
/* Each test process owns its shared memory and cleanup operations. */
#define AM_DEFAULT_AGENT_ID         ((int) getpid())
#else
#define AM_DEFAULT_AGENT_ID         0
#endif

#define EMPTY               "(empty)"
#define LOGEMPTY(x)         (x == NULL ? EMPTY : x)
#define NOTNULL(x)          (x == NULL ? "" : x)
#define ISVALID(x)          (x != NULL && *x != '\0')
#define ISINVALID(x)        (x == NULL || *x == '\0')
#ifndef MIN
#define MIN(a, b)           (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b)           (((a) > (b)) ? (a) : (b))
#endif
#define CMP(a, b)           (((a) < (b)) ? -1 : (a) == (b) ? 0 : 1)

#define AM_JSON_TEMPLATE_LOCATION "{"\
        "\"error\": {"\
        " \"errors\": ["\
        "  {"\
        "   \"message\": \"%s\","\
        "   \"location\": \"%s\""\
        "  }"\
        " ],"\
        " \"code\": %d"\
        " }"\
        "}"

#define AM_JSON_TEMPLATE_DATA "{"\
        "\"error\": {"\
        " \"errors\": ["\
        "  {"\
        "   \"message\": %s,"\
        "   \"data\": \"%s\""\
        "  }"\
        " ],"\
        " \"code\": %d"\
        " }"\
        "}"

#define AM_JSON_TEMPLATE_LOCATION_DATA "{"\
        "\"error\": {"\
        " \"errors\": ["\
        "  {"\
        "   \"message\": \"%s\","\
        "   \"location\": \"%s\","\
        "   \"type\": \"%s\","\
        "   \"data\": \"%s\""\
        "  }"\
        " ],"\
        " \"code\": %d"\
        " }"\
        "}"

/*
 * shared memory naming strings
 */
#define AM_AUDIT_SHM_NAME       "am_shared_audit"
#define AM_CACHE_SHM_NAME       "am_shared_cache"
#define AM_CONFIG_SHM_NAME      "am_shared_conf"
#define AM_LOG_SHM_NAME         "am_shared_log"

typedef enum {
    AM_OK = 0, AM_FAIL, AM_RETRY, AM_QUIT
} am_return_t;

#define RETURN_TYPE_TO_BOOL(x)   (((x) == AM_OK) ? AM_TRUE : AM_FALSE)

enum {
    AM_REQUEST_UNKNOWN = 0,
    AM_REQUEST_GET,
    AM_REQUEST_POST,
    AM_REQUEST_HEAD,
    AM_REQUEST_PUT,
    AM_REQUEST_DELETE,
    AM_REQUEST_TRACE,
    AM_REQUEST_OPTIONS,
    AM_REQUEST_CONNECT,
    AM_REQUEST_COPY,
    AM_REQUEST_INVALID,
    AM_REQUEST_LOCK,
    AM_REQUEST_UNLOCK,
    AM_REQUEST_MOVE,
    AM_REQUEST_MKCOL,
    AM_REQUEST_PATCH,
    AM_REQUEST_PROPFIND,
    AM_REQUEST_PROPPATCH,
    AM_REQUEST_VERSION_CONTROL,
    AM_REQUEST_CHECKOUT,
    AM_REQUEST_UNCHECKOUT,
    AM_REQUEST_CHECKIN,
    AM_REQUEST_UPDATE,
    AM_REQUEST_LABEL,
    AM_REQUEST_REPORT,
    AM_REQUEST_MKWORKSPACE,
    AM_REQUEST_MKACTIVITY,
    AM_REQUEST_BASELINE_CONTROL,
    AM_REQUEST_MERGE,
    AM_REQUEST_CONFIG,
    AM_REQUEST_ENABLE_APP,
    AM_REQUEST_DISABLE_APP,
    AM_REQUEST_STOP_APP,
    AM_REQUEST_STOP_APP_RSP,
    AM_REQUEST_REMOVE_APP,
    AM_REQUEST_STATUS,
    AM_REQUEST_STATUS_RSP,
    AM_REQUEST_INFO,
    AM_REQUEST_INFO_RSP,
    AM_REQUEST_DUMP,
    AM_REQUEST_DUMP_RSP,
    AM_REQUEST_PING,
    AM_REQUEST_PING_RSP
};

enum {
    AM_LOG_LEVEL_NONE = 0,
    AM_LOG_LEVEL_ALWAYS = 1 << 0,
    AM_LOG_LEVEL_ERROR = 1 << 1,
    AM_LOG_LEVEL_WARNING = 1 << 2,
    AM_LOG_LEVEL_INFO = 1 << 3,
    AM_LOG_LEVEL_DEBUG = 1 << 4,
    AM_LOG_LEVEL_REMOTE = 1 << 5,
    AM_LOG_LEVEL_AUDIT = 1 << 6,
    AM_LOG_LEVEL_AUDIT_REMOTE = 1 << 7,
    AM_LOG_LEVEL_AUDIT_ALLOW = 1 << 8,
    AM_LOG_LEVEL_AUDIT_DENY = 1 << 9
};

struct url {
    unsigned int port;
    int error;
    char ssl;
    char proto[AM_PROTO_SIZE + 1];
    char host[AM_HOST_SIZE + 1];
    char path[AM_URI_SIZE + 1];
    char query[AM_URI_SIZE + 1];
};

typedef struct am_request {
    am_status_t status;
    unsigned int retry;

    am_bool_t not_enforced;
    am_bool_t is_logout_url;
    am_bool_t token_in_post;
    am_bool_t is_dummypost_url;
    am_bool_t is_json_url;

    const char *orig_url;
    const char *path_info;
    struct url url; /* parsed/normalized request url (split in values) */
    char *normalized_url; /* normalized request url */
    char *overridden_url; /* normalized/overridden request url */
    char *normalized_url_pathinfo;
    char *overridden_url_pathinfo;
    const char *cookies;
    const char *content_type;
    int method;

    char *token;
    struct am_session_info session_info;

    char *client_ip;
    char *client_host;

    const char *user;
    const char *user_temp;
    const char *user_password;

    struct am_namevalue *sattr; /*session attributes (cache or direct)*/
    struct am_policy_result *pattr; /*policy attributes (cache or direct)*/
    struct am_namevalue *response_attributes; /*pointers to the data inside policy am_policy_result if any*/
    struct am_namevalue *response_decisions;
    struct am_namevalue *policy_advice;

    const char *client_fqdn;

    char *post_data; /* in memory */
    char *post_data_fn; /* in file (file name) */
    size_t post_data_sz;
    const char *post_data_url;

    unsigned long instance_id;
    am_config_t *conf; /*agent configuration*/

    void *ctx; /*web container/request context*/
#ifdef _WIN32
    void *ctx_class;
#endif
    am_status_t(*am_get_request_url_f)(struct am_request *);
    am_status_t(*am_get_post_data_f)(struct am_request *);
    am_status_t(*am_set_post_data_f)(struct am_request *);
    am_status_t(*am_set_post_data_filename_f)(struct am_request *, const char *);
    am_status_t(*am_set_user_f)(struct am_request *, const char *);
    am_status_t(*am_set_method_f)(struct am_request *);
    am_status_t(*am_set_header_in_request_f)(struct am_request *, const char *, const char *);
    am_status_t(*am_add_header_in_response_f)(struct am_request *, const char *, const char *);
    am_status_t(*am_set_cookie_f)(struct am_request *, const char *);
    am_status_t(*am_render_result_f)(struct am_request *);
    am_status_t(*am_set_custom_response_f)(struct am_request *, const char *, const char *);
    const char *(*am_get_request_header_f)(struct am_request *, const char *);

} am_request_t;

struct http_status {
    int code;
    const char *code_str;
    const char *reason;
};

am_bool_t is_http_status(int status);
struct http_status *get_http_status(int status);

unsigned long am_instance_id(const char *);

void am_process_request(am_request_t *r);
void am_request_free(am_request_t *r);

const char *am_method_num_to_str(int method);
int am_method_str_to_num(const char *method_str);

int am_init(int id);
int am_init_worker(int id);
#ifdef _WIN32
int am_init_iis_worker(int id);
#endif
int am_shutdown(int id);
int am_shutdown_worker();
am_status_t am_remove_shm_and_locks(int id, void (*log_cb)(void *arg, char *name, int error), void *cb_arg);

int am_configuration_init(int id);
int am_configuration_shutdown();
int am_cache_init(int id);
int am_cache_shutdown();
void am_cache_destroy();

void am_restart_workers();
int am_log_init(int id);
#ifdef _WIN32
int am_log_init_worker(int id, am_bool_t iis);
int am_log_is_iis_worker(void);
#endif
void am_log_shutdown(int id);
int am_log_cleanup(int id);
#if defined(SOLARIS) || (defined(UNIT_TEST) && !defined(_WIN32))
#define AM_LOG_EXTERNAL_ROTATION (-2)
int am_log_rotate_external(const char *file_name);
#endif
void am_log_register_instance(unsigned long instance_id, const char *debug_log, int log_level, int log_size,
        const char *audit_log, int audit_level, int audit_size, const char *config_file);

void am_config_free(am_config_t **c);
am_config_t *am_get_config_file(unsigned long instance_id, const char *filename);
int am_get_agent_config(unsigned long instance_id, const char *config_file, am_config_t **cnf);

void uuid(char *buf, size_t buflen);
char *base64_decode(const char *in, size_t *length);
char *base64_encode(const void *in, size_t *length);
void am_free(void *ptr);
int am_asprintf(char **buffer, const char *fmt, ...);
char *am_json_escape(const char *str, size_t *escaped_sz);

char *am_normalize_pattern(const char *url);

#if defined(_MSC_VER) && _MSC_VER < 1900
int am_vsnprintf(char *s, size_t n, const char *format, va_list ap);
int am_snprintf(char *s, size_t n, const char *format, ...);
#endif

#endif
