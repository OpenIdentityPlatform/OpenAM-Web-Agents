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

#include <limits.h>

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "list.h"
#include "thread.h"
#include "net_client.h"
#ifdef _WIN32
#include "win_shared_security.h"
#endif

#define AUDIT_SHM_LOCK_TIMEOUT 500 /* msec */
#define THROTTLE_CNTRL 50 /* default max number of batch messages per second */
#define BATCH_SIZE 20
#define DEFAULT_RUN_INTERVAL 5 /* minutes */

#define AUDIT_ENTRY_LINKS(offset) (&((struct am_audit_entry *) AM_GET_POINTER(audit_shm->pool, (offset)))->lh)

#define OFFSET_LIST_APPEND(hdr, links, offset) do {\
    if ((hdr)->last) {\
        links((hdr)->last)->next = offset;\
        links(offset)->prev = (hdr)->last;\
    } else {\
        (hdr)->first = offset;\
    }\
    (hdr)->last = offset;\
} while (0)

#define OFFSET_LIST_UNLINK(hdr, links, offset) do {\
    if (links(offset)->next) {\
        links(links(offset)->next)->prev = links(offset)->prev;\
    } else {\
        (hdr)->last = links(offset)->prev;\
    }\
    if (links(offset)->prev) {\
        links(links(offset)->prev)->next = links(offset)->next;\
    } else {\
        (hdr)->first = links(offset)->next;\
    }\
} while (0)

struct offset_list_hdr {
    unsigned int first, last;
};

struct am_audit {
    struct am_audit_config {
        unsigned long instance_id;
        int interval;
        uint32_t last;
        struct offset_list_hdr list_hdr;
        char config_file[AM_BOOTSTRAP_PATH_SIZE];
        char openam[AM_URI_SIZE];
    } config[AM_MAX_INSTANCES];
};

struct am_audit_entry {
    uint64_t size;
    unsigned long instance_id;
    struct offset_list lh;
    char server_id[12];
    char value[1];
};

struct am_audit_transfer {
    unsigned long instance_id;
    const char *message;
    const char *server_id;
};

static am_timer_event_t *audit_timer = NULL;
static am_shm_t *audit_shm = NULL;

#define AUDIT_REQ_PREFIX "<Request><![CDATA[<logRecWrite reqid=\""

static const char AUDIT_REQ_MSG[] = AUDIT_REQ_PREFIX "%%d\"><log logName=\"%s\" sid=\"%s\">"
        "</log><logRecord><level>800</level><recMsg>%s</recMsg><logInfoMap><logInfo><infoKey>LoginIDSid</infoKey>"
        "<infoValue>%s</infoValue></logInfo></logInfoMap></logRecord></logRecWrite>]]></Request>%%s";

static int throttle_ratio() {
    char *env = getenv("AM_AUDIT_SUBMIT_RATIO");
    if (ISVALID(env)) {
        char *endp = NULL;
        int v = strtol(env, &endp, 0);
        if (env < endp && *endp == '\0' && 0 < v) {
            /* whole string is digits (dec, hex or octal) and not 0 */
            return v;
        }
    }
    return THROTTLE_CNTRL;
}

int am_audit_init(int id) {
    int shm_status = AM_ERROR;
    if (audit_shm != NULL) return AM_SUCCESS;

    /* allocate memory: average audit entry size * 2048 */
    audit_shm = am_shm_create(get_global_name(AM_AUDIT_SHM_NAME, id),
            sizeof (struct am_audit) + ((sizeof (struct am_audit_entry) + 800) * 2048), AM_FALSE, NULL, &shm_status);
    if (audit_shm == NULL) {
        return shm_status;
    }
    if (audit_shm->error != AM_SUCCESS) {
        return audit_shm->error;
    }

    if (audit_shm->init) {
        struct am_audit *audit_data = (struct am_audit *) am_shm_alloc(audit_shm, sizeof (struct am_audit));
        if (audit_data == NULL) {
            return AM_ENOMEM;
        }
        am_shm_lock(audit_shm);
        memset(audit_data->config, 0, sizeof (audit_data->config));
        /* store table offset (for other processes) */
        am_shm_set_user_offset(audit_shm, AM_GET_OFFSET(audit_shm->pool, audit_data));
        am_shm_unlock(audit_shm);
    }

    return AM_SUCCESS;
}

int am_audit_shutdown() {
    am_shm_shutdown(audit_shm);
    audit_shm = NULL;
    return AM_SUCCESS;
}

static struct am_audit *get_audit_data() {
    return (struct am_audit *) am_shm_get_user_pointer(audit_shm);
}

static struct am_audit_config *get_audit_config(unsigned long instance_id) {
    int i;
    struct am_audit *audit = get_audit_data();
    if (audit != NULL) {
        for (i = 0; i < AM_MAX_INSTANCES; i++) {
            if (audit->config[i].instance_id == instance_id)
                return &audit->config[i];
        }
    }
    return NULL;
}

static am_status_t add_audit_entry(unsigned long instance_id,
        const char *server_id, const char *message, size_t size) {
    int offset;
    struct am_audit_entry *audit_entry;
    struct am_audit_config *config;

    audit_entry = am_shm_alloc(audit_shm, sizeof (struct am_audit_entry) +size + 1);
    if (audit_entry == NULL) {
        return AM_ENOMEM;
    }

    if (ISVALID(server_id)) {
        strncpy(audit_entry->server_id, server_id, sizeof (audit_entry->server_id) - 1);
    } else {
        memset(audit_entry->server_id, 0, sizeof (audit_entry->server_id));
    }
    memcpy(audit_entry->value, message, size);
    audit_entry->value[size] = '\0';
    audit_entry->size = size;
    audit_entry->instance_id = instance_id;

    audit_entry->lh.next = audit_entry->lh.prev = 0;

    config = get_audit_config(instance_id);
    if (config == NULL) {
        am_shm_free(audit_shm, audit_entry);
        return AM_EINVAL;
    }

    offset = AM_GET_OFFSET(audit_shm->pool, audit_entry);
    OFFSET_LIST_APPEND(&config->list_hdr, AUDIT_ENTRY_LINKS, offset);
    return AM_SUCCESS;
}

int am_add_remote_audit_entry(unsigned long instance_id, const char *agent_token,
        const char *agent_token_server_id, const char *file_name,
        const char *user_token, const char *format, ...) {
    va_list args;
    size_t size;
    int msg_size;
    am_status_t status;
    char *tmp = NULL, *message = NULL, *message_b64;

    if (!instance_id || ISINVALID(agent_token) || ISINVALID(user_token) ||
            ISINVALID(file_name) || ISINVALID(format)) {
        return AM_EINVAL;
    }

    va_start(args, format);
    msg_size = am_vasprintf(&tmp, format, args);
    va_end(args);

    if (msg_size <= 0 || tmp == NULL) {
        am_free(tmp);
        return AM_ENOMEM;
    }

    size = msg_size;
    message_b64 = base64_encode(tmp, &size);
    if (message_b64 == NULL) {
        am_free(tmp);
        return AM_ENOMEM;
    }

    msg_size = am_asprintf(&message, AUDIT_REQ_MSG, file_name, agent_token, message_b64, user_token);
    if (msg_size <= 0 || message == NULL) {
        AM_FREE(tmp, message, message_b64);
        return AM_ENOMEM;
    }
    size = msg_size;

    status = am_shm_lock_timeout(audit_shm, AUDIT_SHM_LOCK_TIMEOUT);
    if (status != AM_SUCCESS) {
        AM_FREE(tmp, message, message_b64);
        return status;
    }

    status = add_audit_entry(instance_id, agent_token_server_id, message, size);

    am_shm_unlock(audit_shm);
    AM_FREE(tmp, message, message_b64);
    return status;
}

#ifndef UNIT_TEST
static
#endif
am_status_t extract_audit_entries(unsigned long instance_id,
        am_status_t (*callback)(const char *openam, int count, const struct am_audit_transfer *batch, void *arg),
        void *arg, int ratio, double (*elapsed_seconds)(am_timer_t *)) {
    static const char *thisfunc = "extract_audit_entries():";
    struct am_audit_transfer batch[BATCH_SIZE];
    struct am_audit_config *config;
    am_timer_t tm;
    int total = 0;
    am_status_t status = am_shm_lock(audit_shm);
    if (status != AM_SUCCESS) return status;

    config = get_audit_config(instance_id);
    if (config == NULL) {
        am_shm_unlock(audit_shm);
        return AM_EINVAL;
    }

    am_timer_start(&tm);
    while (config->list_hdr.first != 0) {
        unsigned int offset = config->list_hdr.first;
        int count = 0;
        uint64_t size = 0;
        am_bool_t throttled = AM_FALSE;
        do {
            struct am_audit_entry *entry = AM_GET_POINTER(audit_shm->pool, offset);
            double elapsed = elapsed_seconds(&tm);
            batch[count].message = entry->value;
            batch[count].instance_id = entry->instance_id;
            batch[count].server_id = entry->server_id;
            count++;
            size += entry->size;
            offset = entry->lh.next;
            throttled = elapsed > 1 && ((total + count) / elapsed) > ratio;
            if (throttled || size + (entry->size * 2) >= 0x4000) break;
        } while (offset != 0 && count < BATCH_SIZE);

        AM_LOG_DEBUG(instance_id, "%s sending %d audit log messages to %s", thisfunc, count, config->openam);
        /* The callback borrows the entries until it accepts the batch for delivery. */
        status = callback(config->openam, count, batch, arg);
        if (status != AM_SUCCESS) break;

        total += count;
        while (count-- > 0) {
            offset = config->list_hdr.first;
            OFFSET_LIST_UNLINK(&config->list_hdr, AUDIT_ENTRY_LINKS, offset);
            am_shm_free(audit_shm, AM_GET_POINTER(audit_shm->pool, offset));
        }
        if (throttled) break;
    }

    if (total > 0) {
        AM_LOG_DEBUG(instance_id, "%s processed %d entries (%f seconds)",
                thisfunc, total, elapsed_seconds(&tm));
    }
    am_timer_stop(&tm);
    am_shm_unlock(audit_shm);
    return status;
}

#ifndef UNIT_TEST
static
#endif
am_status_t assemble_audit_batch(int count, const struct am_audit_transfer *batch, char **message) {
    /* Keep the shared-memory format and replace its markers only at the record boundaries. */
    const size_t prefix_size = sizeof (AUDIT_REQ_PREFIX "%d") - 1;
    const size_t suffix_size = sizeof ("%s") - 1;
    int i;

    for (i = 0; i < count; i++) {
        const char *record = batch[i].message;
        size_t size, body_size;

        if (record == NULL) {
            return AM_ENOMEM;
        }
        size = strlen(record);
        if (size < prefix_size + suffix_size ||
                strncmp(record, AUDIT_REQ_PREFIX "%d", prefix_size) != 0 ||
                strcmp(record + size - suffix_size, "%s") != 0) {
            return AM_EINVAL;
        }
        body_size = size - prefix_size - suffix_size;
        if (body_size > INT_MAX) {
            return AM_E2BIG;
        }
        if (am_asprintf(message, AUDIT_REQ_PREFIX "%d%.*s%s", i + 1, (int) body_size,
                record + prefix_size, *message == NULL ? "" : *message) <= 0 || *message == NULL) {
            return AM_ENOMEM;
        }
    }
    return AM_SUCCESS;
}

static am_status_t write_entries_to_server(const char *openam, int count,
        const struct am_audit_transfer *batch, void *arg) {
    static const char *thisfunc = "write_entries_to_server():";
    am_config_t *conf = arg;
    struct audit_worker_data *work;
    char *msg = NULL;
    am_status_t status;

    if (count == 0 || batch == NULL || conf == NULL || ISINVALID(openam)) return AM_EINVAL;

    status = assemble_audit_batch(count, batch, &msg);
    if (status != AM_SUCCESS) {
        am_free(msg);
        return status;
    }
    work = calloc(1, sizeof(*work));
    if (work == NULL) {
        am_free(msg);
        return AM_ENOMEM;
    }

    work->instance_id = batch[0].instance_id;
    work->openam = strdup(openam);
    work->logdata = msg;
    work->options = calloc(1, sizeof(*work->options));
    if (work->options == NULL || work->openam == NULL) {
        status = AM_ENOMEM;
    } else {
        am_net_options_create(conf, work->options, NULL);
        work->options->server_id = strdup(batch[0].server_id);
        if (work->options->server_id == NULL) {
            status = AM_ENOMEM;
        } else if (am_worker_dispatch(remote_audit_worker, work) != AM_SUCCESS) {
            AM_LOG_WARNING(work->instance_id, "%s failed to dispatch remote audit worker", thisfunc);
            status = AM_ERROR;
        } else {
            return AM_SUCCESS;
        }
    }
    am_net_options_delete(work->options);
    AM_FREE(work->openam, work->logdata, work->options, work);
    return status;
}

#ifdef _WIN32
static uint32_t audit_clock(void) {
    return (uint32_t) (GetTickCount64() / 60000);
}

static am_bool_t audit_due(const struct am_audit_config *config, uint32_t now) {
    return config->instance_id > 0 && config->list_hdr.first != 0 &&
            (uint32_t) (now - config->last) >= (uint32_t) config->interval;
}

static am_bool_t claim_audit_instance(unsigned long instance_id, const char *path) {
    struct am_audit_config *config;
    am_bool_t claimed = AM_FALSE;
    if (am_shm_lock(audit_shm) != AM_SUCCESS) return AM_FALSE;
    uint32_t now = audit_clock();
    config = get_audit_config(instance_id);
    if (config != NULL && audit_due(config, now) && strcmp(config->config_file, path) == 0) {
        config->last = now;
        claimed = AM_TRUE;
    }
    am_shm_unlock(audit_shm);
    return claimed;
}
#endif

static void am_audit_tick(void *arg) {
    static const char *thisfunc = "am_audit_tick():";
    struct {
        unsigned long instance_id;
        char config_file[AM_BOOTSTRAP_PATH_SIZE];
    } due[AM_MAX_INSTANCES];
    struct am_audit *audit_data;
    int i, count = 0;

    if (am_shm_lock(audit_shm) != AM_SUCCESS) return;
#ifdef _WIN32
    uint32_t now = audit_clock();
#endif
    audit_data = get_audit_data();
    if (audit_data != NULL) {
        for (i = 0; i < AM_MAX_INSTANCES; i++) {
            struct am_audit_config *config = &audit_data->config[i];
#ifdef _WIN32
            if (!audit_due(config, now)) continue;
#else
            if (config->instance_id == 0 || ++config->last < (uint32_t) config->interval) continue;
            config->last = 0;
            if (config->list_hdr.first == 0) continue;
#endif
            due[count].instance_id = config->instance_id;
            memcpy(due[count].config_file, config->config_file, sizeof(due[count].config_file));
            count++;
        }
    }
    am_shm_unlock(audit_shm);

    for (i = 0; i < count; i++) {
        unsigned long instance_id = due[i].instance_id;
        const char *path = due[i].config_file;
        am_config_t *conf = NULL;
        am_status_t status;
#ifdef _WIN32
        if (am_log_is_iis_worker() && !am_win_file_readable(path)) continue;
        if (!claim_audit_instance(instance_id, path)) continue;
#endif

        /* Configuration registration takes the audit lock, so resolve it outside that lock. */
        status = am_get_agent_config(instance_id, path, &conf);
        if (status == AM_SUCCESS) {
            status = extract_audit_entries(instance_id, write_entries_to_server, conf,
                    throttle_ratio(), am_timer_elapsed);
        }
        am_config_free(&conf);
        if (status != AM_SUCCESS) {
            AM_LOG_WARNING(instance_id, "%s failed to process audit entries (%s)", thisfunc, am_strerror(status));
        }
    }
}

int am_audit_processor_init() {
    if (audit_timer != NULL) {
        return AM_SUCCESS;
    }
    audit_timer = am_create_timer_event(AM_TIMER_EVENT_RECURRING, 60, NULL, am_audit_tick);
    if (audit_timer == NULL) {
        return AM_ENOMEM;
    }
    if (audit_timer->error != 0) {
        return AM_ERROR;
    }
    am_start_timer_event(audit_timer);
    return AM_SUCCESS;
}

void am_audit_processor_shutdown() {
    am_close_timer_event(audit_timer);
    audit_timer = NULL;
}

int am_audit_register_instance(am_config_t *conf) {
    int i;
    struct am_audit *audit_data;
    int lock_status;
    am_request_t req;
    const char *openam;

#ifdef _WIN32
    if (ISVALID(conf->config) && strlen(conf->config) >= AM_BOOTSTRAP_PATH_SIZE) return AM_EINVAL;
#endif

    lock_status = am_shm_lock(audit_shm);
    if (lock_status != AM_SUCCESS) {
        return lock_status;
    }

    audit_data = get_audit_data();
    if (audit_data == NULL) {
        am_shm_unlock(audit_shm);
        return AM_ENOMEM;
    }

    memset(&req, 0, sizeof (am_request_t));
    req.instance_id = conf->instance_id;
    req.conf = conf;
    openam = get_valid_openam_url(&req);

    /* update existing instance configuration */
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        if (audit_data->config[i].instance_id == conf->instance_id) {
            audit_data->config[i].interval = conf->audit_remote_interval <= 0 ?
                    DEFAULT_RUN_INTERVAL : conf->audit_remote_interval;
            strncpy(audit_data->config[i].config_file, conf->config, sizeof (audit_data->config[i].config_file) - 1);
            strncpy(audit_data->config[i].openam, openam, sizeof (audit_data->config[i].openam) - 1);
            am_shm_unlock(audit_shm);
            return AM_SUCCESS;
        }
    }
    /* create instance configuration */
    for (i = 0; i < AM_MAX_INSTANCES; i++) {
        if (audit_data->config[i].instance_id == 0) {
            audit_data->config[i].instance_id = conf->instance_id;
            audit_data->config[i].interval = conf->audit_remote_interval <= 0 ?
                    DEFAULT_RUN_INTERVAL : conf->audit_remote_interval;
#ifdef _WIN32
            audit_data->config[i].last = audit_clock();
#else
            audit_data->config[i].last = 0;
#endif
            strncpy(audit_data->config[i].config_file, conf->config, sizeof (audit_data->config[i].config_file) - 1);
            strncpy(audit_data->config[i].openam, openam, sizeof (audit_data->config[i].openam) - 1);
            break;
        }
    }

    am_shm_unlock(audit_shm);
    return AM_SUCCESS;
}
