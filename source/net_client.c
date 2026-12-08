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

#ifdef _GNU_SOURCE
#undef _GNU_SOURCE /* prefer strerror_r */
#endif
#include "platform.h"
#include "am.h"
#include "utility.h"
#include "net_client.h"
#include "list.h"

#ifndef INVALID_SOCKET
#define INVALID_SOCKET -1
#endif

#define RECV_BUFFER_SZ 1024

enum {
    HEADER_NONE = 0,
    HEADER_FIELD,
    HEADER_VALUE,
    HEADER_ERROR
};

#ifdef _WIN32
static short connect_ev = POLLWRNORM;
static short connected_ev = POLLWRNORM;
static short read_ev = POLLRDNORM;
static short read_avail_ev = POLLRDNORM | POLLHUP;
static am_bool_t openssl_init = AM_FALSE;
#else
static short connect_ev = POLLOUT | POLLNVAL | POLLERR | POLLHUP;
static short connected_ev = POLLOUT;
static short read_ev = POLLIN | POLLNVAL | POLLERR | POLLHUP;
static short read_avail_ev = POLLIN | POLLHUP;
static am_bool_t openssl_init = AM_TRUE;
#endif

#ifdef _WIN32
#define net_log_error(i,e) \
    do {\
        LPSTR es = NULL; \
        if (FormatMessageA(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM, 0, e, 0, (LPSTR) & es, 0, 0) == 0) { \
            AM_LOG_ERROR(i, "net_error(%s:%d) unknown error code (%X)", __FILE__, __LINE__, e);\
        } else { \
            char *p = strchr(es, '\r'); \
            if (p != NULL) {\
                *p = '\0';\
            }\
            AM_LOG_ERROR(i, "net_error(%s:%d): %s (%X)", __FILE__, __LINE__, es, e); \
            LocalFree(es);\
        }\
    } while(0)
#else
#define net_log_error(i, e) \
    do {\
        size_t size = 1024;\
        char *tmp, *es = malloc(size + 1);\
        if (es != NULL) {\
            while (strerror_r(e, es, size) == -1 && errno == ERANGE) {\
                size *= 2;\
                tmp = realloc(es, size + 1);\
                if (tmp == NULL) {\
                    am_free(es);\
                    es = NULL;\
                    break;\
                }\
                es = tmp;\
            }\
            AM_LOG_ERROR(i, "net_error(%s:%d): %s (%d)", __FILE__, __LINE__, es, e);\
            am_free(es);\
        }\
    } while(0)
#endif

void net_init_ssl();
void net_shutdown_ssl();
void net_connect_ssl(am_net_t *n);
void net_close_ssl(am_net_t *n);
int net_read_ssl(am_net_t *n, const char *buf, int sz);
void net_write_ssl(am_net_t *n);
void net_close_ssl_notify(am_net_t *n);
#ifdef _WIN32
void sync_connect_win(am_net_t *net);
int wnet_write(am_net_t *net, const char *buf, int len);
int wnet_read(am_net_t *net);
void wnet_close_ssl(am_net_t *net);
#endif

void am_net_init() {
#ifdef _WIN32
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    char *env = getenv("AM_SSL_SCHANNEL");
    if (ISVALID(env) && (!strcmp(env, "0") || !strcasecmp(env, "off") || !strcasecmp(env, "false"))) {
        openssl_init = AM_TRUE;
    }
#endif
    if (openssl_init) {
        net_init_ssl();
    }
}

void am_net_shutdown() {
#ifdef _WIN32
    WSACleanup();
#endif
    if (openssl_init) {
        net_shutdown_ssl();
    }
}

static int net_error() {
    int e = 0;
#ifdef _WIN32
    e = WSAGetLastError();
#else
    e = errno;
#endif
    return e;
}

static int net_in_progress(int e) {
#ifdef _WIN32
    return (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
#else
    return (e == EWOULDBLOCK || e == EINPROGRESS || e == EAGAIN);
#endif
}

static int net_close_socket(
#ifdef _WIN32
        SOCKET
#else
        int
#endif
        s) {
    if (s != INVALID_SOCKET)
#ifdef _WIN32
        shutdown(s, SD_BOTH);
    return closesocket(s);
#else
        shutdown(s, SHUT_RDWR);
    return close(s);
#endif
}

static int set_nonblocking(am_net_t *n, int cmd) {
#ifdef _WIN32
    u_long nonblock = cmd == 1 ? 1 : 0;
    if (ioctlsocket(n->sock, FIONBIO, &nonblock) == SOCKET_ERROR) {
        return -1;
    }
#else
    int ofdflags, fdflags;
    if ((fdflags = ofdflags = fcntl(n->sock, F_GETFL, 0)) == -1) {
        return -1;
    }
    if (cmd == 1) {
        fdflags |= O_NONBLOCK;
    } else {
        fdflags &= ~O_NONBLOCK;
    }
    if (fdflags != ofdflags) {
        if (fcntl(n->sock, F_SETFL, fdflags) == -1) {
            return -1;
        }
    }
#endif
    return 0;
}

#ifdef _WIN32
#define POLLFD WSAPOLLFD
#else
#define POLLFD struct pollfd
#endif

/* Limit each response header block, trailer block, and chunk size line. */
#define AM_HTTP_MAX_METADATA_SIZE (80 * 1024)

static void set_http_parse_phase(am_net_t *n, am_http_parse_phase_t phase) {
    n->http_parse_phase = phase;
    n->http_metadata_size = 0;
}

static int on_body_cb(llhttp_t *parser, const char *at, size_t length) {
    am_net_t *n = (am_net_t *) parser->data;
    if (n->on_data) n->on_data(n->data, at, length, 0);
    return 0;
}

static int on_header_field_cb(llhttp_t *parser, const char *at, size_t length) {
    am_net_t *n = (am_net_t *) parser->data;
    void *p;
    if (n->header_state == HEADER_ERROR) return 0;
    if (n->header_state != HEADER_FIELD) {
        n->num_headers++;
        p = realloc(n->header_fields, n->num_headers * sizeof (char *));
        if (p != NULL) {
            n->header_fields = p;
            n->header_fields[n->num_headers - 1] = strndup(at, length);
        } else {
            n->header_state = HEADER_ERROR;
            n->num_headers--;
        }
    } else {
        p = realloc(n->header_fields[n->num_headers - 1],
                strlen(n->header_fields[n->num_headers - 1]) + length + 1);
        if (p != NULL) {
            n->header_fields[n->num_headers - 1] = p;
            strncat(n->header_fields[n->num_headers - 1], at, length);
        } else {
            n->header_state = HEADER_ERROR;
        }
    }
    n->header_state = HEADER_FIELD;
    return 0;
}

static int on_header_value_cb(llhttp_t *parser, const char *at, size_t length) {
    am_net_t *n = (am_net_t *) parser->data;
    void *p;
    if (n->header_state == HEADER_ERROR) return 0;
    if (n->header_state != HEADER_VALUE) {
        n->num_header_values++;
        p = realloc(n->header_values, n->num_headers * sizeof (char *));
        if (p != NULL) {
            n->header_values = p;
            n->header_values[n->num_headers - 1] = strndup(at, length);
        } else {
            n->header_state = HEADER_ERROR;
            n->num_header_values--;
        }
    } else {
        p = realloc(n->header_values[n->num_headers - 1],
                strlen(n->header_values[n->num_headers - 1]) + length + 1);
        if (p != NULL) {
            n->header_values[n->num_headers - 1] = p;
            strncat(n->header_values[n->num_headers - 1], at, length);
        } else {
            n->header_state = HEADER_ERROR;
        }
    }
    n->header_state = HEADER_VALUE;
    return 0;
}

static void clear_response_headers(am_net_t *n) {
    int i;
    for (i = 0; i < n->num_headers; i++) {
        free(n->header_fields[i]);
    }
    for (i = 0; i < n->num_header_values; i++) {
        free(n->header_values[i]);
    }
    AM_FREE(n->header_fields, n->header_values);
    n->header_fields = NULL;
    n->header_values = NULL;
    n->num_headers = n->num_header_values = 0;
    n->header_state = HEADER_NONE;
}

static int on_headers_complete_cb(llhttp_t *parser) {
    am_net_t *n = (am_net_t *) parser->data;
    n->http_status = llhttp_get_status_code(parser);
    if (n->num_headers != n->num_header_values || n->header_state == HEADER_ERROR) {
        AM_LOG_WARNING(n->instance_id,
                "on_headers_complete_cb(): response header fields and their values do not match (%d/%d)",
                n->num_headers, n->num_header_values);
        clear_response_headers(n);
    }
    n->header_state = HEADER_NONE;
    set_http_parse_phase(n, (parser->flags & F_CHUNKED) ? AM_HTTP_CHUNK_HEADER : AM_HTTP_BODY);
    if (n->proxy == AM_PROXY_CONNECTING && n->http_status == 200) {
        n->proxy = AM_PROXY_CONNECTED;
        return 2; /* CONNECT ends at the response headers. */
    }
    return n->req_method == AM_REQUEST_HEAD ? 1 : 0;
}

static int on_chunk_header_cb(llhttp_t *parser) {
    am_net_t *n = (am_net_t *) parser->data;
    set_http_parse_phase(n, parser->content_length == 0 ? AM_HTTP_TRAILERS : AM_HTTP_BODY);
    return HPE_OK;
}

static int on_chunk_complete_cb(llhttp_t *parser) {
    am_net_t *n = (am_net_t *) parser->data;
    if (n->http_parse_phase == AM_HTTP_TRAILERS) {
        return HPE_OK;
    }
    set_http_parse_phase(n, AM_HTTP_CHUNK_HEADER);
    return HPE_PAUSED;
}

static int on_message_complete_cb(llhttp_t *parser) {
    am_net_t *n = (am_net_t *) parser->data;
    const int status = llhttp_get_status_code(parser);
    if (n->on_complete && (status >= 200 || status == 101)) {
        n->on_complete(n->data, 0);
    }
    set_http_parse_phase(n, AM_HTTP_HEADERS);
    /* Let llhttp report the upgrade pause itself. */
    return llhttp_get_upgrade(parser) || status == 101 ? HPE_OK : HPE_PAUSED;
}

static const llhttp_settings_t http_settings = {
    .on_header_field = on_header_field_cb,
    .on_header_value = on_header_value_cb,
    .on_headers_complete = on_headers_complete_cb,
    .on_body = on_body_cb,
    .on_chunk_header = on_chunk_header_cb,
    .on_chunk_complete = on_chunk_complete_cb,
    .on_message_complete = on_message_complete_cb,
};

int am_net_parse_http(am_net_t *n, const char *data, size_t length) {
    llhttp_errno_t result;
    if (length == 0) {
        result = llhttp_finish(n->hp);
        return (result == HPE_OK || result == HPE_PAUSED) ? AM_SUCCESS : AM_EPROTO;
    }

    do {
        size_t count = length;
        if (count != 0 && n->http_parse_phase != AM_HTTP_BODY) {
            const size_t remaining = AM_HTTP_MAX_METADATA_SIZE - n->http_metadata_size;
            if (remaining == 0) {
                return AM_EPROTO;
            }
            if (count > remaining) {
                count = remaining;
            }
            /* A metadata line can end the block or start a chunk body. */
            const char *end = memchr(data, '\n', count);
            if (end != NULL) {
                count = (size_t) (end - data) + 1;
            }
            n->http_metadata_size += count;
        }

        result = llhttp_execute(n->hp, data, count);
        if (result == HPE_PAUSED) {
            count = (size_t) (llhttp_get_error_pos(n->hp) - data);
            llhttp_resume(n->hp);
        } else if (result == HPE_PAUSED_UPGRADE &&
                (n->proxy == AM_PROXY_CONNECTED || n->http_status == 101)) {
            return AM_SUCCESS;
        } else if (result != HPE_OK) {
            return AM_EPROTO;
        }
        data += count;
        length -= count;
    } while (length != 0 || result == HPE_PAUSED);
    return AM_SUCCESS;
}

void am_net_options_create(am_config_t *conf, am_net_options_t *options, void (*log)(const char *, ...)) {
    int i;
    if (conf == NULL || options == NULL) return;

    options->local = conf->local;
    options->lb_enable = conf->lb_enable;
    options->net_timeout = conf->net_timeout;
#ifdef _WIN32
    options->deadline_ms = 0;
#endif
    options->cert_trust = conf->cert_trust;
    options->keepalive = !conf->keepalive_disable;
    options->cert_key_pass_sz = conf->cert_key_pass_sz;
    options->server_id = NULL; /* server_id is set on request */
    options->notif_url = ISVALID(conf->notif_url) ? strdup(conf->notif_url) : NULL;
    options->ciphers = ISVALID(conf->ciphers) ? strdup(conf->ciphers) : NULL;
    options->cert_ca_file = ISVALID(conf->cert_ca_file) ? strdup(conf->cert_ca_file) : NULL;
    options->cert_file = ISVALID(conf->cert_file) ? strdup(conf->cert_file) : NULL;
    options->cert_key_file = ISVALID(conf->cert_key_file) ? strdup(conf->cert_key_file) : NULL;
    options->cert_key_pass = ISVALID(conf->cert_key_pass) ? strndup(conf->cert_key_pass, conf->cert_key_pass_sz) : NULL;
    options->tls_opts = ISVALID(conf->tls_opts) ? strdup(conf->tls_opts) : NULL;
    options->log = log;
    options->hostmap = NULL;
    options->hostmap_sz = 0;
    options->notif_enable = conf->notif_enable;
    options->secure_channel_disable = conf->secure_channel_disable;
    options->proxy_port = conf->proxy_port;
    options->proxy_host = ISVALID(conf->proxy_host) ? strdup(conf->proxy_host) : NULL;
    options->proxy_user = ISVALID(conf->proxy_user) ? strdup(conf->proxy_user) : NULL;
    options->proxy_password = ISVALID(conf->proxy_password) ? strndup(conf->proxy_password, conf->proxy_password_sz) : NULL;
    options->proxy_password_sz = conf->proxy_password_sz;

    if (conf->hostmap_sz > 0 && conf->hostmap != NULL) {
        options->hostmap = malloc(conf->hostmap_sz * sizeof (char *));
        if (options->hostmap != NULL) {
            for (i = 0; i < conf->hostmap_sz; i++) {
                options->hostmap[i] = strdup(conf->hostmap[i]);
            }
            options->hostmap_sz = conf->hostmap_sz;
        }
    }
}

void am_net_options_delete(am_net_options_t *options) {
    int i;
    if (options == NULL) return;

    AM_FREE(options->ciphers, options->cert_ca_file, options->server_id, options->notif_url,
            options->cert_file, options->cert_key_file, options->tls_opts, options->proxy_host,
            options->proxy_user);
    if (options->cert_key_pass != NULL) {
        am_secure_zero_memory(options->cert_key_pass, options->cert_key_pass_sz);
        free(options->cert_key_pass);
    }
    if (options->proxy_password != NULL) {
        am_secure_zero_memory(options->proxy_password, options->proxy_password_sz);
        free(options->proxy_password);
    }
    options->notif_url = NULL;
    options->ciphers = NULL;
    options->server_id = NULL;
    options->cert_ca_file = NULL;
    options->cert_file = NULL;
    options->cert_key_file = NULL;
    options->tls_opts = NULL;
    options->cert_key_pass = NULL;
    options->cert_key_pass_sz = 0;
    options->log = NULL;
    options->proxy_host = NULL;
    options->proxy_user = NULL;
    options->proxy_password = NULL;
    options->proxy_password_sz = 0;

    if (options->hostmap != NULL) {
        for (i = 0; i < options->hostmap_sz; i++) {
            am_free(options->hostmap[i]);
        }
        free(options->hostmap);
        options->hostmap = NULL;
    }
    options->hostmap_sz = 0;
}


/**
 * Synchronous comms - where one thread creates a connection then
 * iteratively writes to server and reads HTTP response, then closes the connection.
 */

/**
 * poll with a timeout for server response, where the timeout includes includes system interrupts (EINTR) errors
 */
static int poll_with_interrupt(POLLFD fds[], int nfds, int msec) {
    uint64_t start_usec, end_usec;
    int ev;

    am_bool_t intr;
    do {
        intr = AM_FALSE;
        am_timer(&start_usec);
        ev = sockpoll(fds, nfds, msec);
        if (ev < 0 && net_error() == EINTR) {
            am_timer(&end_usec);
            msec -= (end_usec - start_usec) / 1000;
            if (msec < 0) {
                msec = 0;
            }
            intr = AM_TRUE;
        }
    } while (intr);
    return ev;
}

#ifdef _WIN32
/* Clamp each wait to the time remaining in the whole IIS probe. */
int am_net_wait_ms(const am_net_t *n, int timeout_ms) {
    if (n->options == NULL || n->options->deadline_ms == 0) return timeout_ms;

    uint64_t now = GetTickCount64();
    if (now >= n->options->deadline_ms) return 0;
    uint64_t remaining = n->options->deadline_ms - now;
    return timeout_ms >= 0 && (uint64_t) timeout_ms <= remaining ?
            timeout_ms : (int) MIN(remaining, INT_MAX);
}

static int resolve_before_deadline(am_net_t *n, const char *host, const char *port,
        const struct addrinfo *hints, ADDRINFOEXW **addresses) {
    typedef INT (WSAAPI *resolve_result_fn)(LPOVERLAPPED);
    typedef INT (WSAAPI *cancel_resolve_fn)(LPHANDLE);
    HMODULE winsock = GetModuleHandleW(L"ws2_32.dll");
    if (winsock == NULL) return WSAEOPNOTSUPP;
    resolve_result_fn resolve_result = (resolve_result_fn) GetProcAddress(winsock, "GetAddrInfoExOverlappedResult");
    cancel_resolve_fn cancel_resolve = (cancel_resolve_fn) GetProcAddress(winsock, "GetAddrInfoExCancel");
    if (resolve_result == NULL || cancel_resolve == NULL) return WSAEOPNOTSUPP;

    WCHAR wide_host[AM_HOST_SIZE + 1], wide_port[7];
    ADDRINFOEXW extended = {0};

    if (!MultiByteToWideChar(CP_ACP, 0, host, -1, wide_host, sizeof(wide_host) / sizeof(*wide_host)) ||
            !MultiByteToWideChar(CP_ACP, 0, port, -1, wide_port, sizeof(wide_port) / sizeof(*wide_port))) {
        return WSAHOST_NOT_FOUND;
    }
    /* The decimal port needs no service flags. GetAddrInfoExW lacks AI_NUMERICSERV support. */
    extended.ai_family = hints->ai_family;
    extended.ai_socktype = hints->ai_socktype;
    extended.ai_protocol = hints->ai_protocol;

    if (am_net_wait_ms(n, -1) == 0) return WSAETIMEDOUT;

    OVERLAPPED operation = {0};
    HANDLE query = NULL;
    operation.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (operation.hEvent == NULL) return WSA_NOT_ENOUGH_MEMORY;

    int status = GetAddrInfoExW(wide_host, wide_port, NS_ALL, NULL,
            &extended, addresses, NULL, &operation, NULL, &query);
    if (status == WSA_IO_PENDING) {
        DWORD wait = WaitForSingleObject(operation.hEvent, am_net_wait_ms(n, -1));
        if (wait == WAIT_OBJECT_0) {
            status = resolve_result(&operation);
        } else {
            cancel_resolve(&query);
            /* Completion releases Winsock's references to the caller's buffers.
             * A provider can continue resolving privately after cancellation. */
            WaitForSingleObject(operation.hEvent, INFINITE);
            status = wait == WAIT_TIMEOUT ? WSAETIMEDOUT : WSAEFAULT;
        }
    }
    CloseHandle(operation.hEvent);
    return status;
}
#else
#define am_net_wait_ms(n, timeout_ms) (timeout_ms)
#endif

/* Return true when this address ends the search, with the result in n->error. */
static am_bool_t connect_address(am_net_t *n, int family, int socktype, int protocol,
        const struct sockaddr *address, SOCKLEN_T address_len, int timeout_ms) {
    static const char *thisfunc = "sync_connect():";
    const char *ip_version = family == AF_INET ? "IPv4" : "IPv6";
    int err, on = 1;
    am_bool_t stop = AM_FALSE;

    if (am_net_wait_ms(n, -1) == 0) {
        n->error = AM_ETIMEDOUT;
        return AM_TRUE;
    }
    if (family != AF_INET && family != AF_INET6 &&
            socktype != SOCK_STREAM && protocol != IPPROTO_TCP) return AM_FALSE;

    n->sock = socket(family, socktype, protocol);
    if (n->sock == INVALID_SOCKET) {
        AM_LOG_ERROR(n->instance_id, "%s cannot create socket while connecting to %s:%d",
                thisfunc, n->uv.host, n->uv.port);
        net_log_error(n->instance_id, net_error());
        return AM_FALSE;
    }
    if (setsockopt(n->sock, IPPROTO_TCP, TCP_NODELAY, (void *) &on, sizeof (on)) < 0) {
        net_log_error(n->instance_id, net_error());
    }
    if (setsockopt(n->sock, SOL_SOCKET, SO_REUSEADDR, (void *) &on, sizeof (on)) < 0) {
        net_log_error(n->instance_id, net_error());
    }
#ifdef SO_NOSIGPIPE
    if (setsockopt(n->sock, SOL_SOCKET, SO_NOSIGPIPE, (void *) &on, sizeof (on)) < 0) {
        net_log_error(n->instance_id, net_error());
    }
#endif
    if (set_nonblocking(n, 1) != 0) {
        n->error = AM_EPERM;
        goto close_socket;
    }

    err = connect(n->sock, address, address_len);
    if (err == INVALID_SOCKET && net_in_progress(net_error())) {
        POLLFD fd = {0};
        fd.fd = n->sock;
        fd.events = connect_ev;

        int polled = sockpoll(&fd, 1, am_net_wait_ms(n, timeout_ms));
        if (polled > 0 && (fd.revents & connected_ev)) {
            int socket_error = 0;
            SOCKLEN_T size = sizeof (socket_error);
            err = getsockopt(n->sock, SOL_SOCKET, SO_ERROR, (char *) &socket_error, &size);
            if (err != 0 || socket_error != 0) {
                net_log_error(n->instance_id, socket_error);
                n->error = AM_ECONNREFUSED;
                goto close_socket;
            }
        } else {
            if (polled == 0) {
                AM_LOG_WARNING(n->instance_id, "%s timeout connecting to %s:%d (%s)",
                        thisfunc, n->uv.host, n->uv.port, ip_version);
            }
            n->error = AM_ETIMEDOUT;
            stop = TO_BOOL(polled != 0);
            goto close_socket;
        }
    }

    if (err == 0) {
        AM_LOG_DEBUG(n->instance_id, "%s connected to %s:%d (%s)",
                thisfunc, n->uv.host, n->uv.port, ip_version);
        n->error = AM_SUCCESS;
        if (!n->uv.ssl) return AM_TRUE;
#ifdef _WIN32
        if (n->options != NULL && !n->options->secure_channel_disable) return AM_TRUE;
#endif
        net_connect_ssl(n);
        if (n->ssl.error == AM_SUCCESS) return AM_TRUE;

        AM_LOG_ERROR(n->instance_id, "%s SSL/TLS connection to %s:%d (%s) failed (%s)",
                thisfunc, n->uv.host, n->uv.port, ip_version, am_strerror(n->ssl.error));
        n->error = n->ssl.error;
        stop = AM_TRUE;
    }

close_socket:
    net_close_socket(n->sock);
    n->sock = INVALID_SOCKET;
    return stop;
}

static void sync_connect(am_net_t *n) {
    static const char *thisfunc = "sync_connect():";
    struct in6_addr serveraddr;
    struct addrinfo hints;
    int i, err;
    char port[7];
    am_timer_t tmr;
    int timeout = AM_NET_CONNECT_TIMEOUT;
    char *ip_address = n->uv.host;

    if (n->options != NULL) {
        /* if no timeout is set, use default AM_NET_CONNECT_TIMEOUT value */
        timeout = n->options->net_timeout > 0 ? n->options->net_timeout : AM_NET_CONNECT_TIMEOUT;

        /* try to use com.forgerock.agents.config.hostmap property values to
         * shortcut any host name resolution.
         */
        for (i = 0; i < n->options->hostmap_sz; i++) {
            char *sep = strchr(n->options->hostmap[i], '|');
            if (sep != NULL &&
                    strncasecmp(n->options->hostmap[i], n->uv.host, sep - n->options->hostmap[i]) == 0) {
                ip_address = sep++;
                AM_LOG_DEBUG(n->instance_id, "%s found host '%s' (%s) entry in "AM_AGENTS_CONFIG_HOST_MAP,
                        thisfunc, n->uv.host, ip_address);
                break;
            }
        }
    }

    /* set up hints for getaddrinfo to ease address resolution in case 
     * we are running with IP address 
     */
    memset(&hints, 0, sizeof (struct addrinfo));
    hints.ai_flags = AI_NUMERICSERV;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    err = INETPTON(AF_INET, ip_address, &serveraddr);
    if (err == 1) {
        hints.ai_family = AF_INET;
        hints.ai_flags |= AI_NUMERICHOST;
    } else {
        err = INETPTON(AF_INET6, ip_address, &serveraddr);
        if (err == 1) {
            hints.ai_family = AF_INET6;
            hints.ai_flags |= AI_NUMERICHOST;
        }
    }

    snprintf(port, sizeof (port), "%d", n->uv.port);

    am_timer_start(&tmr);
#ifdef _WIN32
    ADDRINFOEXW *addresses = NULL;
    if (n->options != NULL && n->options->deadline_ms != 0 && !(hints.ai_flags & AI_NUMERICHOST)) {
        err = resolve_before_deadline(n, ip_address, port, &hints, &addresses);
        /* Server 2008 R2 has no cancellable Winsock resolver. */
        if (err == WSAEOPNOTSUPP) err = getaddrinfo(ip_address, port, &hints, &n->ra);
    } else
#endif
    {
        err = getaddrinfo(ip_address, port, &hints, &n->ra);
    }
    am_timer_stop(&tmr);
    am_timer_report(n->instance_id, &tmr, "getaddrinfo");

    if (am_net_wait_ms(n, -1) == 0) {
        n->error = AM_ETIMEDOUT;
    } else if (err != 0) {
#ifdef _WIN32
        n->error = err == WSAETIMEDOUT ? AM_ETIMEDOUT : AM_EHOSTUNREACH;
#else
        n->error = AM_EHOSTUNREACH;
#endif
    } else {
        const int timeout_ms = timeout > 0 ? timeout * 1000 : -1;
#ifdef _WIN32
        for (const ADDRINFOEXW *rp = addresses; rp != NULL; rp = rp->ai_next) {
            if (connect_address(n, rp->ai_family, rp->ai_socktype, rp->ai_protocol,
                    rp->ai_addr, (SOCKLEN_T) rp->ai_addrlen, timeout_ms)) break;
        }
#endif
        for (const struct addrinfo *rp = n->ra; rp != NULL; rp = rp->ai_next) {
            if (connect_address(n, rp->ai_family, rp->ai_socktype, rp->ai_protocol,
                    rp->ai_addr, (SOCKLEN_T) rp->ai_addrlen, timeout_ms)) break;
        }
    }
#ifdef _WIN32
    if (addresses != NULL) FreeAddrInfoExW(addresses);
#endif
}

/**
 * initialise http parser and connect to server
 */
int am_net_sync_connect(am_net_t *n) {
    static const char *thisfunc = "am_net_sync_connect():";

    if (n == NULL) {
        /* fatal - must not happen */
        return AM_EINVAL;
    }

    n->error = AM_ENOTSTARTED;
    n->sock = INVALID_SOCKET;
    n->ssl.request_data = NULL;
    n->ssl.ssl_handle = NULL;
    n->ssl.ssl_context = NULL;
    n->ssl.on = AM_FALSE;

    if (n->url == NULL) {
        return AM_EINVAL;
    }

    if (parse_url(n->url, &n->uv) != 0) {
        AM_LOG_ERROR(n->instance_id,
                "%s failed to parse url %s", thisfunc, LOGEMPTY(n->url));
        return n->uv.error;
    }

    n->hp = malloc(sizeof (llhttp_t));
    if (n->hp == NULL) {
        AM_LOG_ERROR(n->instance_id, "%s memory allocation error", thisfunc);
        return AM_ENOMEM;
    }

    llhttp_init(n->hp, HTTP_RESPONSE, &http_settings);
    n->hp->data = n;
    set_http_parse_phase(n, AM_HTTP_HEADERS);

    sync_connect(n);
#ifdef _WIN32
    if (n->error == AM_SUCCESS && n->uv.ssl && n->options != NULL && !n->options->secure_channel_disable) {
        sync_connect_win(n);
    }
    if (am_net_wait_ms(n, -1) == 0) n->error = AM_ETIMEDOUT;
#endif
    return n->error;
}

/**
 * write data to remote server
 */
static int am_net_write_internal(am_net_t *n, const char *data, size_t data_sz) {
    int status = 0, sent = 0, flags = 0;
    int er = 0, error = 0;
    SOCKLEN_T errlen = sizeof (error);
    size_t len = data_sz;
    const char *buf = data;
    if (n->error != 0) {
        return n->error;
    }
    if (n->ssl.on) {
        n->ssl.request_data_sz = 0;
        am_free(n->ssl.request_data);
        n->ssl.request_data = malloc(data_sz);
        if (n->ssl.request_data == NULL) {
            return AM_ENOMEM;
        }
        memcpy(n->ssl.request_data, data, data_sz);
        n->ssl.request_data_sz = data_sz;
        net_write_ssl(n);
    } else {
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        er = getsockopt(n->sock, SOL_SOCKET, SO_ERROR, (void *) &error, &errlen);
        while (sent < (int) len) {
            if (am_net_wait_ms(n, -1) == 0) return AM_ETIMEDOUT;
            int rv = send(n->sock, buf + sent, (int) len - sent, flags);
            if (rv < 0) {
                if (net_in_progress(net_error())) {
                    POLLFD fds[1];
                    memset(fds, 0, sizeof (fds));
                    fds[0].fd = n->sock;
                    fds[0].events = connect_ev;
                    fds[0].revents = 0;
                    int polled = sockpoll(fds, 1, am_net_wait_ms(n, -1));
                    if (polled == 0) return AM_ETIMEDOUT;
                    if (polled < 0) break;
                    continue;
                }
                break;
            }
            if (rv == 0) {
                break;
            }
            sent += rv;
        }
    }
    return status;
}

static int get_req_method(const char *data, size_t data_sz) {
    int ret = AM_REQUEST_UNKNOWN;
    char *method, *sep;

    sep = memchr(data, ' ', data_sz);
    if (sep == NULL) return ret;

    method = strndup(data, sep - data);
    if (method == NULL) return ret;
    
    ret = am_method_str_to_num(method);
    free(method);
    return ret;
}

int am_net_write(am_net_t *n, const char *data, size_t data_sz) {
    if (n == NULL || data == NULL || data_sz == 0) return AM_EINVAL;
    if (am_net_wait_ms(n, -1) == 0) return AM_ETIMEDOUT;
    n->req_method = get_req_method(data, data_sz);
#ifdef _WIN32
    int status;
    if (n->uv.ssl && n->options != NULL && !n->options->secure_channel_disable) {
        if (n->error != 0) return n->error;
        status = wnet_write(n, data, (int) data_sz);
        if (status > 0) status = AM_SUCCESS;
    } else {
        status = am_net_write_internal(n, data, data_sz);
    }
    return am_net_wait_ms(n, -1) == 0 ? AM_ETIMEDOUT : status;
#else
    return am_net_write_internal(n, data, data_sz);
#endif
}

/* Read until the HTTP response is complete or the transport fails. */
static int am_net_sync_recv_internal(am_net_t *n, int timeout_secs) {
    int status;
    int poll_msec = timeout_secs * 1000;
    POLLFD fd;
    char *buffer = malloc(RECV_BUFFER_SZ);
    if (buffer == NULL) {
        return AM_ENOMEM;
    }

    fd.fd = n->sock;
    fd.events = read_ev;
    for (;;) {
        int ev, got;
        fd.revents = 0;
        int wait_ms = am_net_wait_ms(n, poll_msec);
        ev = wait_ms == 0 && am_net_wait_ms(n, -1) == 0 ?
                0 : poll_with_interrupt(&fd, 1, wait_ms);
        if (ev == 0) {
            AM_LOG_WARNING(n->instance_id,
                    "am_net_sync_recv(): timeout waiting for a response from a server");
            status = AM_ETIMEDOUT;
            break;
        }
        if (ev < 0) {
            net_log_error(n->instance_id, net_error());
            status = AM_EFAULT;
            break;
        }
        if (!(fd.revents & read_avail_ev)) {
            if (fd.revents & (POLLNVAL | POLLERR)) {
                status = AM_EFAULT;
                break;
            }
            continue;
        }

        got = recv(n->sock, buffer, RECV_BUFFER_SZ, 0);
        if (got < 0) {
            int error = net_error();
            if (net_in_progress(error)) continue;
            net_log_error(n->instance_id, error);
            status = AM_EFAULT;
            break;
        }
        if (n->ssl.on) {
            status = net_read_ssl(n, buffer, got);
        } else {
            status = am_net_parse_http(n, buffer, got);
            if (status == AM_SUCCESS && got == 0) status = AM_EOF;
        }

        if (status != AM_EPROTO && n->is_complete(n->data)) {
            status = AM_SUCCESS;
            break;
        }
        if (status != AM_SUCCESS && status != AM_EAGAIN) break;
    }
    free(buffer);
    return status;
}

int am_net_sync_recv(am_net_t *n, int timeout_secs) {
    int status;
    if (n == NULL) return AM_EINVAL;

    n->http_status = 0;
    n->reset_complete(n->data);
#ifdef _WIN32
    if (n->uv.ssl && n->options != NULL && !n->options->secure_channel_disable) {
        status = wnet_read(n);
    } else
#endif
    {
        status = am_net_sync_recv_internal(n, timeout_secs);
    }
    if (am_net_wait_ms(n, -1) == 0) status = AM_ETIMEDOUT;
    n->error = status;
    if (status != AM_SUCCESS && n->on_close) n->on_close(n->data, status);
    return status;
}

/**
 * close connection and clear resources
 */
int am_net_close(am_net_t *n) {
    if (n == NULL) {
        return AM_EINVAL;
    }

    /* close ssl/socket */
#ifdef _WIN32
    if (n->uv.ssl && n->options != NULL && !n->options->secure_channel_disable) {
        wnet_close_ssl(n);
        am_free(n->ssl.ssl_handle);
        n->ssl.ssl_handle = NULL;
    }
#endif
    net_close_ssl(n);
    net_close_socket(n->sock);
    n->sock = INVALID_SOCKET;

    if (n->ra != NULL) {
        freeaddrinfo(n->ra);
    }
    n->ra = NULL;

    AM_FREE(n->req_headers);
    n->req_headers = NULL;

    AM_FREE(n->hp);
    n->hp = NULL;

    clear_response_headers(n);
    return AM_SUCCESS;
}
