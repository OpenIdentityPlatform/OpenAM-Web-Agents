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

#include "platform.h"
#include "am.h"
#include "utility.h"
#include "net_client.h"

#ifdef _WIN32
#define AM_SSL_LIB "ssleay32"
#define AM_CRYPTO_LIB "libeay32"
#else
#define AM_SSL_LIB "libssl"
#define AM_CRYPTO_LIB "libcrypto"
#endif

#ifdef _WIN32
#ifndef LOAD_LIBRARY_SEARCH_USER_DIRS
#define LOAD_LIBRARY_SEARCH_USER_DIRS 0x00000400
#endif
typedef DLL_DIRECTORY_COOKIE(WINAPI *ADD_DLL_PROC)(PCWSTR);
typedef BOOL(WINAPI *REMOVE_DLL_PROC)(DLL_DIRECTORY_COOKIE);
static DLL_DIRECTORY_COOKIE dll_directory_cookie = 0;
static INIT_ONCE ssl_lib_initialized = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION *ssl_mutexes = NULL;
#else
static pthread_once_t ssl_lib_initialized = PTHREAD_ONCE_INIT;
static pthread_mutex_t *ssl_mutexes = NULL;
#endif
static void *crypto_lib = NULL;
static void *ssl_lib = NULL;
static enum {
    OPENSSL_LEGACY, OPENSSL_1_1, OPENSSL_3_4
} openssl_abi;

struct ssl_func {
    const char *name;
    void (*ptr)(void);
    am_bool_t legacy_only;
    const char *openssl_3_4_name;
};

static struct ssl_func ssl_sw[] = {
    {"SSL_library_init", NULL, AM_TRUE},
    {"SSL_CTX_new", NULL},
    {"SSLv23_client_method", NULL, AM_TRUE},
    {"SSL_CTX_ctrl", NULL},
    {"SSL_CTX_set_cipher_list", NULL},
    {"SSL_CTX_load_verify_locations", NULL},
    {"SSL_CTX_use_certificate_file", NULL},
    {"SSL_CTX_set_default_passwd_cb_userdata", NULL},
    {"SSL_CTX_set_default_passwd_cb", NULL},
    {"SSL_CTX_use_PrivateKey_file", NULL},
    {"SSL_CTX_check_private_key", NULL},
    {"SSL_CTX_set_verify", NULL},
    {"SSL_new", NULL},
    {"SSL_CTX_set_info_callback", NULL},
    {"SSL_CTX_set_msg_callback", NULL},
    {"SSL_set_connect_state", NULL},
    {"SSL_do_handshake", NULL},
    {"SSL_get_error", NULL},
    {"SSL_read", NULL},
    {"SSL_write", NULL},
    {"SSL_connect", NULL},
    {"SSL_shutdown", NULL},
    {"SSL_CTX_free", NULL},
    {"SSL_free", NULL},
    {"SSL_get_peer_certificate", NULL, AM_FALSE, "SSL_get1_peer_certificate"},
    {"SSL_alert_type_string", NULL},
    {"SSL_alert_desc_string", NULL},
    {"SSL_alert_desc_string_long", NULL},
    {"SSL_set_bio", NULL},
    {"SSL_get_verify_result", NULL},
    {"SSL_state_string", NULL},
    {"SSL_state_string_long", NULL},
    {"SSL_state", NULL, AM_TRUE},
    {"SSL_load_error_strings", NULL, AM_TRUE},
    {"SSL_CTX_set_verify_depth", NULL},
#ifndef _WIN32
    {"BIO_s_mem", NULL},
    {"BIO_new", NULL},
    {"BIO_write", NULL},
    {"BIO_read", NULL},
    {"BIO_ctrl", NULL},
#endif
    {NULL, NULL}
};

static struct ssl_func ssl_modern_sw[] = {
    {"OPENSSL_init_ssl", NULL},
    {"TLS_client_method", NULL},
    {"SSL_is_init_finished", NULL},
    {"SSL_CTX_set_options", NULL},
    {NULL, NULL}
};

static struct ssl_func crypto_sw[] = {
    {"CRYPTO_num_locks", NULL, AM_TRUE},
    {"CRYPTO_set_locking_callback", NULL, AM_TRUE},
    {"CRYPTO_set_id_callback", NULL, AM_TRUE},
    {"CRYPTO_set_mem_functions", NULL, AM_TRUE},
    {"OPENSSL_add_all_algorithms_noconf", NULL, AM_TRUE},
    {"X509_get_subject_name", NULL},
    {"X509_get_issuer_name", NULL},
    {"X509_NAME_oneline", NULL},
    {"X509_free", NULL},
    {"ERR_get_error", NULL},
    {"ERR_error_string", NULL},
#ifdef _WIN32
    {"BIO_s_mem", NULL},
    {"BIO_new", NULL},
    {"BIO_write", NULL},
    {"BIO_read", NULL},
    {"BIO_ctrl", NULL},
#endif
    {NULL, NULL}
};

#define SSL_ERROR_NONE 0
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define SSL_ERROR_ZERO_RETURN 6
#define SSL_OP_NO_SSLv2 0x01000000L
#define SSL_OP_NO_SSLv3 0x02000000L
#define SSL_OP_NO_TLSv1 0x04000000L
#define SSL_OP_NO_TLSv1_2 0x08000000L
#define SSL_OP_NO_TLSv1_1 0x10000000L
#define SSL_OP_NO_TLSv1_3 0x20000000L
#define SSL_FILETYPE_PEM 1
#define SSL_VERIFY_NONE 0
#define SSL_VERIFY_PEER 0x01
#define SSL_CB_LOOP 0x01
#define SSL_CB_EXIT 0x02
#define SSL_CB_READ 0x04
#define SSL_CB_WRITE 0x08
#define SSL_CB_ALERT 0x4000
#define SSL_CB_HANDSHAKE_DONE 0x20
#define SSL_CTRL_OPTIONS 32
#define SSL_CTRL_SET_MSG_CALLBACK_ARG 16
#define SSL_ST_OK 0x03
#define SSL_MODE_AUTO_RETRY 0x4
#define SSL_CTRL_MODE 33
#define SSL_MODE_ENABLE_PARTIAL_WRITE 0x1
#define SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER 0x2
#define BIO_C_SET_BUF_MEM_EOF_RETURN 130
#define BIO_CTRL_PENDING 10
#define SSL_SESS_CACHE_OFF 0x0000
#define SSL_CTRL_SET_SESS_CACHE_MODE 44

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct x509_store_ctx_st X509_STORE_CTX;
typedef struct x509_st X509;
#ifdef _WIN32
#undef X509_NAME
#endif
typedef struct X509_name_st X509_NAME;
typedef struct bio_st BIO;
typedef struct bio_method_st BIO_METHOD;

#define SSL_library_init (* (int (*)(void)) ssl_sw[0].ptr)
#define SSL_CTX_new (* (SSL_CTX * (*)(SSL_METHOD *)) ssl_sw[1].ptr)
#define SSLv23_client_method (* (SSL_METHOD * (*)(void)) ssl_sw[2].ptr)
#define SSL_CTX_ctrl (* (long (*)(SSL_CTX *, int, long, void *)) ssl_sw[3].ptr)
#define SSL_CTX_set_cipher_list (* (int (*)(SSL_CTX *,const char *)) ssl_sw[4].ptr)
#define SSL_CTX_load_verify_locations (* (int (*)(SSL_CTX *, const char *, const char *)) ssl_sw[5].ptr)
#define SSL_CTX_use_certificate_file (* (int (*)(SSL_CTX *, const char *, int)) ssl_sw[6].ptr)
#define SSL_CTX_set_default_passwd_cb_userdata (* (void (*)(SSL_CTX *, void *)) ssl_sw[7].ptr)
#define SSL_CTX_set_default_passwd_cb (* (void (*)(SSL_CTX *, int (*callback)(char *, int, int, void *))) ssl_sw[8].ptr)
#define SSL_CTX_use_PrivateKey_file (* (int (*)(SSL_CTX *, const char *, int)) ssl_sw[9].ptr)
#define SSL_CTX_check_private_key (* (int (*)(const SSL_CTX *)) ssl_sw[10].ptr)
#define SSL_CTX_set_verify (* (void (*)(SSL_CTX *, int, int (*verify_callback)(int, X509_STORE_CTX *))) ssl_sw[11].ptr)
#define SSL_new (* (SSL * (*)(SSL_CTX *)) ssl_sw[12].ptr)
#define SSL_CTX_set_info_callback (* (void (*)(SSL_CTX *, void (*callback)())) ssl_sw[13].ptr)
#define SSL_CTX_set_msg_callback (* (void (*)(SSL_CTX *, void (*callback)(int, int, int, const void *, size_t, SSL *, void *))) ssl_sw[14].ptr)
#define SSL_set_connect_state (* (void (*)(SSL *)) ssl_sw[15].ptr)
#define SSL_do_handshake (* (int (*)(SSL *)) ssl_sw[16].ptr)
#define SSL_get_error (* (int (*)(SSL *, int)) ssl_sw[17].ptr)
#define SSL_read (* (int (*)(SSL *, void *, int)) ssl_sw[18].ptr)
#define SSL_write (* (int (*)(SSL *, const void *,int)) ssl_sw[19].ptr)
#define SSL_connect (* (int (*)(SSL *)) ssl_sw[20].ptr)
#define SSL_shutdown (* (int (*)(SSL *)) ssl_sw[21].ptr)
#define SSL_CTX_free (* (void (*)(SSL_CTX *)) ssl_sw[22].ptr)
#define SSL_free (* (void (*)(SSL *)) ssl_sw[23].ptr)
#define SSL_get_peer_certificate (* (X509 * (*)(const SSL *)) ssl_sw[24].ptr)
#define SSL_alert_type_string (* (const char * (*)(int)) ssl_sw[25].ptr)
#define SSL_alert_desc_string (* (const char * (*)(int)) ssl_sw[26].ptr)
#define SSL_alert_desc_string_long (* (const char * (*)(int)) ssl_sw[27].ptr)
#define SSL_set_bio (* (void (*)(SSL *, BIO *, BIO *)) ssl_sw[28].ptr)
#define SSL_get_verify_result (* (int (*)(const SSL *)) ssl_sw[29].ptr)
#define SSL_state_string (* (const char * (*)(const SSL *)) ssl_sw[30].ptr)
#define SSL_state_string_long (* (const char * (*)(const SSL *)) ssl_sw[31].ptr)
#define SSL_state (* (int (*)(const SSL *)) ssl_sw[32].ptr)
#define SSL_load_error_strings (* (void (*)(void)) ssl_sw[33].ptr)
#define SSL_CTX_set_verify_depth (* (void (*)(SSL_CTX *, int)) ssl_sw[34].ptr)
#ifndef _WIN32
#define BIO_s_mem (* (BIO_METHOD * (*)(void)) ssl_sw[35].ptr)
#define BIO_new (* (BIO * (*)(BIO_METHOD *)) ssl_sw[36].ptr)
#define BIO_write (* (int (*)(BIO *, const void *, int)) ssl_sw[37].ptr)
#define BIO_read (* (int (*)(BIO *, void *, int)) ssl_sw[38].ptr)
#define BIO_ctrl (* (long (*)(BIO *, int, long, void *)) ssl_sw[39].ptr)
#endif

#define OPENSSL_init_ssl (* (int (*)(uint64_t, const void *)) ssl_modern_sw[0].ptr)
#define TLS_client_method (* (SSL_METHOD * (*)(void)) ssl_modern_sw[1].ptr)
#define SSL_is_init_finished (* (int (*)(SSL *)) ssl_modern_sw[2].ptr)
/* OpenSSL 3 widened the options argument and result to uint64_t. */
#define SSL_CTX_set_options_11 (* (unsigned long (*)(SSL_CTX *, unsigned long)) ssl_modern_sw[3].ptr)
#define SSL_CTX_set_options_64 (* (uint64_t (*)(SSL_CTX *, uint64_t)) ssl_modern_sw[3].ptr)

#define CRYPTO_num_locks (* (int (*)(void)) crypto_sw[0].ptr)
#define CRYPTO_set_locking_callback (* (void (*)(void (*)(int, int, const char *, int))) crypto_sw[1].ptr)
#define CRYPTO_set_id_callback (* (void (*)(unsigned long (*)(void))) crypto_sw[2].ptr)
#define CRYPTO_set_mem_functions (* (int (*)(void *(*m)(size_t),void *(*r)(void *,size_t), void (*f)(void *))) crypto_sw[3].ptr)
#define OPENSSL_add_all_algorithms_noconf (* (void (*)(void)) crypto_sw[4].ptr)
#define X509_get_subject_name (* (X509_NAME * (*)(X509 *)) crypto_sw[5].ptr)
#define X509_get_issuer_name (* (X509_NAME * (*)(X509 *)) crypto_sw[6].ptr)
#define X509_NAME_oneline (* (char * (*)(X509_NAME *, char *, int)) crypto_sw[7].ptr)
#define X509_free (* (void (*)(X509 *)) crypto_sw[8].ptr)
#define ERR_get_error (* (unsigned long (*)(void)) crypto_sw[9].ptr)
#define ERR_error_string (* (char * (*)(unsigned long, char *)) crypto_sw[10].ptr)
#ifdef _WIN32
#define BIO_s_mem (* (BIO_METHOD * (*)(void)) crypto_sw[11].ptr)
#define BIO_new (* (BIO * (*)(BIO_METHOD *)) crypto_sw[12].ptr)
#define BIO_write (* (int (*)(BIO *, const void *, int)) crypto_sw[13].ptr)
#define BIO_read (* (int (*)(BIO *, void *, int)) crypto_sw[14].ptr)
#define BIO_ctrl (* (long (*)(BIO *, int, long, void *)) crypto_sw[15].ptr)
#endif

static void *get_function(void *lib, const char *name) {
#ifdef _WIN32
    return (void *) GetProcAddress((HINSTANCE) lib, name);
#else
    return dlsym(lib, name);
#endif
}

static void close_library(void *lib) {
#ifdef _WIN32
    FreeLibrary((HINSTANCE) lib);
#else
    dlclose(lib);
#endif
}

/* Try a matching runtime pair before falling back to unversioned names. */
#define LIBRARY_PAIR(suffix) {AM_SSL_LIB suffix, AM_CRYPTO_LIB suffix}
static const struct {
    const char *ssl;
    const char *crypto;
} library_pairs[] = {
#ifdef _WIN32
    LIBRARY_PAIR(".dll")
#elif defined(__APPLE__)
    {AM_OPENSSL_LIB_DIR "/libssl.3.dylib", AM_OPENSSL_LIB_DIR "/libcrypto.3.dylib"},
    {AM_OPENSSL_LIB_DIR "/libssl.4.dylib", AM_OPENSSL_LIB_DIR "/libcrypto.4.dylib"},
    LIBRARY_PAIR(".3.dylib"),
#ifdef AM_OPENSSL4_LIB_DIR
    {AM_OPENSSL4_LIB_DIR "/libssl.4.dylib", AM_OPENSSL4_LIB_DIR "/libcrypto.4.dylib"},
#endif
    LIBRARY_PAIR(".4.dylib"),
    LIBRARY_PAIR(".1.1.dylib"),
    LIBRARY_PAIR(".1.0.0.dylib"),
    LIBRARY_PAIR(".dylib")
#else
#ifdef AIX
#ifdef __64BIT__
    { "libssl.a(libssl64.so.1.0.0)", "libcrypto.a(libcrypto64.so.1.0.0)" },
#else
    { "libssl.a(libssl.so.1.0.0)", "libcrypto.a(libcrypto.so.1.0.0)" },
#endif
#else
#ifdef __linux__
    LIBRARY_PAIR(".so.4"),
    LIBRARY_PAIR(".so.3"),
#endif
    LIBRARY_PAIR(".so.10"),
#endif
    LIBRARY_PAIR(".so.1.1"),
    LIBRARY_PAIR(".so.1.0.2"),
    LIBRARY_PAIR(".so.1.0.1"),
    LIBRARY_PAIR(".so.1.0.0"),
    LIBRARY_PAIR(".so.0.9.8"),
    LIBRARY_PAIR(".so.0.9.8e"),
    LIBRARY_PAIR(".so.6"),
#ifdef AIX
#ifdef __64BIT__
    { "libssl.a(libssl64.so.0.9.8)", "libcrypto.a(libcrypto64.so.0.9.8)" }
#else
    { "libssl.a(libssl.so.0.9.8)", "libcrypto.a(libcrypto.so.0.9.8)" }
#endif
#else
    LIBRARY_PAIR(".so")
#endif
#endif
};
#undef LIBRARY_PAIR

static void *open_library(const char *name) {
#ifdef _WIN32
    return (void *) LoadLibraryExA(name, NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
#elif defined(AIX)
    return dlopen(name, RTLD_LAZY | RTLD_GLOBAL | RTLD_MEMBER);
#else
    return dlopen(name, RTLD_LAZY | RTLD_LOCAL | RTLD_NODELETE);
#endif
}

static am_bool_t load_symbols(void *lib, struct ssl_func *sw) {
    struct ssl_func *fp;
    union {
        void *p;
        void (*fp)(void);
    } symbol;
    for (fp = sw; fp->name != NULL; fp++) {
        const char *name = openssl_abi == OPENSSL_3_4 && fp->openssl_3_4_name != NULL
                ? fp->openssl_3_4_name : fp->name;
        if (openssl_abi != OPENSSL_LEGACY && fp->legacy_only) {
            fp->ptr = NULL;
            continue;
        }
        symbol.p = get_function(lib, name);
        if (symbol.fp == NULL) {
            fprintf(stderr, "init_ssl(): failed to load %s\n", name);
            return AM_FALSE;
        }
        fp->ptr = symbol.fp;
    }
    return AM_TRUE;
}

static am_bool_t load_ssl_symbols(void *ssl, void *crypto) {
    unsigned long (*version_num)(void);
    unsigned long version;
#if defined(__linux__) || defined(__APPLE__)
    /* The unversioned libcrypto symlink must identify libssl's dependency. */
    if (get_function(ssl, "ERR_get_error") != get_function(crypto, "ERR_get_error")) {
        return AM_FALSE;
    }
#endif
    version_num = (unsigned long (*)(void)) get_function(crypto, "OpenSSL_version_num");
    version = version_num != NULL ? version_num() : 0;
    if (version >= 0x30000000L && version < 0x50000000L) {
        openssl_abi = OPENSSL_3_4;
    } else if (version >= 0x10100000L && version < 0x10200000L) {
        openssl_abi = OPENSSL_1_1;
    } else if (version < 0x30000000L) {
        openssl_abi = OPENSSL_LEGACY;
    } else {
        return AM_FALSE;
    }
    if (!load_symbols(ssl, ssl_sw) || !load_symbols(crypto, crypto_sw)) {
        return AM_FALSE;
    }
    return openssl_abi == OPENSSL_LEGACY || (load_symbols(ssl, ssl_modern_sw) && OPENSSL_init_ssl(0, NULL));
}

static am_bool_t load_ssl_libraries(void) {
    size_t i;
    for (i = 0; i < ARRAY_SIZE(library_pairs); i++) {
        void *ssl = open_library(library_pairs[i].ssl);
        void *crypto;
        if (ssl == NULL) continue;
        crypto = open_library(library_pairs[i].crypto);
        if (crypto != NULL) {
            if (load_ssl_symbols(ssl, crypto)) {
                ssl_lib = ssl;
                crypto_lib = crypto;
                return AM_TRUE;
            }
            close_library(crypto);
        }
        close_library(ssl);
    }
    fprintf(stderr, "init_ssl(): no compatible %s and %s pair available\n", AM_SSL_LIB, AM_CRYPTO_LIB);
    return AM_FALSE;
}

static void show_server_cert(am_net_t *net) {
    static const char *thisfunc = "show_server_cert():";
    X509 *cert;
    char *line;
    cert = SSL_get_peer_certificate(net->ssl.ssl_handle);
    if (cert != NULL) {

#define X509_DN_SIZE 1024

        line = calloc(1, X509_DN_SIZE);
        if (line == NULL) {
            AM_LOG_ERROR(net->instance_id, "%s memory allocation error", thisfunc);
            return;
        }
        X509_NAME_oneline(X509_get_subject_name(cert), line, X509_DN_SIZE - 1);
        AM_LOG_DEBUG(net->instance_id,
                "%s server certificate subject: %s", thisfunc, LOGEMPTY(line));
        if (net->options != NULL && net->options->log != NULL) {
            net->options->log("%s server certificate subject: %s", thisfunc, LOGEMPTY(line));
        }
        memset(line, 0, X509_DN_SIZE);
        X509_NAME_oneline(X509_get_issuer_name(cert), line, X509_DN_SIZE - 1);
        AM_LOG_DEBUG(net->instance_id,
                "%s server certificate issuer: %s", thisfunc, LOGEMPTY(line));
        if (net->options != NULL && net->options->log != NULL) {
            net->options->log("%s server certificate issuer: %s", thisfunc, LOGEMPTY(line));
        }
        free(line);
        X509_free(cert);
    }
}

static int password_callback(char *buf, int size, int rwflag, void *passwd) {
    strncpy(buf, (char *) passwd, size);
    buf[size - 1] = '\0';
    return (int) (strlen(buf));
}

static const char *read_ssl_error() {
    static AM_THREAD_LOCAL char err_buff[121];
    unsigned long err = ERR_get_error();
    return err == 0 ? am_strerror(AM_SUCCESS) : LOGEMPTY(ERR_error_string(err, err_buff));
}

static char ssl_is_fatal_error(am_net_t *net, int ssl_error) {
    static const char *thisfunc = "net_ssl_error():";
    char *error_string;
    switch (ssl_error) {
        case SSL_ERROR_NONE:
        case SSL_ERROR_WANT_READ:
        case SSL_ERROR_WANT_WRITE:
            return 0;
    }
    error_string = (char *) read_ssl_error();
    if (net->options != NULL && net->options->log != NULL) {
        net->options->log("%s %s", thisfunc, error_string);
    }
    if (strcmp(error_string, am_strerror(AM_SUCCESS)) != 0) {
        AM_LOG_ERROR(net->instance_id, "%s %s", thisfunc, error_string);
    }
    return 1;
}

static void ssl_locking_callback(int mode, int mutex_num, const char *file, int line) {
    if (mode & 1) {
#ifdef _WIN32
        EnterCriticalSection(&ssl_mutexes[mutex_num]);
#else
        pthread_mutex_lock(&ssl_mutexes[mutex_num]);
#endif
    } else {
#ifdef _WIN32
        LeaveCriticalSection(&ssl_mutexes[mutex_num]);
#else
        pthread_mutex_unlock(&ssl_mutexes[mutex_num]);
#endif
    }
}

static unsigned long ssl_id_callback(void) {
#ifdef _WIN32
    return (unsigned long) GetCurrentThreadId();
#else
    return (unsigned long) pthread_self();
#endif
}

static
#ifdef _WIN32
BOOL CALLBACK
#else
void
#endif
init_ssl(
#ifdef _WIN32
        PINIT_ONCE io, PVOID p, PVOID *c
#endif
        ) {
    int i, size;

#ifdef _WIN32
    wchar_t dll_path[AM_URI_SIZE];
    ADD_DLL_PROC add_directory =
            (ADD_DLL_PROC) GetProcAddress(GetModuleHandleA("kernel32.dll"), "AddDllDirectory");
    if (add_directory != NULL) {
        if (GetModuleFileNameW(NULL, dll_path, (sizeof (dll_path) / sizeof (wchar_t)) - 1) > 0 &&
                (wcsstr(dll_path, L"agentadmin.exe") != NULL || wcsstr(dll_path, L"test.exe") != NULL)) {

            /* we are running from within agentadmin or testing module */

            PathRemoveFileSpecW(dll_path); /* remove exe part */
            PathRemoveFileSpecW(dll_path); /* remove bin part */
            wcscat(dll_path, L"\\lib");
            dll_directory_cookie = ((ADD_DLL_PROC) add_directory)(dll_path);

        } else if (GetModuleFileNameW(GetModuleHandleA(
#ifdef APACHE2
                "mod_openam.dll"
#else
                "mod_iis_openam.dll"
#endif
                ), dll_path, (sizeof (dll_path) / sizeof (wchar_t)) - 1) > 0) {

            /* running from within agent library */

            PathRemoveFileSpecW(dll_path); /* remove dll name part */
            dll_directory_cookie = ((ADD_DLL_PROC) add_directory)(dll_path);
        }
    }
#endif

    if (load_ssl_libraries() && openssl_abi == OPENSSL_LEGACY) {
        /* Modern OpenSSL manages its own locks and allocators. */
        CRYPTO_set_mem_functions(malloc, realloc, free);
        SSL_load_error_strings();
        SSL_library_init();
#ifdef _WIN32
        size = sizeof (CRITICAL_SECTION) * CRYPTO_num_locks();
        ssl_mutexes = (CRITICAL_SECTION *) malloc(size);
        for (i = 0; i < CRYPTO_num_locks(); i++) {
            InitializeCriticalSection(&ssl_mutexes[i]);
        }
#else
        size = sizeof (pthread_mutex_t) * CRYPTO_num_locks();
        ssl_mutexes = (pthread_mutex_t *) malloc(size);
        for (i = 0; i < CRYPTO_num_locks(); i++) {
            pthread_mutex_init(&ssl_mutexes[i], NULL);
        }
#endif
        CRYPTO_set_id_callback(ssl_id_callback);
        CRYPTO_set_locking_callback(ssl_locking_callback);
        OPENSSL_add_all_algorithms_noconf();
    }
#ifdef _WIN32
    return TRUE;
#endif
}

void net_init_ssl() {
#ifdef _WIN32
    InitOnceExecuteOnce(&ssl_lib_initialized, init_ssl, NULL, NULL);
#else
    pthread_once(&ssl_lib_initialized, init_ssl);
#endif
}

/**
 * Reset SSL initialize-once flag. Must not be used outside unit-test module.
 */
void am_net_init_ssl_reset() {
#ifdef _WIN32
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
#else
    pthread_once_t once = PTHREAD_ONCE_INIT;
#endif
    memcpy(&ssl_lib_initialized, &once, sizeof (ssl_lib_initialized));
}

void net_shutdown_ssl() {
    int i;
    if (ssl_lib != NULL && openssl_abi == OPENSSL_LEGACY) {
        CRYPTO_set_locking_callback(NULL);
        CRYPTO_set_id_callback(NULL);
        if (ssl_mutexes != NULL) {
            for (i = 0; i < CRYPTO_num_locks(); i++) {
#ifdef _WIN32
                DeleteCriticalSection(&ssl_mutexes[i]);
#else
                pthread_mutex_destroy(&ssl_mutexes[i]);
#endif
            }
            free(ssl_mutexes);
        }
    }
    ssl_mutexes = NULL;
    if (ssl_lib != NULL) close_library(ssl_lib);
    if (crypto_lib != NULL) close_library(crypto_lib);
    ssl_lib = NULL;
    crypto_lib = NULL;

#ifdef _WIN32
    if (dll_directory_cookie) {
        REMOVE_DLL_PROC remove_directory =
                (REMOVE_DLL_PROC) GetProcAddress(GetModuleHandleA("kernel32.dll"), "RemoveDllDirectory");
        if (remove_directory != NULL) {
            ((REMOVE_DLL_PROC) remove_directory)(dll_directory_cookie);
        }
        dll_directory_cookie = 0;
    }
#endif
}

static void write_bio_to_socket(am_net_t *n) {
    static const char *thisfunc = "write_bio_to_socket():";
    char *buf, *p;
    int len, remaining, hasread, pending;

    pending = BIO_ctrl ? BIO_ctrl(n->ssl.write_bio, BIO_CTRL_PENDING, 0, NULL) : -1;
    if (pending > 0) {
        buf = malloc(pending);
        if (buf == NULL) {
            return;
        }

        hasread = BIO_read ? BIO_read(n->ssl.write_bio, buf, pending) : -1;
        if (hasread > 0) {
            p = buf;
            remaining = hasread;
            while (remaining) {
#ifdef _WIN32
                if (am_net_wait_ms(n, -1) == 0) break;
#endif
                len = send(n->sock, p, remaining, 0);
                if (len <= 0) {
#ifdef _WIN32
                    n->ssl.sys_error = WSAGetLastError();
#else
                    n->ssl.sys_error = errno;
#endif
                    if (n->ssl.sys_error != 0) {
                        if (n->options != NULL && n->options->log != NULL) {
                            n->options->log("%s error %d", thisfunc, n->ssl.sys_error);
                        }
                        AM_LOG_ERROR(n->instance_id, "%s error %d", thisfunc, n->ssl.sys_error);
                    }
                    free(buf);
                    return;
                }
                remaining -= len;
                p += len;
            }
        }
        free(buf);
    }
}

void net_close_ssl_notify(am_net_t *n) {
    if (n->ssl.ssl_handle != NULL) {
        SSL_shutdown(n->ssl.ssl_handle);
    }
}

void net_close_ssl(am_net_t *n) {
    if (n->ssl.ssl_handle != NULL) {
        SSL_shutdown(n->ssl.ssl_handle);
        SSL_free(n->ssl.ssl_handle);
    }
    if (n->ssl.ssl_context != NULL) {
        SSL_CTX_free(n->ssl.ssl_context);
    }
    am_free(n->ssl.request_data);
    n->ssl.request_data = NULL;
    n->ssl.ssl_handle = NULL;
    n->ssl.ssl_context = NULL;
    n->ssl.on = AM_FALSE;
}

static void net_ssl_msg_callback(int writep, int version, int content_type,
        const void *buf, size_t len, SSL *ssl, void *arg) {
    static const char *thisfunc = "net_ssl_msg_callback():";
    am_net_t *net = (am_net_t *) arg;
    if (net->options != NULL && net->options->log != NULL) {
        net->options->log("%s %s (%s)", thisfunc,
                SSL_state_string_long(ssl), SSL_state_string(ssl));
    }
    AM_LOG_DEBUG(net->instance_id, "%s %s (%s)",
            thisfunc, SSL_state_string_long(ssl), SSL_state_string(ssl));
    if (strstr(SSL_state_string_long(ssl), "read server key exchange") != NULL) {
        show_server_cert(net);
    }
}

static int handshake_status(am_net_t *n, int result) {
    int status = AM_SUCCESS;
    if (result != 1) {
        /* SSL_get_error must inspect the handshake before any other BIO/SSL call. */
        int err = SSL_get_error(n->ssl.ssl_handle, result);
        status = ssl_is_fatal_error(n, err) ? AM_EPROTO : AM_EAGAIN;
    }
    write_bio_to_socket(n);
    return status;
}

static void disable_protocol(SSL_CTX *ctx, unsigned long option) {
    if (openssl_abi == OPENSSL_3_4) {
        SSL_CTX_set_options_64(ctx, option);
    } else if (openssl_abi == OPENSSL_1_1) {
        SSL_CTX_set_options_11(ctx, option);
    } else {
        SSL_CTX_ctrl(ctx, SSL_CTRL_OPTIONS, option, NULL);
    }
}

void net_connect_ssl(am_net_t *n) {
    static const char *thisfunc = "net_connect_ssl():";
    int status;
    am_bool_t cert_ca_file_loaded = AM_FALSE;
    if (n != NULL) {
        n->ssl.on = AM_FALSE;
        n->ssl.error = AM_SUCCESS;

        if (ssl_lib == NULL) {
            AM_LOG_WARNING(n->instance_id, "%s no SSL support is available", thisfunc);
            n->ssl.error = AM_ENOSSL;
            return;
        }

        n->ssl.ssl_context = SSL_CTX_new(openssl_abi != OPENSSL_LEGACY ? TLS_client_method() : SSLv23_client_method());
        if (n->ssl.ssl_context == NULL) {
            AM_LOG_ERROR(n->instance_id, "%s failed to create a new SSL context, error: %s",
                    thisfunc, read_ssl_error());
            n->ssl.error = AM_ENOMEM;
            return;
        }

        /* Modern OpenSSL removed SSLv2. Its legacy option bit has other uses. */
        if (openssl_abi == OPENSSL_LEGACY) {
            disable_protocol(n->ssl.ssl_context, SSL_OP_NO_SSLv2);
        }
        SSL_CTX_ctrl(n->ssl.ssl_context, SSL_CTRL_MODE,
                SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER, NULL);
        SSL_CTX_ctrl(n->ssl.ssl_context, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, NULL);

        /* TODO: SSL_OP_NO_TICKET */

        SSL_CTX_ctrl(n->ssl.ssl_context, SSL_CTRL_SET_MSG_CALLBACK_ARG, 0, n);
        SSL_CTX_set_msg_callback(n->ssl.ssl_context, net_ssl_msg_callback);

        if (n->options != NULL && ISVALID(n->options->tls_opts)) {
            char *v, *t, *c = strdup(n->options->tls_opts);
            if (c != NULL) {
                for ((v = strtok_r(c, AM_SPACE_CHAR, &t)); v; (v = strtok_r(NULL, AM_SPACE_CHAR, &t))) {
                    if (strcasecmp(v, "-SSLv3") == 0) {
                        disable_protocol(n->ssl.ssl_context, SSL_OP_NO_SSLv3);
                        continue;
                    }
                    if (strcasecmp(v, "-TLSv1") == 0) {
                        disable_protocol(n->ssl.ssl_context, SSL_OP_NO_TLSv1);
                        continue;
                    }
                    if (strcasecmp(v, "-TLSv1.1") == 0) {
                        disable_protocol(n->ssl.ssl_context, SSL_OP_NO_TLSv1_1);
                        continue;
                    }
                    if (strcasecmp(v, "-TLSv1.2") == 0) {
                        disable_protocol(n->ssl.ssl_context, SSL_OP_NO_TLSv1_2);
                        continue;
                    }
                    if (openssl_abi != OPENSSL_LEGACY && strcasecmp(v, "-TLSv1.3") == 0) {
                        disable_protocol(n->ssl.ssl_context, SSL_OP_NO_TLSv1_3);
                    }
                }
                free(c);
            }
        }

        if (n->options != NULL && ISVALID(n->options->ciphers)) {
            /* The configured cipher list applies through TLS 1.2. TLS 1.3
             * has separate cipher suites and would bypass that list. */
            if (openssl_abi != OPENSSL_LEGACY) {
                disable_protocol(n->ssl.ssl_context, SSL_OP_NO_TLSv1_3);
            }
            if (!SSL_CTX_set_cipher_list(n->ssl.ssl_context, n->options->ciphers)) {
                AM_LOG_WARNING(n->instance_id,
                        "%s failed to set cipher list \"%s\"",
                        thisfunc, n->options->ciphers);
            }
        }
        if (n->options != NULL && ISVALID(n->options->cert_ca_file)) {
            if (!SSL_CTX_load_verify_locations(n->ssl.ssl_context, n->options->cert_ca_file, NULL)) {
                AM_LOG_WARNING(n->instance_id,
                        "%s failed to load trusted CA certificates file \"%s\"",
                        thisfunc, n->options->cert_ca_file);
            } else {
                cert_ca_file_loaded = AM_TRUE;
            }
        }
        if (n->options != NULL && ISVALID(n->options->cert_file)) {
            if (!SSL_CTX_use_certificate_file(n->ssl.ssl_context, n->options->cert_file, SSL_FILETYPE_PEM)) {
                AM_LOG_WARNING(n->instance_id,
                        "%s failed to load client certificate file \"%s\"",
                        thisfunc, n->options->cert_file);
            }
        }

        if (n->options != NULL && ISVALID(n->options->cert_key_file)) {
            if (ISVALID(n->options->cert_key_pass)) {
                SSL_CTX_set_default_passwd_cb_userdata(n->ssl.ssl_context, (void *) n->options->cert_key_pass);
                SSL_CTX_set_default_passwd_cb(n->ssl.ssl_context, password_callback);
            }
            if (!SSL_CTX_use_PrivateKey_file(n->ssl.ssl_context, n->options->cert_key_file, SSL_FILETYPE_PEM)) {
                AM_LOG_WARNING(n->instance_id,
                        "%s failed to load private key file \"%s\", %s",
                        thisfunc, n->options->cert_key_file,
                        file_exists(n->options->cert_key_file) ? read_ssl_error() : "file is not accessible");
            }
            if (!SSL_CTX_check_private_key(n->ssl.ssl_context)) {
                AM_LOG_WARNING(n->instance_id,
                        "%s private key does not match the public certificate",
                        thisfunc);
            }
        }

        if (n->options == NULL || n->options->cert_trust) {
            SSL_CTX_set_verify(n->ssl.ssl_context, SSL_VERIFY_NONE, NULL);
        } else if (cert_ca_file_loaded) {
            SSL_CTX_set_verify(n->ssl.ssl_context, SSL_VERIFY_PEER, NULL);
            SSL_CTX_set_verify_depth(n->ssl.ssl_context, 100);
        } else {
            /* if we are going to verify the server cert, trusted ca certs file must be present */
            AM_LOG_ERROR(n->instance_id,
                    "%s unable to verify peer: trusted CA certificates file \"%s\" not loaded",
                    thisfunc, LOGEMPTY(n->options->cert_ca_file));

            n->ssl.error = AM_EINVAL;
            return;
        }

        n->ssl.ssl_handle = SSL_new(n->ssl.ssl_context);
        if (n->ssl.ssl_handle != NULL) {
            n->ssl.read_bio = BIO_new(BIO_s_mem());
            n->ssl.write_bio = BIO_new(BIO_s_mem());
            if (n->ssl.read_bio != NULL && n->ssl.write_bio != NULL) {
                BIO_ctrl(n->ssl.read_bio, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, NULL);
                BIO_ctrl(n->ssl.write_bio, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, NULL);
                SSL_set_bio(n->ssl.ssl_handle, n->ssl.read_bio, n->ssl.write_bio);
                SSL_set_connect_state(n->ssl.ssl_handle);
                status = handshake_status(n, SSL_do_handshake(n->ssl.ssl_handle));
                if (status == AM_EPROTO) {
                    n->ssl.error = status;
                    return;
                }
                n->ssl.on = AM_TRUE;
            }
        } else {
            AM_LOG_ERROR(n->instance_id, "%s failed to create a SSL handle for a connection, error: %s",
                    thisfunc, read_ssl_error());
        }
    }
}

static int read_data_after_handshake(am_net_t *n) {
    char *buf;
    int status;

#define AM_SSL_BUFFER_SZ 1024

    buf = malloc(AM_SSL_BUFFER_SZ);
    if (buf == NULL) {
        return AM_ENOMEM;
    }

    for (;;) {
#ifdef _WIN32
        if (am_net_wait_ms(n, -1) == 0) {
            status = AM_ETIMEDOUT;
            break;
        }
#endif
        int ret = SSL_read(n->ssl.ssl_handle, buf, AM_SSL_BUFFER_SZ);
        if (ret <= 0) {
            int err = SSL_get_error(n->ssl.ssl_handle, ret);
            if (err == SSL_ERROR_ZERO_RETURN) {
                /* TLS close_notify marks the end of a close-delimited response. */
                http_parser_execute(n->hp, n->hs, buf, 0);
                status = AM_EOF;
            } else if (!ssl_is_fatal_error(n, err)) {
                write_bio_to_socket(n);
                status = AM_EAGAIN;
            } else {
                status = AM_EPROTO;
            }
            break;
        }

        http_parser_execute(n->hp, n->hs, buf, ret);
        if (HTTP_PARSER_ERRNO(n->hp) != HPE_OK) {
            status = AM_EPROTO;
            break;
        }
        if (n->is_complete(n->data)) {
            status = AM_SUCCESS;
            break;
        }
    }

    free(buf);
    return status;
}

void net_write_ssl(am_net_t *n) {
    int err, ret = 0, written = 0;
    do {
#ifdef _WIN32
        if (am_net_wait_ms(n, -1) == 0) break;
#endif
        ret = SSL_write(n->ssl.ssl_handle, n->ssl.request_data + written,
                (int) n->ssl.request_data_sz - written);
        if (ret == 0) {
            /* connection closed */
            break;
        }
        if (ret < 0) {
            err = SSL_get_error(n->ssl.ssl_handle, ret);
            if (!ssl_is_fatal_error(n, err)) {
                write_bio_to_socket(n);
            }
            break;
        }

        written += ret;
        write_bio_to_socket(n);
    } while (ret > 0);
}

int net_read_ssl(am_net_t *n, const char *buf, int sz) {
    int status;
    int handshake_finished = openssl_abi != OPENSSL_LEGACY
            ? SSL_is_init_finished(n->ssl.ssl_handle) : SSL_state(n->ssl.ssl_handle) == SSL_ST_OK;
    if (sz == 0) {
        if (handshake_finished) read_data_after_handshake(n);
        return AM_EOF;
    }

    BIO_write(n->ssl.read_bio, buf, sz);
    if (handshake_finished) {
        return read_data_after_handshake(n);
    }
    status = handshake_status(n, SSL_connect(n->ssl.ssl_handle));
    if (status == AM_SUCCESS) {
        net_write_ssl(n);
    } else if (status == AM_EPROTO) {
        n->ssl.error = status;
    }
    return status;
}
