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
#include "net_client.h"
#include "list.h"
#include "version.h"
#include "zip.h"
#include "alloc.h"

#ifdef SOLARIS
#include <sys/acl.h>
#endif

#ifdef _WIN32
#include <objbase.h>
#include <shlobj.h>
#include <sddl.h>
#include "win_shared_security.h"
#define LIB_FILE_EXT "dll"
#define APACHE_DEFAULT_CONF_FILE "c:\\Apache\\conf\\httpd.conf"
#else
#define LIB_FILE_EXT "so"
#define APACHE_DEFAULT_CONF_FILE "/opt/apache/conf/httpd.conf"
#define VARNISH_DEFAULT_VMODS_DIR "/usr/lib64/varnish/vmods"
#define NGINX_MODULE_PATH "../lib/openam_ngx_auth_module.so"
#endif

#define AGENT_CONF_SUFFIX FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf"

#ifdef AM_BINARY_LICENSE
#define LICENSE_FILE ".."FILE_PATH_SEP"legal"FILE_PATH_SEP"CDDLv1.0.txt"
#else
#define LICENSE_FILE ".."FILE_PATH_SEP"legal"FILE_PATH_SEP"CDDLv1.0.txt"
#endif

/* configuration template patterns */
#define AM_INSTALL_OPENAMURL "AM_OPENAM_URL"
#define AM_INSTALL_REALM "AM_AGENT_REALM"
#define AM_INSTALL_AGENTURL "AM_AGENT_URL"
#define AM_INSTALL_AGENT "AM_AGENT_NAME"
#define AM_INSTALL_PASSWORD "AM_AGENT_PASSWORD"
#define AM_INSTALL_KEY "AM_AGENT_KEY"
#define AM_INSTALL_DEBUGPATH "AM_DEBUG_FILE_PATH"
#define AM_INSTALL_AUDITPATH "AM_AUDIT_FILE_PATH"
#define AM_INSTALL_AGENT_FQDN "AM_AGENT_FQDN"
#define AM_INSTALL_CONF_PATH "AM_AGENT_CONF_PATH"
#define AM_INSTALL_PDP_PATH "AM_PDP_TEMP_PATH"
#define AM_INSTALL_SSL_KEY "AM_SSL_KEY"
#define AM_INSTALL_SSL_CERT "AM_SSL_CERT"
#define AM_INSTALL_SSL_CA "AM_SSL_CA"
#define AM_INSTALL_SSL_CIPHERS "AM_SSL_CIPHERS"
#define AM_INSTALL_SSL_OPTIONS "AM_SSL_OPTIONS"
#define AM_INSTALL_SSL_SCHANNEL "AM_SSL_SCHANNEL"
#define AM_INSTALL_SSL_KEY_PASSWORD "AM_SSL_PASSWORD"
#define AM_INSTALL_PROXY_HOST "AM_PROXY_HOST"
#define AM_INSTALL_PROXY_PORT "AM_PROXY_PORT"
#define AM_INSTALL_PROXY_USER "AM_PROXY_USER"
#define AM_INSTALL_PROXY_PASSWORD "AM_PROXY_PASSWORD"

#define RESET_INPUT_STRING(s) do { am_free(s); s = NULL; } while (0)

static int exit_status = EXIT_SUCCESS;
static am_bool_t win_init = AM_FALSE;

typedef void (*param_handler)(int, char **);

struct command_line {
    const char* option;
    param_handler handler;
};

struct am_conf_entry {
    char name[AM_PATH_SIZE];
    char path[AM_URI_SIZE];
    char web[AM_URI_SIZE];
    struct am_conf_entry *next;
};

enum {
    AM_I_UNKNOWN = 0,
    AM_I_APACHE,
    AM_I_IIS,
    AM_I_VARNISH,
    AM_I_NGINX
};

/* forward declarations (IIS specific) */
void list_iis_sites(int, char **);
int enable_module(const char *, const char *);
int disable_module(const char *, const char *);
int test_module(const char *);
int install_module(const char *, const char *);
int remove_module();
int add_directory_acl(char *site_id, char *directory, char *user, int shared_log);

static const char *am_container_str(int v) {
    switch (v) {
        case AM_I_APACHE: return "Apache";
        case AM_I_IIS: return "IIS";
        case AM_I_VARNISH: return "Varnish";
        case AM_I_NGINX: return "nginx";
        default: return "Unknown";
    }
}

static int instance_type = AM_I_UNKNOWN;
static char app_path[AM_URI_SIZE];
static char log_path[AM_URI_SIZE];
static char log_path_dir[AM_URI_SIZE];
static char license_tracker_path[AM_URI_SIZE];
static char instance_path[AM_URI_SIZE];
static char instance_config[AM_URI_SIZE];
static char config_template[AM_URI_SIZE];
static char instance_config_template[AM_URI_SIZE];
static am_net_options_t net_options;

static const char* agent_4x_obsolete_properties [] =
{
    "com.forgerock.agents.nss.shutdown",
    
    "com.sun.identity.agents.config.debug.file",
    "com.sun.identity.agents.config.sslcert.dir",
    "com.sun.identity.agents.config.certdb.prefix",
    "com.sun.identity.agents.config.certdb.password",
    "com.sun.identity.agents.config.certificate.alias",
    
    "com.sun.identity.agents.config.receive.timeout",
    "com.sun.identity.agents.config.tcp.nodelay.enable",
    
    "com.sun.identity.agents.config.profilename",
    0
};

static const char *ssl_variables[] = {
    AM_INSTALL_SSL_KEY,
    AM_INSTALL_SSL_CERT,
    AM_INSTALL_SSL_CA,
    AM_INSTALL_SSL_CIPHERS,
    AM_INSTALL_SSL_OPTIONS,
    AM_INSTALL_SSL_KEY_PASSWORD,
    AM_INSTALL_SSL_SCHANNEL,
    AM_INSTALL_PROXY_HOST,
    AM_INSTALL_PROXY_PORT,
    AM_INSTALL_PROXY_USER,
    AM_INSTALL_PROXY_PASSWORD
};

#ifdef _WIN32

/* Installer files are administered by SYSTEM and elevated administrators. */
static DWORD admin_security(am_win_security_t *security) {
    const am_win_access_t access = { 0 };
    return am_win_security_init(security, &access, FILE_ALL_ACCESS);
}

static DWORD protect_admin_file(HANDLE file, BOOL directory, const am_win_security_t *security) {
    BY_HANDLE_FILE_INFORMATION info;

    if (!GetFileInformationByHandle(file, &info)) return GetLastError();
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory ||
            (!directory && info.nNumberOfLinks != 1)) {
        return ERROR_ACCESS_DENIED;
    }
    if (am_win_security_check(file, SE_FILE_OBJECT, security) == ERROR_SUCCESS) return ERROR_SUCCESS;
    return SetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            NULL, NULL, security->dacl, NULL);
}

static DWORD prepare_install_log_directory(const char *path) {
    am_win_security_t security;
    DWORD status = admin_security(&security);
    HANDLE directory;

    if (status != ERROR_SUCCESS) return status;
    if (!CreateDirectoryA(path, &security.attributes)) {
        status = GetLastError();
        if (status != ERROR_ALREADY_EXISTS) {
            am_win_security_destroy(&security);
            return status;
        }
    }
    directory = CreateFileA(path, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (directory == INVALID_HANDLE_VALUE) {
        status = GetLastError();
    } else {
        status = protect_admin_file(directory, TRUE, &security);
        CloseHandle(directory);
    }
    am_win_security_destroy(&security);
    return status;
}

static FILE *open_admin_file(const char *path, DWORD access, DWORD sharing, DWORD creation,
        int flags, const char *mode) {
    am_win_security_t security;
    DWORD status = admin_security(&security);
    HANDLE file;
    int fd;
    FILE *stream;

    if (status != ERROR_SUCCESS) {
        SetLastError(status);
        return NULL;
    }
    file = CreateFileA(path, access | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
            sharing, &security.attributes, creation, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    status = file == INVALID_HANDLE_VALUE ? GetLastError() : protect_admin_file(file, FALSE, &security);
    am_win_security_destroy(&security);
    if (status != ERROR_SUCCESS) {
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        SetLastError(status);
        return NULL;
    }

    fd = _open_osfhandle((intptr_t) file, flags | _O_NOINHERIT);
    if (fd == -1) {
        CloseHandle(file);
        SetLastError(ERROR_OPEN_FAILED);
        return NULL;
    }
    stream = _fdopen(fd, mode);
    if (stream == NULL) {
        _close(fd);
        SetLastError(ERROR_OPEN_FAILED);
    }
    return stream;
}

static BOOL is_inventory_administrator(PSID sid, PSID caller, PSID trusted_installer) {
    return IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || IsWellKnownSid(sid, WinLocalSystemSid) ||
            EqualSid(sid, caller) || EqualSid(sid, trusted_installer);
}

/* The inventory DACL cannot protect its directory entry from writers on the parent. */
static DWORD check_instance_parent(am_bool_t allow_missing) {
    struct {
        TOKEN_USER user;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } caller;
    HANDLE directory, token;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PSID owner = NULL, trusted_installer = NULL;
    PACL acl = NULL;
    BY_HANDLE_FILE_INFORMATION info;
    DWORD status = ERROR_SUCCESS, size = 0;
    const DWORD directory_write = FILE_ADD_FILE | FILE_DELETE_CHILD | DELETE |
            WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

    directory = CreateFileA(instance_path, FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (directory == INVALID_HANDLE_VALUE) {
        status = GetLastError();
        if (allow_missing && (status == ERROR_PATH_NOT_FOUND || status == ERROR_FILE_NOT_FOUND)) {
            return ERROR_SUCCESS;
        }
        return status;
    }
    if (!GetFileInformationByHandle(directory, &info)) {
        status = GetLastError();
    } else if ((info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) !=
            FILE_ATTRIBUTE_DIRECTORY) {
        status = ERROR_ACCESS_DENIED;
    } else {
        status = GetSecurityInfo(directory, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, NULL, &acl, NULL, &descriptor);
        if (status == ERROR_SUCCESS && (owner == NULL || acl == NULL || !IsValidAcl(acl))) {
            status = ERROR_INVALID_ACL;
        }
    }
    if (status == ERROR_SUCCESS) {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            status = GetLastError();
        } else {
            if (!GetTokenInformation(token, TokenUser, &caller, sizeof(caller), &size)) status = GetLastError();
            CloseHandle(token);
        }
    }
    if (status == ERROR_SUCCESS && !ConvertStringSidToSidA(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &trusted_installer)) {
        status = GetLastError();
    }
    if (status == ERROR_SUCCESS && !is_inventory_administrator(owner, caller.user.User.Sid, trusted_installer)) {
        status = ERROR_ACCESS_DENIED;
    }
    if (status == ERROR_SUCCESS) {
        for (DWORD i = 0; i < acl->AceCount; i++) {
            ACCESS_ALLOWED_ACE *ace;
            PSID sid;
            if (!GetAce(acl, i, (void **) &ace)) {
                status = GetLastError();
                break;
            }
            if ((ace->Header.AceFlags & INHERIT_ONLY_ACE) != 0) continue;
            if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) {
                if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
                status = ERROR_INVALID_ACL;
                break;
            }
            if ((ace->Mask & directory_write) == 0) continue;
            sid = &ace->SidStart;
            if (!IsWellKnownSid(sid, WinCreatorOwnerRightsSid) &&
                    !is_inventory_administrator(sid, caller.user.User.Sid, trusted_installer)) {
                status = ERROR_ACCESS_DENIED;
                break;
            }
        }
    }
    if (trusted_installer != NULL) LocalFree(trusted_installer);
    if (descriptor != NULL) LocalFree(descriptor);
    CloseHandle(directory);
    return status;
}

static am_bool_t validate_instance_parent(am_bool_t allow_missing) {
    DWORD status = check_instance_parent(allow_missing);
    if (status == ERROR_SUCCESS) return AM_TRUE;
    fprintf(stderr, "\nCannot use %s (Windows error: %lu). Apply the Windows upgrade ACL migration in the README.\n",
            instance_path, (unsigned long) status);
    return AM_FALSE;
}

static am_bool_t uses_instance_inventory(const char *option) {
    return !strcasecmp(option, "--i") || !strcasecmp(option, "--s") ||
            !strcasecmp(option, "--l") || !strcasecmp(option, "--r") ||
            !strcasecmp(option, "--e") || !strcasecmp(option, "--d") ||
            !strcasecmp(option, "--g");
}

#endif

#ifndef _WIN32
static int prepare_install_log_directory(const char *path) {
    struct stat info;
    int fd, status, error;

    if (mkdir(path, 0700) != 0 && errno != EEXIST) return -1;
    fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) return -1;

    status = fstat(fd, &info);
    if (status == 0 && (info.st_uid != geteuid() || (info.st_mode & (S_IRWXG | S_IRWXO)) != 0)) {
        status = -1;
        errno = EACCES;
    }
#ifdef SOLARIS
    if (status == 0) {
        acl_t *acl = NULL;
        /* ZFS may inherit ACEs that the mode bits do not describe. */
        status = facl_get(fd, ACL_NO_TRIVIAL, &acl);
        if (status != 0 && errno == ENOSYS) status = 0;
        if (acl != NULL) {
            acl_free(acl);
            status = -1;
            errno = EACCES;
        }
    }
#endif
    error = errno;
    close(fd);
    if (status != 0) errno = error;
    return status;
}

static FILE *open_append_file(const char *path, mode_t mode) {
    struct stat info;
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, mode);
    FILE *stream;

    if (fd == -1) return NULL;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) ||
            ((info.st_mode & (S_IWGRP | S_IWOTH)) != 0 &&
                    fchmod(fd, info.st_mode & (S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH)) != 0)) {
        close(fd);
        return NULL;
    }
    stream = fdopen(fd, "a");
    if (stream == NULL) close(fd);
    return stream;
}
#endif

static FILE *lock_instance_inventory(void) {
    char path[AM_URI_SIZE];
    int length = snprintf(path, sizeof(path), "%s"FILE_PATH_SEP".agents.lock", instance_path);
    FILE *stream;
    if (length < 0 || (size_t) length >= sizeof(path)) {
        fprintf(stderr, "\nThe instance inventory lock path is too long.\n");
        return NULL;
    }
#ifdef _WIN32
    /* A second writer cannot open the lock file until the current update closes it. */
    stream = open_admin_file(path, FILE_APPEND_DATA, FILE_SHARE_READ, OPEN_ALWAYS, _O_APPEND | _O_TEXT, "a");
#else
    struct flock lock = { 0 };
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    stream = open_append_file(path, 0600);
    if (stream != NULL && fcntl(fileno(stream), F_SETLK, &lock) == -1) {
        fclose(stream);
        stream = NULL;
    }
#endif
    if (stream == NULL) fprintf(stderr, "\nCould not lock the instance inventory %s.\n", instance_config);
    return stream;
}

static FILE *open_instance_inventory(const char *path, am_bool_t append) {
#ifdef _WIN32
    if (append) {
        return open_admin_file(path, GENERIC_WRITE, FILE_SHARE_READ, OPEN_ALWAYS, _O_APPEND | _O_TEXT, "a");
    }
    /* A reader can finish reading the old inventory during ReplaceFile. */
    return open_admin_file(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING,
            _O_RDONLY | _O_TEXT, "r");
#else
    return append ? open_append_file(path, 0644) : fopen(path, "r");
#endif
}

static void install_log(const char *format, ...) {
    char ts[64];
    struct tm now;
#ifdef _WIN32
    FILE *f = open_admin_file(log_path, FILE_APPEND_DATA, FILE_SHARE_READ, OPEN_ALWAYS, _O_APPEND | _O_TEXT, "a");
    time_t tv;
    time(&tv);
    localtime_s(&now, &tv);
#else
    FILE *f = open_append_file(log_path, 0600);
    struct timeval tv;
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &now);
#endif
    strftime(ts, sizeof(ts) - 1, "%Y-%m-%d %H:%M:%S", &now);
    if (f != NULL) {
        va_list args;
        fprintf(f, "%s  ", ts);
        va_start(args, format);
        vfprintf(f, format, args);
        va_end(args);
        fprintf(f, "\n");
        fclose(f);
    }
}

static am_bool_t prepare_instance_parent(am_bool_t change_owner) {
    if (am_make_instance_path(instance_path, change_owner, install_log) != 0) {
        fprintf(stderr, "\nCould not create the instances directory %s.\n", instance_path);
        return AM_FALSE;
    }
#ifdef _WIN32
    return validate_instance_parent(AM_FALSE);
#else
    return AM_TRUE;
#endif
}

#ifdef _WIN32

static DWORD old_mode;
static HANDLE cons_handle;
static BOOL exit_handler(DWORD s)
#else

static void exit_handler(int s)
#endif
{
    install_log("installation aborted");
    fprintf(stdout, "\n");
#ifdef _WIN32
    switch (s) {
        case CTRL_BREAK_EVENT:
        case CTRL_C_EVENT:
        {
            fflush(stdout);
            SetConsoleMode(cons_handle, old_mode);
            ExitProcess(-1);
        }
        default: break;
    }
    return TRUE;
#else
    exit(EXIT_FAILURE);
#endif
}

static char *prompt_and_read(const char *p) {
    char *r;
    printf("%s ", p);
#define USER_INPUT_BUFFER_SIZE 256 
    if ((r = malloc(USER_INPUT_BUFFER_SIZE + 1)) == NULL) {
        fprintf(stderr, "error: out of memory\n");
        am_net_options_delete(&net_options);
        exit(EXIT_FAILURE);
    }
    if (fgets(r, USER_INPUT_BUFFER_SIZE, stdin) == NULL) {
        free(r);
        return NULL;
    }
    trim(r, '\n');
    trim(r, '\r');
    trim(r, ' ');
    return r;
}

static void password_decrypt(int argc, char **argv) {
    if (argc == 4) {
        char *key = argv[2];
        char *password = strdup(argv[3]);
        if (decrypt_password(key, &password) > 0) {
            fprintf(stdout, "\nPassword value: %s\n\n", password);
        } else {
            exit_status = EXIT_FAILURE;
        }
        am_free(password);
    }
}

static void password_encrypt(int argc, char **argv) {
    if (argc == 4) {
        char *key = argv[2];
        char *password = strdup(argv[3]);
        if (encrypt_password(key, &password) > 0) {
            fprintf(stdout, "\nEncrypted password value: %s\n\n", password);
        } else {
            fprintf(stdout, "\nError encrypting password - invalid arguments.\n\n");
            exit_status = EXIT_FAILURE;
        }
        am_free(password);
    }
}

static void generate_key(int argc, char **argv) {
    char *encoded = NULL, key[37];
    size_t sz = 16; /* limit the number of random characters in a key */
    uuid(key, sizeof(key));
    encoded = base64_encode(key, &sz);
    fprintf(stdout, "\nEncryption key value: %s\n\n", encoded);
    am_free(encoded);
}

static am_bool_t validate_os_version() {
#ifdef _WIN32
    OSVERSIONINFOEXA osvi = {
        sizeof (osvi), 0, 0, 0, 0, { 0 }, 0, 0
    };
    DWORDLONG const mask = VerSetConditionMask(
            VerSetConditionMask(
            VerSetConditionMask(
            0, VER_MAJORVERSION, VER_GREATER_EQUAL),
            VER_MINORVERSION, VER_GREATER_EQUAL),
            VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL);
    osvi.dwMajorVersion = HIBYTE(_WIN32_WINNT_WIN7);
    osvi.dwMinorVersion = LOBYTE(_WIN32_WINNT_WIN7);
    osvi.wServicePackMajor = 0;
    
    return VerifyVersionInfoA(&osvi, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, mask) != FALSE;
#else
    return AM_TRUE;
#endif
}

static char *bytes_to_size(uint64_t value) {
    static char res[256];
    uint64_t rem = 0, bytes = value;
    size_t div = 0;
    static const char *sizes[] = {" bytes", "KB", "MB", "GB", "TB", "PB"};

    while (bytes >= 1024 && div < ARRAY_SIZE(sizes)) {
        rem = (bytes % 1024);
        div++;
        bytes /= 1024;
    }

    snprintf(res, sizeof (res), "%.1f%s", (float) bytes + (float) rem / 1024.0, sizes[div]);
    return res;
}

static int check_system_resources(int report) {
    uint64_t max_size, sys_size, disk_size, total_disk_size = 0;
    uint64_t log_buffer_size = get_log_buffer_size();
    disk_size = get_disk_free_space(
#ifdef _WIN32
            app_path
#elif defined(LINUX)
            "/dev/shm/"
#elif defined(__sun)   
            "/tmp/"
#else
            "/"
#endif
            , &total_disk_size);

    sys_size = get_total_system_memory();
    max_size = sys_size / 4; /* max size for a segment */
    if (max_size > MAX_CACHE_MEMORY_SZ) {
        max_size = MAX_CACHE_MEMORY_SZ;
    }

    if (report) {
        fprintf(stdout, "System Resources:\n");
        fprintf(stdout, " total memory size: %s\n", bytes_to_size(sys_size));
        fprintf(stdout, " pre-allocated session/policy cache size: %s\n", bytes_to_size(max_size));
        fprintf(stdout, " log buffer size: %s\n", bytes_to_size(log_buffer_size));
        fprintf(stdout, " min audit log buffer size: 2MB, max %s\n", bytes_to_size(AM_SHARED_MAX_SIZE));
#if defined(LINUX) || defined(__sun)
#define VOL_NAME "(tmpfs/swap) "
#else
#define VOL_NAME ""
#endif        
        fprintf(stdout, " total disk "VOL_NAME"size: %s\n", bytes_to_size(total_disk_size));
        fprintf(stdout, " free disk "VOL_NAME"space size: %s\n", bytes_to_size(disk_size));
    }
    
    if (report && (max_size + log_buffer_size + AM_SHARED_MAX_SIZE) < disk_size) {
        fprintf(stdout, "\nSystem contains sufficient resources (with remote audit log feature enabled).\n\n");
    } else if (report && (max_size + log_buffer_size) < disk_size) {
        fprintf(stdout, "\nSystem contains sufficient resources (with remote audit log feature disabled).\n\n");
    } else if (report) {
        fprintf(stderr, "\nWarning! System does not contain sufficient resources.\n\n");
    }
        
    if ((max_size + log_buffer_size) > disk_size) {
        return AM_ENOSPC;
    }
    return AM_SUCCESS;
}

static void show_version(int argc, char **argv) {
    static const char *server_version =
#ifdef SERVER_VERSION
            SERVER_VERSION;
#else
            "";
#endif
    fprintf(stdout, "\n%s for %s Server %s\n", DESCRIPTION,
            am_container_str(instance_type), server_version);
    fprintf(stdout, " Version: %s\n", VERSION);
    fprintf(stdout, " %s\n", VERSION_VCS);
    fprintf(stdout, " Build machine: %s\n", BUILD_MACHINE);
    fprintf(stdout, " Build date: %s %s\n\n", __DATE__, __TIME__);
    check_system_resources(AM_TRUE);
}

#ifndef _WIN32
static am_bool_t nginx_path_valid(const char *path) {
    const unsigned char *p;
    if (!ISVALID(path) || strlen(path) >= AM_URI_SIZE) return AM_FALSE;
    for (p = (const unsigned char *) path; *p; p++) {
        if (iscntrl(*p)) return AM_FALSE;
    }
    return AM_TRUE;
}

static am_bool_t nginx_configuration_path(const char *path, char *resolved) {
    struct stat st;
    char *full_path;
    am_bool_t valid;

    if (!nginx_path_valid(path)) {
        fprintf(stderr, "\nEnter a valid path to the nginx configuration file.\n");
        return AM_FALSE;
    }
    full_path = realpath(path, NULL);
    valid = nginx_path_valid(full_path) && stat(full_path, &st) == 0 &&
            S_ISREG(st.st_mode) && access(full_path, R_OK) == 0;
    if (valid) {
        strcpy(resolved, full_path);
        install_log("server configuration file %s", resolved);
    } else {
        fprintf(stderr, "\nError reading nginx configuration file %s.\n", path);
        install_log("nginx configuration file %s is not a readable regular file", path);
    }
    am_free(full_path);
    return valid;
}

static int resolve_nginx_instance_directory(const char *path, char **resolved) {
    *resolved = realpath(path, NULL);
    if (*resolved == NULL) {
        fprintf(stderr, "\nCould not resolve the nginx agent instance directory %s (%s).\n",
                path, strerror(errno));
        return AM_FILE_ERROR;
    }
    if (strlen(*resolved) + sizeof (AGENT_CONF_SUFFIX) > AM_BOOTSTRAP_PATH_SIZE) {
        fprintf(stderr, "\nThe nginx agent bootstrap path exceeds %u bytes. Use a shorter installation path.\n",
                (unsigned) AM_BOOTSTRAP_PATH_SIZE - 1);
        return AM_EINVAL;
    }
    if (!nginx_path_valid(*resolved) || strchr(*resolved, '\\') != NULL) {
        fprintf(stderr, "\nThe nginx agent instance directory cannot contain control characters or backslashes.\n");
        return AM_EINVAL;
    }
    return AM_SUCCESS;
}

static void print_nginx_directive(const char *directive, const char *path, const char *suffix) {
    fprintf(stdout, "    %s \"", directive);
    for (; *path; path++) {
        if (*path == '"' || *path == '\\') fputc('\\', stdout);
        fputc(*path, stdout);
    }
    fprintf(stdout, "%s\";\n", suffix);
}
#endif

static const char instance_whitespace[] = " \t\r\n\v\f";
#define INSTANCE_LINE_SIZE (AM_PATH_SIZE + 2 * AM_URI_SIZE + 2)
#define LEGACY_INSTANCE_LINE_SIZE (AM_PATH_SIZE * 3 + 2)

/* Preserve the newline and pass invalid lines through the inventory rewrite. */
static int read_instance_line(FILE *file, char *buffer, size_t capacity, FILE *unparsed) {
    size_t size = 0;
    am_bool_t valid = AM_TRUE;
    int ch;

    while ((ch = fgetc(file)) != EOF && ch != '\n') {
        if (valid && (ch == '\0' || size == capacity - 2)) {
            if (unparsed != NULL && fwrite(buffer, 1, size, unparsed) != size) return -1;
            valid = AM_FALSE;
        }
        if (valid) {
            buffer[size++] = (char) ch;
        } else if (unparsed != NULL && fputc(ch, unparsed) == EOF) {
            return -1;
        }
    }
    if (ch == EOF && (ferror(file) || (valid && size == 0))) return -1;
    if (!valid) {
        if (ch == '\n' && unparsed != NULL && fputc(ch, unparsed) == EOF) return -1;
        return 0;
    }
    if (ch == '\n') buffer[size++] = (char) ch;
    buffer[size] = '\0';
    return (int) size;
}

static int am_read_instances(const char *path, struct am_conf_entry **list) {
    int ret = 0, size;
    char buff[INSTANCE_LINE_SIZE];
    /* nginx records use tabs so the two paths can contain spaces. */
    const char *delimiters = instance_type == AM_I_NGINX ? "\t\n" : instance_whitespace;
    size_t path_limit = instance_type == AM_I_NGINX ? AM_URI_SIZE : AM_PATH_SIZE;
    size_t line_limit = instance_type == AM_I_NGINX ? sizeof(buff) : LEGACY_INSTANCE_LINE_SIZE;
    FILE *fin = open_instance_inventory(path, AM_FALSE);
    if (fin == NULL) {
#ifdef _WIN32
        DWORD status = GetLastError();
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return 0;
#else
        if (errno == ENOENT) return 0;
#endif
        return AM_FILE_ERROR;
    }

    while ((size = read_instance_line(fin, buff, line_limit, NULL)) >= 0) {
        char *next = NULL;
        char *name, *config_path, *web;
        struct am_conf_entry *entry;

        if (size == 0 || buff[0] == '#') {
            continue;
        }

        name = strtok_r(buff, delimiters, &next);
        config_path = name == NULL ? NULL : strtok_r(NULL, delimiters, &next);
        web = config_path == NULL ? NULL : strtok_r(NULL, delimiters, &next);
        if (web == NULL || strlen(name) >= AM_PATH_SIZE ||
                strlen(config_path) >= path_limit || strlen(web) >= path_limit) {
            continue;
        }
        entry = malloc(sizeof (*entry));
        if (entry == NULL) {
            ret = AM_ENOMEM;
            break;
        }
        snprintf(entry->name, sizeof (entry->name), "%s", name);
        snprintf(entry->path, sizeof (entry->path), "%s", config_path);
        snprintf(entry->web, sizeof (entry->web), "%s", web);
        entry->next = NULL;
        AM_LIST_INSERT(*list, entry);
        ret++;
    }
    if (ferror(fin)) ret = AM_FILE_ERROR;
    fclose(fin);
    return ret;
}

static FILE *open_edit_file(const char *path, char **name) {
    FILE *stream;
#ifndef _WIN32
    int fd;
#endif

#ifdef _WIN32
    const char *leaf = PathFindFileNameA(path);
    char id[37];
    uuid(id, sizeof(id));
    am_asprintf(name, "%.*s.am%.8s", (int) (leaf - path), path, id);
#else
    const char *slash = strrchr(path, '/');
    int directory_size = slash == NULL ? 0 : (int) (slash - path + 1);
    am_asprintf(name, "%.*s.amXXXXXX", directory_size, path);
#endif
    if (*name == NULL) return NULL;
#ifdef _WIN32
    stream = open_admin_file(*name, GENERIC_WRITE, FILE_SHARE_READ, CREATE_NEW, _O_WRONLY | _O_TEXT, "w");
#else
    fd = mkstemp(*name);
    stream = fd == -1 ? NULL : fdopen(fd, "w");
    if (fd != -1 && stream == NULL) {
        close(fd);
        am_delete_file(*name);
    }
#endif
    if (stream == NULL) RESET_INPUT_STRING(*name);
    return stream;
}

static int replace_edited_file(const char *path, const char *edit) {
#ifdef _WIN32
    char *backup = strdup(edit);
    int status = AM_FILE_ERROR;

    if (backup == NULL) return AM_ENOMEM;
    PathFindFileNameA(backup)[2] = 'b';
    if (GetFileAttributesA(backup) != INVALID_FILE_ATTRIBUTES) {
        free(backup);
        return AM_FILE_ERROR;
    }
    /* ReplaceFile preserves the destination's DACL and file streams. */
    if (ReplaceFileA(path, edit, backup, 0, NULL, NULL)) {
        am_delete_file(backup);
        status = AM_SUCCESS;
    } else {
        DWORD error = GetLastError();
        if (error == ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 &&
                !MoveFileExA(backup, path, MOVEFILE_WRITE_THROUGH)) {
            fprintf(stderr, "\nCould not restore %s. The backup is at %s.\n", path, backup);
        }
        fprintf(stderr, "\nCould not replace %s (Windows error: %lu).\n", path, (unsigned long) error);
    }
    free(backup);
    return status;
#else
    return copy_file(edit, path);
#endif
}

static am_bool_t is_agent_directive(const char *line) {
    return strstr(line, "LoadModule amagent_module") != NULL || strstr(line, "AmAgent ") != NULL ||
            strstr(line, "AmAgentConf ") != NULL || strstr(line, "AmAgentId ") != NULL;
}

static int copy_inventory_without_instance(FILE *input, FILE *output, const char *name) {
    char line[INSTANCE_LINE_SIZE];
    size_t line_limit = instance_type == AM_I_NGINX ? sizeof(line) : LEGACY_INSTANCE_LINE_SIZE;
    size_t name_len = strlen(name);
    am_bool_t removed = AM_FALSE;
    int size;

    while ((size = read_instance_line(input, line, line_limit, output)) >= 0) {
        const char *token;
        if (size == 0) continue;
        token = line + strspn(line, instance_whitespace);
        if (line[0] != '#' && strcspn(token, instance_whitespace) == name_len &&
                memcmp(token, name, name_len) == 0) {
            removed = AM_TRUE;
        } else if (fwrite(line, 1, (size_t) size, output) != (size_t) size) {
            return AM_FILE_ERROR;
        }
    }
    if (ferror(input) || ferror(output)) return AM_FILE_ERROR;
    return removed ? AM_SUCCESS : AM_NOT_FOUND;
}

/* The caller holds the inventory lock when removing an inventory entry. */
static int am_cleanup_instance(const char *path, const char *name) {
    char *edit = NULL;
    FILE *input, *output;
    int status = AM_FILE_ERROR;
    am_bool_t inventory = name != NULL;

    input = inventory ? open_instance_inventory(path, AM_FALSE) : fopen(path, "r");
    output = input == NULL ? NULL : open_edit_file(path, &edit);
    if (output != NULL) {
        if (inventory) {
            status = copy_inventory_without_instance(input, output, name);
        } else {
            char line[AM_PATH_SIZE * 3];
            status = AM_SUCCESS;
            while (fgets(line, sizeof(line), input) != NULL) {
                if (!is_agent_directive(line) && fputs(line, output) == EOF) {
                    status = AM_FILE_ERROR;
                    break;
                }
            }
            if (ferror(input)) status = AM_FILE_ERROR;
        }
        if (fclose(output) != 0) status = AM_FILE_ERROR;
    }
    if (input != NULL && fclose(input) != 0) status = AM_FILE_ERROR;
    if (edit != NULL) {
        if (status == AM_SUCCESS) status = replace_edited_file(path, edit);
        am_delete_file(edit);
        free(edit);
    }
    return status;
}

static am_bool_t report_configuration_update(const char *path, int status) {
    if (status == AM_SUCCESS) return AM_TRUE;
    fprintf(stderr, "\nFailed to update configuration %s (%s).\n", path, am_strerror(status));
    exit_status = EXIT_FAILURE;
    return AM_FALSE;
}

static am_bool_t remove_instance_configuration(const char *path, const char *name) {
    return report_configuration_update(path, am_cleanup_instance(path, name));
}

static am_bool_t remove_instance_directory(const char *path) {
    int status = am_delete_directory(path);
    if (status == 0) return AM_TRUE;
#ifdef _WIN32
    if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return AM_TRUE;
    }
#else
    status = errno;
    if (status == ENOENT) return AM_TRUE;
#endif
    fprintf(stderr, "\nFailed to remove instance directory %s (error: %d).\n", path, status);
    exit_status = EXIT_FAILURE;
    return AM_FALSE;
}

static void remove_obsolete_properties(property_map_t* property_map) {
    const char** p;
    for (p = agent_4x_obsolete_properties; *p; p++) {
        if (property_map_remove_key(property_map, *p)) {
            install_log("removing obsolete property %s", *p);
        }
    }
}

/**
 * @param status For IIS
 * @param web_conf_path The server configuration file, site ID, or module directory
 * @param openam_url The URL of OpenAM
 * @param agent_realm The realm of the agent
 * @param agent_url The URL of the agent
 * @param agent_user The user the agent runs as
 * @param agent_password The password of the agent
 * @param uid The uid of the user specified by "User" in the conf.d file in the case of Apache
 * @param gid The gid of the group specified by "Group" in the conf.d file in the case of Apache
 */
/* The caller holds the inventory lock through configuration and any rollback. */
static int append_instance_configuration(const char *name, const char *path, const char *web) {
    FILE *stream = open_instance_inventory(instance_config, AM_TRUE);
    int rollback_fd, written, status, restore_status = 0;

    if (stream == NULL) return AM_FILE_ERROR;

    /* Keep a descriptor for the same file after fclose flushes and closes the stream. */
#ifdef _WIN32
    int fd = _fileno(stream);
    int64_t original_size = _filelengthi64(fd);
    rollback_fd = original_size < 0 ? -1 : _dup(fd);
#else
    int fd = fileno(stream);
    off_t original_size = lseek(fd, 0, SEEK_END);
    rollback_fd = original_size < 0 ? -1 : dup(fd);
#endif
    if (rollback_fd == -1) {
        fclose(stream);
        return AM_FILE_ERROR;
    }

    written = fprintf(stream, instance_type == AM_I_NGINX ? "%s\t%s\t%s\n" : "%s %s %s\n",
            name, path, web);
    status = fclose(stream) == 0 && written >= 0 ? AM_SUCCESS : AM_FILE_ERROR;
#ifdef _WIN32
    if (status != AM_SUCCESS) restore_status = _chsize_s(rollback_fd, original_size);
    _close(rollback_fd);
#else
    if (status != AM_SUCCESS) restore_status = ftruncate(rollback_fd, original_size);
    close(rollback_fd);
#endif
    if (restore_status != 0) {
        fprintf(stderr, "\nCould not restore the instance inventory %s after a failed append.\n", instance_config);
    }
    return status;
}

static int create_agent_instance(int status,
                                 const char* web_conf_path,
                                 const char* openam_url,
                                 const char* agent_realm,
                                 const char* agent_url,
                                 const char* agent_user,
                                 const char* agent_password,
                                 uid_t* uid,
                                 gid_t* gid,
                                 property_map_t* property_map) {

    FILE* f = NULL;
    FILE *lock;
    int rv = AM_ERROR;
    am_bool_t registered = AM_FALSE;
    char* created_name_path = NULL;
    char* created_name_simple = NULL;
    char *resolved_instance_path = NULL;
    const char *configuration_directory;
    
    char* agent_conf_template = NULL;
    size_t agent_conf_template_sz = 0;
    
    char* agent_conf_content = NULL;
    size_t agent_conf_sz = 0;
    
    if (!prepare_instance_parent(uid != NULL)) return AM_FILE_ERROR;
    lock = lock_instance_inventory();
    if (lock == NULL) return AM_FILE_ERROR;

    if (am_create_agent_dir(FILE_PATH_SEP, instance_path,
                            &created_name_path, &created_name_simple,
                            uid, gid, install_log) != 0) {
        install_log("failed to create agent instance configuration directories");
        AM_FREE(created_name_path, created_name_simple);
        fclose(lock);
        return rv;
    }

    install_log("agent instance configuration directories created");
    configuration_directory = created_name_path;
    rv = AM_SUCCESS;
#ifndef _WIN32
    if (instance_type == AM_I_NGINX) {
        rv = resolve_nginx_instance_directory(created_name_path, &resolved_instance_path);
        configuration_directory = resolved_instance_path;
    }
#endif
    if (rv != AM_SUCCESS) goto cleanup;
    
    /* create agent configuration file (from a template) */
    agent_conf_template = load_file(config_template, &agent_conf_template_sz);
    if (agent_conf_template != NULL) {
        char* log_path = NULL;
        char* audit_log_path = NULL;
        char* conf_file_path = NULL;

        am_asprintf(&conf_file_path, "%s"AGENT_CONF_SUFFIX, configuration_directory);
        am_asprintf(&log_path, "%s"FILE_PATH_SEP"logs"FILE_PATH_SEP"debug"FILE_PATH_SEP, configuration_directory);
        am_asprintf(&audit_log_path, "%s"FILE_PATH_SEP"logs"FILE_PATH_SEP"audit"FILE_PATH_SEP, configuration_directory);

        do {
            struct url u;
            char* encoded;
            char* password;
            char* tmp;
            char key[37];
            size_t sz = 16;

            if (log_path == NULL || audit_log_path == NULL || conf_file_path == NULL) {
                install_log("log_path, audit_log_path or conf_file_path is NULL");
                rv = AM_ENOMEM;
                break;
            }

            /* do a search-n-replace (in memory) */
            install_log("updating %s with %s", AM_INSTALL_OPENAMURL, openam_url);
            rv = string_replace(&agent_conf_template, AM_INSTALL_OPENAMURL, openam_url, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_OPENAMURL, am_strerror(rv));
                break;
            } 

            install_log("parsing %s", agent_url);
            rv = parse_url(agent_url, &u);
            if (rv != AM_SUCCESS) {
                install_log("failed to parse_url %s, %s", agent_url, am_strerror(rv));
                break;
            }

            install_log("updating %s with %s", AM_INSTALL_AGENT_FQDN, u.host);
            rv = string_replace(&agent_conf_template, AM_INSTALL_AGENT_FQDN, u.host, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_AGENT_FQDN, am_strerror(rv));
                break;
            }

            install_log("updating %s with %s", AM_INSTALL_REALM, agent_realm);
            rv = string_replace(&agent_conf_template, AM_INSTALL_REALM, agent_realm, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_REALM, am_strerror(rv));
                break;
            }

            install_log("updating %s with %s", AM_INSTALL_AGENTURL, agent_url);
            rv = string_replace(&agent_conf_template, AM_INSTALL_AGENTURL, agent_url, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_AGENTURL, am_strerror(rv));
                break;
            }

            install_log("updating %s with %s", AM_INSTALL_AGENTURL, agent_user);
            rv = string_replace(&agent_conf_template, AM_INSTALL_AGENT, agent_user, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_AGENTURL, am_strerror(rv));
                break;
            }

            uuid(key, sizeof(key));
            encoded = base64_encode(key, &sz);
            rv = string_replace(&agent_conf_template, AM_INSTALL_KEY, encoded, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_KEY, am_strerror(rv));
                am_free(encoded);
                break;
            }

            password = strdup(agent_password);
            if (password == NULL) {
                rv = AM_ENOMEM;
                am_free(encoded);
                break;
            }

            if (encrypt_password(encoded, &password) > 0) {
                rv = string_replace(&agent_conf_template, AM_INSTALL_PASSWORD, password, &agent_conf_template_sz);
                if (rv != AM_SUCCESS) {
                    install_log("failed to update %s, %s", AM_INSTALL_PASSWORD, am_strerror(rv));
                }
            }
            am_free(password);
            password = NULL;
            if (rv != AM_SUCCESS) {
                break;
            }

            install_log("updating %s with %s", AM_INSTALL_DEBUGPATH, log_path);
            rv = string_replace(&agent_conf_template, AM_INSTALL_DEBUGPATH, log_path, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_DEBUGPATH, am_strerror(rv));
                break;
            }

            install_log("updating %s with %s", AM_INSTALL_AUDITPATH, audit_log_path);
            rv = string_replace(&agent_conf_template, AM_INSTALL_AUDITPATH, audit_log_path, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update agent configuration template file %s (%s)",
                        config_template, am_strerror(rv));
                break;
            }
            
            install_log("updating %s with %s", AM_INSTALL_PDP_PATH, log_path_dir);
            rv = string_replace(&agent_conf_template, AM_INSTALL_PDP_PATH, log_path_dir, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_PDP_PATH, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.cert_key_file)) {
                tmp = net_options.cert_key_file;
                install_log("updating %s with %s", AM_INSTALL_SSL_KEY, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_SSL_KEY);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_KEY, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_SSL_KEY, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.cert_file)) {
                tmp = net_options.cert_file;
                install_log("updating %s with %s", AM_INSTALL_SSL_CERT, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_SSL_CERT);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_CERT, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_SSL_CERT, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.cert_ca_file)) {
                tmp = net_options.cert_ca_file;
                install_log("updating %s with %s", AM_INSTALL_SSL_CA, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_SSL_CA);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_CA, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_SSL_CA, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.ciphers)) {
                tmp = net_options.ciphers;
                install_log("updating %s with %s", AM_INSTALL_SSL_CIPHERS, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_SSL_CIPHERS);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_CIPHERS, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_SSL_CIPHERS, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.tls_opts)) {
                tmp = net_options.tls_opts;
                install_log("updating %s with %s", AM_INSTALL_SSL_OPTIONS, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_SSL_OPTIONS);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_OPTIONS, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_SSL_OPTIONS, am_strerror(rv));
                break;
            }

            if (net_options.secure_channel_disable) {
                tmp = "true";
                install_log("updating %s with %s", AM_INSTALL_SSL_SCHANNEL, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_SSL_SCHANNEL);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_SCHANNEL, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_SSL_SCHANNEL, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.cert_key_pass)) {
                password = strdup(net_options.cert_key_pass);
                if (password == NULL) {
                    rv = AM_ENOMEM;
                    break;
                }

                if (encrypt_password(encoded, &password) > 0) {
                    rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_KEY_PASSWORD, password, &agent_conf_template_sz);
                    if (rv != AM_SUCCESS) {
                        install_log("failed to update %s, %s", AM_INSTALL_SSL_KEY_PASSWORD, am_strerror(rv));
                    }
                }
                am_free(password);
                password = NULL;
                if (rv != AM_SUCCESS) {
                    break;
                }
            } else {
                install_log("cleaning up %s", AM_INSTALL_SSL_KEY_PASSWORD);
                rv = string_replace(&agent_conf_template, AM_INSTALL_SSL_KEY_PASSWORD, AM_SPACE_CHAR, &agent_conf_template_sz);
                if (rv != AM_SUCCESS) {
                    install_log("failed to update %s, %s", AM_INSTALL_SSL_KEY_PASSWORD, am_strerror(rv));
                    break;
                }
            }
            
            /* update forward-proxy configuration */
            if (ISVALID(net_options.proxy_host)) {
                tmp = net_options.proxy_host;
                install_log("updating %s with %s", AM_INSTALL_PROXY_HOST, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_PROXY_HOST);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_PROXY_HOST, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_PROXY_HOST, am_strerror(rv));
                break;
            }

            if (ISVALID(net_options.proxy_user)) {
                tmp = net_options.proxy_user;
                install_log("updating %s with %s", AM_INSTALL_PROXY_USER, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_PROXY_USER);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_PROXY_USER, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_PROXY_USER, am_strerror(rv));
                break;
            }

            if (net_options.proxy_port) {
                char port_string[32];
                snprintf(port_string, sizeof (port_string), "%d", net_options.proxy_port);
                tmp = port_string;
                install_log("updating %s with %s", AM_INSTALL_PROXY_PORT, tmp);
            } else {
                tmp = AM_SPACE_CHAR;
                install_log("cleaning up %s", AM_INSTALL_PROXY_PORT);
            }
            rv = string_replace(&agent_conf_template, AM_INSTALL_PROXY_PORT, tmp, &agent_conf_template_sz);
            if (rv != AM_SUCCESS) {
                install_log("failed to update %s, %s", AM_INSTALL_PROXY_PORT, am_strerror(rv));
                break;
            }
            
            if (ISVALID(net_options.proxy_password)) {
                password = strdup(net_options.proxy_password);
                if (password == NULL) {
                    rv = AM_ENOMEM;
                    break;
                }

                if (encrypt_password(encoded, &password) > 0) {
                    rv = string_replace(&agent_conf_template, AM_INSTALL_PROXY_PASSWORD, password, &agent_conf_template_sz);
                    if (rv != AM_SUCCESS) {
                        install_log("failed to update %s, %s", AM_INSTALL_PROXY_PASSWORD, am_strerror(rv));
                    }
                }
                am_free(password);
                am_free(encoded);
                encoded = NULL;
                password = NULL;
                if (rv != AM_SUCCESS) {
                    break;
                }
            } else {
                am_free(encoded);
                install_log("cleaning up %s", AM_INSTALL_PROXY_PASSWORD);
                rv = string_replace(&agent_conf_template, AM_INSTALL_PROXY_PASSWORD, AM_SPACE_CHAR, &agent_conf_template_sz);
                if (rv != AM_SUCCESS) {
                    install_log("failed to update %s, %s", AM_INSTALL_PROXY_PASSWORD, am_strerror(rv));
                    break;
                }
            }
  
            /* remove obsolete properties */
            remove_obsolete_properties(property_map);
            
            /* add updated template to the property map */
            property_map_parse(property_map, "agent 4.0 config", AM_FALSE, install_log, agent_conf_template, agent_conf_template_sz);

            /* generate file content from resulting map */
            agent_conf_content = property_map_write_to_buffer(property_map, &agent_conf_sz);
            if (!ISVALID(agent_conf_content)) {
                install_log("failed to build agent configuration file content");
                rv = AM_ENOMEM;
                break;
            }
            
            /* write an updated template to the agent configuration file */
            install_log("writing configuration to %s", conf_file_path);
            if (write_file(conf_file_path, agent_conf_content, agent_conf_sz) > 0) {
#ifndef _WIN32
                if (instance_type == AM_I_APACHE && uid != NULL && gid != NULL) {
                    /* update agent instance configuration file owner */
                    if (chown(conf_file_path, *uid, *gid) != 0) {
                        install_log("failed to change file %s owner to %d:%d (error: %d)",
                                conf_file_path, *uid, *gid, errno);
                    }
                    /* update global log folder owner */
                    if (chown(log_path_dir, *uid, *gid) != 0) {
                        install_log("failed to change directory %s owner to %d:%d (error: %d)",
                                log_path_dir, *uid, *gid, errno);
                    }
                }
#endif
                rv = AM_SUCCESS;
            } else {
                install_log("failed to write agent configuration to %s", conf_file_path);
                rv = AM_FILE_ERROR;
            }
            am_free(agent_conf_content);

        } while (0);

        AM_FREE(conf_file_path, log_path, audit_log_path, agent_conf_template);
    } else {
        install_log("failed to open agent configuration template file %s", config_template);
        rv = AM_ENOMEM;
    }

    if (rv == AM_SUCCESS) {
        rv = append_instance_configuration(created_name_simple, configuration_directory, web_conf_path);
        if (rv == AM_SUCCESS) {
            registered = AM_TRUE;
            install_log("agent instance configuration updated");
        } else {
            install_log("failed to update agent instance configuration file %s", instance_config);
        }
    }

    /* container specific updates */
    switch (instance_type) {
#ifndef _WIN32
        case AM_I_NGINX:
            if (rv == AM_SUCCESS) {
                fprintf(stdout, "\nLoad the module once in the main context of %s before the http block:\n",
                        web_conf_path);
                print_nginx_directive("load_module", app_path, NGINX_MODULE_PATH);
                fprintf(stdout, "\nAdd these directives in the http, server or location block to protect:\n"
                        "    openam_agent on;\n");
                print_nginx_directive("openam_agent_configuration", configuration_directory, AGENT_CONF_SUFFIX);
                fprintf(stdout, "\nGive the nginx worker access to read agent.conf and write to the instance logs\n"
                        "and the package log directory. Test the configuration with nginx -t and reload nginx.\n");
            }
            break;
#endif
        case AM_I_APACHE: {
            if (rv == AM_SUCCESS && copy_file(web_conf_path, NULL) == AM_SUCCESS) {
                /* update Apache httpd.conf (global context only) */
                f = fopen(web_conf_path, "a");
                if (f != NULL) {
                    fprintf(f, "\n\nLoadModule amagent_module %s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"mod_openam."LIB_FILE_EXT"\n"
                            "AmAgent On\n"
                            "AmAgentConf %s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf\n\n",
                            app_path, created_name_path);
                    fclose(f);
                    install_log("webserver configuration %s updated", web_conf_path);
                }
            } else {
                install_log("failed to create a backup copy of %s", web_conf_path);
                rv = AM_FILE_ERROR;
            }
            break;
        }
        case AM_I_IIS: {
            if (rv != AM_SUCCESS) break;
            if (status == ADMIN_IIS_MOD_NONE || status == ADMIN_IIS_MOD_ERROR) {
                char schema_file[AM_URI_SIZE];
                char lib_file_prefix[AM_URI_SIZE];
                snprintf(schema_file, sizeof (schema_file),
                        "%s.."FILE_PATH_SEP"config"FILE_PATH_SEP"mod_iis_openam_schema.xml",
                        app_path);
                /* install_module will use this prefix to add both 32 and 64 bit module versions */
                snprintf(lib_file_prefix, sizeof (lib_file_prefix),
                        "%s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"mod_iis_openam_", app_path);

                /* need to add modules to global configuration first */
                if (install_module(lib_file_prefix, schema_file) == 0) {
                    rv = AM_ERROR;
                } else {
                    install_log("webserver site global configuration updated");
                }
            } else {
                rv = status == ADMIN_IIS_MOD_GLOBAL ? AM_SUCCESS : AM_ERROR;
            }
            
            if (rv == AM_SUCCESS) {
                /* Grant the site's pools access to this agent instance. */
                rv = add_directory_acl((char *) web_conf_path, created_name_path, NULL, AM_FALSE);
                install_log("agent instance directory %s ACL (site %s) update status: %s", created_name_path,
                        web_conf_path, am_strerror(rv));
            }

            if (rv == AM_SUCCESS) {
                /* add read/write ACL to the agent log directory */
                rv = add_directory_acl((char *) web_conf_path, (char *) log_path_dir, NULL, AM_TRUE);
                install_log("agent log directory %s ACL (site %s) update status: %s", log_path_dir,
                        web_conf_path, am_strerror(rv));
            }
            
            if (rv == AM_SUCCESS) {
                char iis_instc_file[AM_URI_SIZE];
                snprintf(iis_instc_file, sizeof(iis_instc_file),
                        "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf",
                        created_name_path);
                
                /* module is already loaded in global configuration */
                if (enable_module(web_conf_path, iis_instc_file) == 0) {
                    rv = AM_ERROR;
                } else {
                    install_log("webserver site %s configuration updated", web_conf_path);
                }
            }
            break;
        }
        case AM_I_VARNISH: {
#ifndef _WIN32
            if (rv == AM_SUCCESS) {
                char vmod_path[AM_URI_SIZE];
                char instance_type_mod[AM_URI_SIZE];
                char instance_conf_file[AM_URI_SIZE];
                snprintf(vmod_path, sizeof (vmod_path),
                        "%s"FILE_PATH_SEP"libvmod_am."LIB_FILE_EXT, web_conf_path);
                snprintf(instance_type_mod, sizeof (instance_type_mod),
                        "%s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"libvmod_am."LIB_FILE_EXT, app_path);
                snprintf(instance_conf_file, sizeof (instance_conf_file),
                        "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf",
                        created_name_path);

                /* cleanup existing vmods directory */
                if (file_exists(vmod_path) && unlink(vmod_path) != 0) {
                    install_log("failed to unlink %s (error: %d)", vmod_path, errno);
                }

                /* add agent (softlink) to vmods directory */
                rv = symlink(instance_type_mod, vmod_path);
                if (rv == 0) {
                    install_log("webserver vmods directory %s updated", web_conf_path);
                } else {
                    install_log("failed to update vmods directory %s (error: %d)", web_conf_path, errno);
                    rv = AM_ERROR;
                }

                if (rv == AM_SUCCESS) {
                    size_t vcl_template_sz = 0;

                    /* load instance vcl template */
                    char *vcl_template = load_file(instance_config_template, &vcl_template_sz);
                    if (vcl_template != NULL) {
                        install_log("updating %s", AM_INSTALL_CONF_PATH);

                        /* update instance vcl template */
                        rv = string_replace(&vcl_template, AM_INSTALL_CONF_PATH, instance_conf_file, &vcl_template_sz);
                        if (rv != AM_SUCCESS) {
                            install_log("failed to update instance vcl template %s (error: %s)",
                                    instance_config_template, am_strerror(rv));
                            rv = AM_ERROR;
                        } else {
                            char vcl_file[AM_URI_SIZE];

                            /* save instance vcl template to a file */
                            snprintf(vcl_file, sizeof (vcl_file),
                                    "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.vcl", created_name_path);
                            install_log("writing vcl configuration to %s", vcl_file);
                            if (write_file(vcl_file, vcl_template, vcl_template_sz) > 0) {
                                rv = AM_SUCCESS;
                            } else {
                                install_log("failed to write agent vcl configuration to %s", vcl_file);
                                rv = AM_ERROR;
                            }
                        }
                    }
                }
            }
#else
            install_log("unsupported platform");
            rv = AM_ERROR;
#endif
            break;
        }
        default: {
            install_log("unknown installation instance type %d", instance_type);
            break;
        }
    }

cleanup:
    /* Keep the inventory entry available for a retry if directory removal fails. */
    if (rv != AM_SUCCESS) {
        install_log("cleaning up agent configuration and directory %s", created_name_path);
        if (remove_instance_directory(created_name_path) && registered) {
            remove_instance_configuration(instance_config, created_name_simple);
        }
    }

    AM_FREE(created_name_path, created_name_simple, resolved_instance_path);
    fclose(lock);
    return rv;
}


/**
 * Check if the user wants to quit and if so, let them quit.
 */
static void check_if_quit_wanted(char* input) {
    if (ISVALID(input) && strcasecmp(input, "q") == 0) {
        free(input);
        install_log("installation exit because user typed \"q\" for input");
        am_net_options_delete(&net_options);
        exit(EXIT_FAILURE);
    }
}

static am_bool_t get_yes_or_no(char * prompt, am_bool_t *response) {
    am_bool_t valid_response = AM_TRUE;
    char * input = prompt_and_read(prompt);
    check_if_quit_wanted(input);
    
    if (! ISVALID(input)) {
        *response = AM_TRUE;
    } else if (strcasecmp(input, "yes") == 0) {
        *response = AM_TRUE;
    } else if (strcasecmp(input, "no") == 0) {
        *response = AM_FALSE;
    } else {
        valid_response = AM_FALSE;
    }
    
    am_free(input);
    return valid_response;
}

/**
 * Get confirmation of a property setting
 */
static am_bool_t get_confirmation(const char *fmt, ...) {
    am_bool_t response = AM_TRUE, valid_response = AM_FALSE;
    
    do {
        va_list va;
        va_start(va, fmt);
        vprintf(fmt, va);
        va_end(va);
        
        valid_response = get_yes_or_no("Confirm this setting (Yes/No, q to quit) [Yes]:", &response);
        if (!valid_response) {
            printf("Please answer yes or no\n");
        }
        
    } while (!valid_response);
    
    return response;
}


/**
 * Find the word after the specified text in the httpd conf file, read it into
 * buff and null terminate it.
 *
 * @param httpd_conf_file The entire contents of the conf file, read into a string.
 * @param target The word we're looking for.
 * @param buff The buffer we're writing into.
 * @param size Number of bytes available in buff.
 */
static void find_conf_setting(char* httpd_conf_file, char* target, char* buff, size_t size) {
    char* user = strstr(httpd_conf_file, target);
    size_t i = 0;
    if (user != NULL) {
        user += strlen(target); /* skip length of string */

        /* Skip initial spacing */
        while(*user != '\0' && *user != '\n' && *user != '#' && isspace(*user)) {
            user++;
        }
        
        /* read into buffer, until space, newline or comment */
        while(*user != '\0' && *user != '\n' && *user != '#' && !isspace(*user) && i < size) {
            buff[i++] = *user++;
        }
    }
    buff[i] = '\0';
}

/**
 * Find the line saying:
 *
 * User daemon
 *
 * (or whatever) in the httpd conf file and return the user id and group id information
 * corresponding to the user specified (if valid).  Note that httpd allows the user to be
 * specified as an integer.
 *
 * @param httpd_conf_file The entirety of the conf file, copied into a null terminated buffer
 * @param uid change where pointer points to NULL if not found, or to dynamic memory if found
 * @param gid change where pointer points to NULL if not found, or dynamic memory if found
 */
static void find_user(char *httpd_conf_file, uid_t **uid, gid_t **gid) {

    *uid = NULL;
    *gid = NULL;

#ifndef _WIN32

    char *p;
    char buff[AM_PATH_SIZE];
    struct passwd *password_entry;

    find_conf_setting(httpd_conf_file, "\nUser", buff, sizeof (buff));

    if (*buff == '\0') {
        install_log("Unable to find the \"User\" entry in the httpd.conf file, "
                "will try APACHE_RUN_USER environment variable");
        p = getenv("APACHE_RUN_USER");
        if (ISINVALID(p)) {
            return;
        }
        strncpy(buff, p, sizeof (buff) - 1);
    }

    /* does the buffer contain a number */
    am_bool_t is_numeric = AM_TRUE;
    for (p = buff; *p != '\0'; p++) {
        if (!isdigit(*p)) {
            is_numeric = AM_FALSE;
            break;
        }
    }

    if (is_numeric) {
        password_entry = getpwuid((uid_t) atol(buff));
    } else {
        password_entry = getpwnam(buff);
    }

    if (password_entry == NULL) {
        install_log("Warning: Unable to find user \"%s\" specified by \"User\" in httpd.conf", buff);
        return;
    }

    *uid = malloc(sizeof (uid_t));
    if (*uid == NULL) {
        return;
    }
    **uid = password_entry->pw_uid;
    *gid = malloc(sizeof (gid_t));
    if (*gid == NULL) {
        return;
    }
    **gid = password_entry->pw_gid;

    install_log("Found user %s, uid %d, gid %d", buff, **uid, **gid);
#endif /* _WIN32 */
}

/**
 * Find the line saying:
 *
 * Group daemon
 *
 * (or whatever) in the httpd conf file and return the group id information.
 *
 * @param httpd_conf_file The entirety of the conf file, copied into a null terminated buffer
 * @param pointer to gid_t pointer which will change if the user is found and valid
 */
static void find_group(char *httpd_conf_file, gid_t **gid) {
#ifdef _WIN32
    if (gid != NULL) {
        *gid = NULL;
    }
#else
    char *p;
    char buff[AM_PATH_SIZE];
    struct group *group_entry;

    find_conf_setting(httpd_conf_file, "\nGroup", buff, sizeof (buff));

    if (*buff == '\0') {
        install_log("Unable to find the \"Group\" entry in the httpd.conf file, "
                "will try APACHE_RUN_GROUP environment variable");
        p = getenv("APACHE_RUN_GROUP");
        if (ISINVALID(p)) {
            return;
        }
        strncpy(buff, p, sizeof (buff) - 1);
    }

    /* does the buffer contain a number */
    am_bool_t is_numeric = AM_TRUE;
    for (p = buff; *p != '\0'; p++) {
        if (!isdigit(*p)) {
            is_numeric = AM_FALSE;
            break;
        }
    }

    if (!is_numeric) {
        group_entry = getgrgid((gid_t) atol(buff));
    } else {
        group_entry = getgrnam(buff);
    }
    if (group_entry == NULL) {
        install_log("Unable to find group \"%s\" specified by \"Group\" in httpd.conf", buff);
        return;
    }
    if (*gid == NULL) {
        *gid = malloc(sizeof (gid_t));
        if (*gid == NULL) {
            return;
        }
        **gid = 0;
    }
    if (**gid == 0) {
        **gid = group_entry->gr_gid;
    }

    install_log("Found group %s, gid %d", buff, **gid);
#endif /* _WIN32 */
}

static am_bool_t license_already_accepted(void) {
#ifdef _WIN32
    struct __stat64 st;
    return _stat64(license_tracker_path, &st) == 0 && S_ISREG(st.st_mode);
#else
    struct stat st;
    return stat(license_tracker_path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

static am_bool_t record_license_acceptance(am_bool_t change_owner) {
    int fd;

    if (!prepare_instance_parent(change_owner)) return AM_FALSE;
    /* Acceptance is recorded by the existence of the marker. */
#ifdef _WIN32
    fd = _open(license_tracker_path, _O_CREAT | _O_EXCL | _O_WRONLY, _S_IREAD | _S_IWRITE);
#else
    fd = open(license_tracker_path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0660);
#endif
    if (fd == -1) return errno == EEXIST && license_already_accepted();
    return close(fd) == 0;
}

/****************************************************************************************************************/

static void install_interactive(int argc, char **argv) {
    int rv;
    int iis_status = 0;
    am_bool_t lic_accepted = AM_FALSE, record_license = AM_FALSE;
    am_bool_t validated = AM_FALSE, am_validation_skipped = AM_FALSE;
    char* input = NULL;
    char* agent_token = NULL;
    char lic_file_path[AM_URI_SIZE];
    char server_conf[AM_URI_SIZE];
    
    char* openam_url = NULL;
    char* agent_realm = NULL;
    char* agent_url = NULL;
    char* agent_user = NULL;
    char* agent_password = NULL;
    
    char* agent_password_source = NULL;

    property_map_t * property_map;
    
    uid_t* uid = NULL;
    gid_t* gid = NULL;

    /* set up console signal handler */
#ifdef _WIN32
    DWORD new_mode;
    cons_handle = GetStdHandle(STD_INPUT_HANDLE);
    if (cons_handle == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "Failed to get console handle (%d). Exiting.\n", GetLastError());
        exit_status = EXIT_FAILURE;
        return;
    }
    if (!GetConsoleMode(cons_handle, &old_mode)) {
        fprintf(stderr, "Failed to get console mode (%d). Exiting.\n", GetLastError());
        exit_status = EXIT_FAILURE;
        return;
    }
    new_mode = old_mode;
    new_mode |= (ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    if (!SetConsoleMode(cons_handle, new_mode)) {
        fprintf(stderr, "Failed to set console mode (%d). Exiting.\n", GetLastError());
        exit_status = EXIT_FAILURE;
        return;
    }
    SetConsoleCtrlHandler((PHANDLER_ROUTINE) exit_handler, TRUE);
#else
    struct sigaction sa;
    sa.sa_handler = exit_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
#endif

    memset(&server_conf[0], 0, sizeof(server_conf));

    snprintf(lic_file_path, sizeof(lic_file_path), "%s%s", app_path, LICENSE_FILE);

    install_log("%s for %s Server interactive installation", DESCRIPTION,
            am_container_str(instance_type));

    if (!license_already_accepted()) {
        /* display a license */
        char *lic_data = load_file(lic_file_path, NULL);
        if (lic_data != NULL) {
            fprintf(stdout, "Please read the following License Agreement carefully:\n\n%s\n", lic_data);
            free(lic_data);
        }
        input = prompt_and_read("Do you completely agree with all the terms and conditions \n"
                "of this License Agreement (yes/no): [no]:");
        if (ISVALID(input) && strcasecmp(input, "yes") == 0) {
            record_license = lic_accepted = AM_TRUE;
        }
        am_free(input);
    } else {
        lic_accepted = AM_TRUE;
        install_log("license was accepted earlier");
    }

    if (!lic_accepted) {
        install_log("license was not accepted");
        fprintf(stdout, "\nYou need to accept the License terms and conditions to continue.\n");
        am_net_options_delete(&net_options);
        exit(EXIT_FAILURE);
    }

    fprintf(stdout, "\n%s for %s Server interactive installation.\n\n", DESCRIPTION,
            am_container_str(instance_type));

    am_bool_t error = AM_TRUE;
    do {
        switch (instance_type) {
#ifndef _WIN32
            case AM_I_NGINX:
                input = prompt_and_read("\nEnter the path to the nginx configuration file.\n"
                        "[ q or 'ctrl+c' to exit ]\n"
                        "Configuration file:");
                if (input == NULL) {
                    install_log("installation exit");
                    exit_status = EXIT_FAILURE;
                    return;
                }
                check_if_quit_wanted(input);
                error = !nginx_configuration_path(input, server_conf);
                free(input);
                break;
#endif
            case AM_I_APACHE: {
                char *conf = NULL;

                /* Apache HTTP Server specific */

                input = prompt_and_read("\nEnter the complete path to the httpd.conf file which is used by Apache HTTP\n"
                        "Server to store its configuration.\n"
                        "[ q or 'ctrl+c' to exit ]\n"
                        "Configuration file ["APACHE_DEFAULT_CONF_FILE"]:");
                check_if_quit_wanted(input);
                if (!ISVALID(input)) {
                    am_free(input);
                    input = strdup(APACHE_DEFAULT_CONF_FILE);
                    if (input == NULL) {
                        install_log("installation exit (memory allocation error)");
                        am_net_options_delete(&net_options);
                        exit(EXIT_FAILURE);
                    }
                }

                conf = load_file(input, NULL);
                if (conf != NULL) {
                    find_user(conf, &uid, &gid);
                    find_group(conf, &gid);

                    if (strstr(conf, "LoadModule amagent_module") != NULL && strstr(conf, "#LoadModule amagent_module") == NULL) {
                        fprintf(stdout, "\nError: this server instance is already configured with %s module.\nPlease try again.\n\n", DESCRIPTION);
                        install_log("server instance %s is already configured with %s",
                                input, DESCRIPTION);
                    } else {
                        
                        /* check if httpd.conf file contains any LoadModule directive */
                        if (strstr(conf, "LoadModule") == NULL) {
                            char *lmcheck_input;

                            fprintf(stdout, "\nWarning: Apache HTTP Server configuration file %s does not "
                                    "contain any \"LoadModule\" directive.\n"
                                    "Updating this file may result in corrupt Apache HTTP Server installation and Agent failure.\n",
                                    input);
                            install_log("could not locate LoadModule configuration directive in %s", input);

                            lmcheck_input = prompt_and_read("\nDo you want to continue?\n"
                                    "[ q or 'ctrl+c' to exit ]\n"
                                    "(yes/no): [no]:");
                            
                            check_if_quit_wanted(lmcheck_input);
                            if (ISINVALID(lmcheck_input) || strcasecmp(lmcheck_input, "no") == 0) {
                                fprintf(stdout, "Exiting.\n");
                                install_log("installation exit");
                                AM_FREE(lmcheck_input, input);
                                am_net_options_delete(&net_options);
                                exit(EXIT_FAILURE);
                            }
                        }

                        strncpy(server_conf, input, sizeof (server_conf) - 1);
                        install_log("server configuration file %s", server_conf);
                        error = AM_FALSE;
                    }
                    free(conf);
                } else {
                    fprintf(stdout, "\nError: unable to load the server configuration file %s.\nPlease try again.\n\n",
                            input);
                    install_log("unable to load server configuration file %s", input);
                }
#ifdef _WIN32
                am_free(uid);
                am_free(gid);
                uid = NULL;
                gid = NULL;
#else
                /**
                 * If not running as root, we cannot offer to chown directories.
                 */
                if (getuid() != 0) {
                    am_free(uid);
                    am_free(gid);
                    uid = NULL;
                    gid = NULL;
                }
                
                am_free(input);
                input = NULL;

                /**
                 * If we have a uid and gid by this stage, actually ask the user if they want us to chown the
                 * directories we create.  This saves a lot of guesswork looking at "Listen" values in the
                 * httpd.conf file.
                 */
                if (error == AM_FALSE && uid != NULL && gid != NULL) {
                    input = prompt_and_read("\nChange ownership of created directories using User and Group settings in httpd.conf\n"
                                            "[ q or 'ctrl+c' to exit ]\n"
                                            "(yes/no): [no]:");
                    check_if_quit_wanted(input);
                    if (ISINVALID(input) || strcasecmp(input, "no") == 0) {
                        AM_FREE(uid, gid);
                        uid = NULL;
                        gid = NULL;
                    }
                }
#endif
                am_free(input);
                
                break; /* avoid fall through into IIS */
            }
            case AM_I_IIS: {
                iis_status = 0;
                /* IIS specific */
                list_iis_sites(argc, argv);

                input = prompt_and_read("\nEnter IIS Server Site identification number.\n"
                        "[ q or 'ctrl+c' to exit ]\n"
                        "Site id:");
                check_if_quit_wanted(input);
                if (input == NULL) {
                    install_log("installation exit");
                    am_net_options_delete(&net_options);
                    exit(EXIT_FAILURE);
                }

                iis_status = test_module(input);
                if (iis_status == ADMIN_IIS_MOD_ERROR) {
                    fprintf(stderr, "\nError: unknown site id %s.\nPlease try again.\n\n", input);
                    install_log("Unknown site id: %s", input);
                } else if (iis_status == ADMIN_IIS_MOD_LOCAL) {
                    fprintf(stderr, "\nError: this server site is already configured with %s module.\nPlease try again.\n\n", DESCRIPTION);
                    install_log("IIS server site %s is already configured with %s", input, DESCRIPTION);
                } else {
                    install_log("IIS server site %s is not yet configured with %s (status: %d)",
                            input, DESCRIPTION, iis_status);
                    strncpy(server_conf, input, sizeof (server_conf) - 1);
                    error = AM_FALSE;
                }

                free(input);
                
                break; /* avoid fall through into varnish */
            }
            case AM_I_VARNISH: {
#ifndef _WIN32
                input = prompt_and_read("\nEnter the complete path to Varnish server VMODS directory.\n"
                        "[ q or 'ctrl+c' to exit ]\n"
                        "Directory ["VARNISH_DEFAULT_VMODS_DIR"]:");
                check_if_quit_wanted(input);
                if (!ISVALID(input)) {
                    am_free(input);
                    input = strdup(VARNISH_DEFAULT_VMODS_DIR);
                    if (input == NULL) {
                        install_log("installation exit (memory allocation error)");
                        am_net_options_delete(&net_options);
                        exit(EXIT_FAILURE);
                    }
                }
                if (file_exists(input)) {
                    strncpy(server_conf, input, sizeof (server_conf) - 1);
                    install_log("server vmods directory %s", server_conf);
                    error = AM_FALSE;
                } else {
                    fprintf(stdout, "\nError: unable to access directory %s.\nPlease try again.\n\n",
                            input);
                    install_log("unable to access server VMODS directory %s", input);
                }
                free(input);
                break;
#endif
            }
            default: {
                fprintf(stdout, "Error: unknown installation type. Exiting.\n");
                install_log("unknown installation type");
                am_net_options_delete(&net_options);
                exit(EXIT_FAILURE);
            }
        }
    } while (error == AM_TRUE);

    if (record_license) {
        if (!record_license_acceptance(uid != NULL)) {
            fprintf(stderr, "\nFailed to record license acceptance.\n");
            exit_status = EXIT_FAILURE;
            AM_FREE(uid, gid);
            am_net_options_delete(&net_options);
            return;
        }
        install_log("license accepted");
    }

    am_bool_t outer_loop = AM_TRUE;

    am_net_init();
    
    do {
        am_bool_t upgrade = AM_FALSE;
        
        property_map = property_map_create();
        if (property_map == NULL) {
            install_log("unable to allocate property map");
            break;
        }
        /*
         * Get values parameters from existing configuration
         */
        do {
            size_t data_sz = 0;
            char *data;
            
            input = prompt_and_read("\nTo set properties from an existing configuration enter path to file\n"
                                    "[ q or 'ctrl+c' to exit, return to ignore ]\n"
                                    "Existing OpenSSOAgentBootstrap.properties file:");
            if (!ISVALID(input)) {
                am_free(input);
                input = NULL;
                break;
            }
            check_if_quit_wanted(input);
            data = load_file(input, &data_sz);
            if (data) {
                install_log("loaded configuration from file ", input);
            }
            am_free(input);
            
            if (data) {
                char* v;
                upgrade = AM_TRUE;
                
                /*
                 * get installer parameters from exiting configuration
                 */
                property_map_parse(property_map, "existing config", AM_TRUE, install_log, data, data_sz);
                free(data);
                
                /* update naming service URLs */
                if ( (v = property_map_get_value(property_map, "com.sun.identity.agents.config.naming.url")) ) {
                    /* we are going to tokenise the property value v in situ, then replace it with dst */
                    char** addr, * dst = malloc(strlen(v) + 1);
                    size_t ofs = 0;
                    
                    const char* s, * e;
                    char* brkt;
                    
                    int c = 0;
                    
                    if (dst == NULL) {
                        install_log("unable to allocate memory for naming URL list");
                        am_net_options_delete(&net_options);
                        exit(EXIT_FAILURE);
                    }
                    /* reset any user input */
                    RESET_INPUT_STRING(openam_url);
                    
                    for (s = strtok_r(v, " ", &brkt); s; s = strtok_r(0, " ", &brkt)) {
                        if (c) {
                            dst[ofs++] = ' ';                  /* add separator to dst */
                        }
                        e = strstr(s, "/namingservice");        /* strip the namingservice component if there is one */
                        if (e == NULL) {
                            e = s + strlen(s);
                        }
                        memcpy(dst + ofs, s, e - s);
                        ofs += e - s;
                        
                        if (c++ == 0) {
                            openam_url = strndup(s, e - s);     /* this first one is OpenAM URL */
                        }
                    }
                    dst[ofs++] = '\0';
                    
                    install_log("setting the naming URL list to %s", dst);

                    /* replace the tokenized value with the modified result */
                    addr = property_map_get_value_addr(property_map, "com.sun.identity.agents.config.naming.url");
                    if (*addr) {
                        free(*addr);
                        *addr = dst;
                    }
                }
                
                /* agent url */
                if ( (v = property_map_get_value(property_map, "com.sun.identity.agents.config.agenturi.prefix")) ) {
                    char* e;
                    RESET_INPUT_STRING(agent_url);
                    if ( (e = strstr(v, "/amagent")) ) {
                        agent_url = strndup(v, e - v);
                    } else {
                        agent_url = strdup(v);
                    }
                }
                
                /* realm */
                if ( (v = property_map_get_value(property_map, "com.sun.identity.agents.config.organization.name")) ) {
                    am_free(agent_realm);
                    agent_realm = strdup(v);
                }
                
                /* user */
                if ( (v = property_map_get_value(property_map, "com.sun.identity.agents.config.username")) ) {
                    am_free(agent_user);
                    agent_user = strdup(v);
                }
                
                /* password cannot be preserved because the cypher is not compatible */
                property_map_remove_key(property_map, "com.sun.identity.agents.config.password");

                /* password key cannot be preserved because we will generate a new one during installation */
                property_map_remove_key(property_map, "com.sun.identity.agents.config.key");

                /* log file location will be preserved */
                property_map_remove_key(property_map, "com.sun.identity.agents.config.local.logfile");
                break;
            }
            fprintf(stdout, "Error: unable to open the configuration file\nPlease try again.\n");

        } while (1);

        /**
         * Get the URL of OpenAM and try to verify it.
         */
        do {
            int httpcode = 0;
            struct url parsed_url;
            
            if (!upgrade && ISVALID(openam_url)) {
                if (!get_confirmation("\nOpenAM server URL: %s\n", openam_url)) {
                    RESET_INPUT_STRING(openam_url);
                } else {
                    /* user answered "Yes" - will use openam_url value entered earlier, which might also mean
                     * that user wants to continue despite the fact that OpenAM is not accessible */
                    break;
                }
            }
            
            while (!ISVALID(openam_url)) {
                input = prompt_and_read("\nEnter the URL where the OpenAM server is running. Please include the\n"
                        "deployment URI also as shown below:\n"
                        "(http://openam.example.com:58080/openam)\n"
                        "[ q or 'ctrl+c' to exit ]\n"
                        "OpenAM server URL:");
                check_if_quit_wanted(input);
            
                if (ISVALID(input)) {
                    openam_url = strdup(input);
                    install_log("OpenAM URL %s", openam_url);
                }
                am_free(input);
            }
            
            /* ensure that the OpenAM URL is syntactically valid */
            /* should be able to connect to OpenAM server during installation */
            if (parse_url(openam_url, &parsed_url) == AM_ERROR) {
                fprintf(stdout, "That OpenAM URL (%s) doesn't appear to be valid\n", openam_url);
                install_log("parse_url fails the OpenAM URL \"%s\"", openam_url);
            } else if (am_url_validate(0, openam_url, &net_options, &httpcode) == AM_SUCCESS && httpcode != 0) {
                am_validation_skipped = AM_FALSE;
                break;
            } else {
                fprintf(stdout, "\nCannot connect to OpenAM at URI %s, please make sure OpenAM is started\n", openam_url);
                install_log("OpenAM at %s cannot be contacted (invalid, or not running)", openam_url);
                am_validation_skipped = AM_TRUE;
            }
            
            if (upgrade) {
                am_bool_t continue_upgrade = AM_FALSE;
                while (!get_yes_or_no("\nPlease make sure OpenAM is started and the OpenAM URL is correct.\n"
                                      "Continue upgrade (Yes/No, q to quit) [Yes]: ", &continue_upgrade)) {
                    printf("Please answer yes or no\n");
                }
                if (!continue_upgrade) {
                    install_log("installation exit because OpenAM is not running");
                    fprintf(stdout, "Exiting installation\n.");
                    am_net_options_delete(&net_options);
                    exit(EXIT_FAILURE);
                }
            }

        } while (1);
        
        /**
         * Get the URL of the Agent and try to verify it is not running (if it is an Apache agent).
         */
        do {
            struct url parsed_url;
            int httpcode = 0;
            
            if (!upgrade && ISVALID(agent_url)) {
                if (!get_confirmation("\nAgent URL: %s\n", agent_url)) {
                    RESET_INPUT_STRING(agent_url);
                }
            }
            
            while (!ISVALID(agent_url)) {
                input = prompt_and_read("\nEnter the Agent URL as shown below:\n"
                        "(http://agent.example.com:1234)\n"
                        "[ q or 'ctrl+c' to exit ]\n"
                        "Agent URL:");
                check_if_quit_wanted(input);
                if (ISVALID(input)) {
                    agent_url = strdup(input);
                    install_log("Agent URL %s", agent_url);
                }
                am_free(input);
                input = NULL;
            }
            
            /* ensure the URL is syntactically valid */
            if (parse_url(agent_url, &parsed_url) == AM_ERROR) {
                fprintf(stdout, "That Agent URL (%s) doesn't appear to be valid\n", agent_url);
                install_log("parse_url fails the Agent URL \"%s\"", agent_url);
                RESET_INPUT_STRING(agent_url);
                continue;
            }
            
            /* only Apache needs to be shut down before installation */
            if (instance_type != AM_I_APACHE) {
                break;
            }

            if (am_url_validate(0, input, &net_options, &httpcode) != AM_SUCCESS) {
                /* hopefully we cannot contact because the agent is not running,
                 * rather than because the URI is complete rubbish
                 */
                break;
            }
            fprintf(stdout, "The Agent at URI %s should be stopped before installation", input);
            install_log("Agent URI %s rejected because agent is running", input);
            
            if (upgrade) {
                /* we must suspend the installation until the agent is shut down */
                am_bool_t continue_upgrade = AM_FALSE;
                while (!get_yes_or_no("\nPlease shut down the Apache HTTP Server to continue upgrade.\n"
                                      "Continue upgrade (Yes/No, q to quit) [Yes]: ", &continue_upgrade)) {
                    printf("Please answer yes or no\n");
                }
                if (!continue_upgrade) {
                    install_log("installation exit because Apache HTTP Server is running");
                    fprintf(stdout, "Exiting installation.\n");
                    am_net_options_delete(&net_options);
                    exit(EXIT_FAILURE);
                }
            }
            
        } while (1);

        /**
         * The agent profile name.  There is no way to verify this, unless we can contact OpenAM,
         * and we haven't connected in a meaningful way yet.
         */
        if (!upgrade && ISVALID(agent_user)) {
            if (!get_confirmation("\nAgent profile name: %s\n", agent_user)) {
                RESET_INPUT_STRING(agent_user);
            }
        }
        
        if (!ISVALID(agent_user)) {
            input = prompt_and_read("\nEnter the Agent profile name\n"
                    "[ q or 'ctrl+c' to exit ]\n"
                    "Agent Profile name:");
            check_if_quit_wanted(input);
            if (ISVALID(input)) {
                agent_user = strdup(input);
                install_log("Agent Profile name %s", agent_user);
            }
            am_free(input);
        }
        
        /**
         * The realm.  Again no way to verify without connecting to OpenAM.
         */
        if (!upgrade && ISVALID(agent_realm)) {
            if (!get_confirmation("\nAgent realm: %s\n", agent_realm)) {
                RESET_INPUT_STRING(agent_realm);
            }
        }
        
        if (!ISVALID(agent_realm)) {
            input = prompt_and_read("\nEnter the Agent realm/organization\n"
                    "[ q or 'ctrl+c' to exit ]\n"
                    "Agent realm/organization name: [/]:");
            check_if_quit_wanted(input);
            if (ISVALID(input)) {
                agent_realm = strdup(input);
                install_log("Agent realm/organization name %s", agent_realm);
            } else {
                agent_realm = strdup("/");
                install_log("Agent realm/organization name %s", "/");
            }
            am_free(input);
        }
        
        /**
         * Prompt for the file containing the agent password.  This we can verify -
         * the file must exist, and be readable.
         */
        if (ISVALID(agent_password_source)) {
            if (!get_confirmation("\nAgent password is taken from %s\n", agent_password_source)) {
                RESET_INPUT_STRING(agent_password_source);
                RESET_INPUT_STRING(agent_password);
            }
        }
        while (!ISVALID(agent_password_source)) {
            input = prompt_and_read("\nEnter the path to a file that contains the password to be used\n"
                    "for identifying the Agent\n"
                    "[ q or 'ctrl+c' to exit ]\n"
                    "The path and name of the password file:");
            check_if_quit_wanted(input);
            if (ISVALID(input)) {
                char *password_data = load_file(input, NULL);
                install_log("Agent password file %s", input);
                if (password_data != NULL) {
                    trim(password_data, ' ');
                    install_log("agent password file %s opened successfully", input);
                    agent_password = strdup(password_data);
                    agent_password_source = strdup(input);
                    free(password_data);
                } else {
                    install_log("unable to open password file %s", input);
                }
            }
            am_free(input);
        }
        fprintf(stdout, "\nInstallation parameters:\n\n"
                "   OpenAM URL: %s\n"
                "   Agent URL: %s\n"
                "   Agent Profile name: %s\n"
                "   Agent realm/organization name: %s\n"
                "   Agent Profile password source: %s\n\n",
                openam_url, agent_url, agent_user, agent_realm, agent_password_source);
        RESET_INPUT_STRING(agent_password_source);

        
        input = prompt_and_read("Confirm configuration (yes/no): [no]:");
        if (ISVALID(input) && strncasecmp(input, "y", 1) == 0) {
            outer_loop = AM_FALSE;
        } else {
            fprintf(stdout, "\nRestarting the configuration...\n");
            install_log("installation restarted");

            property_map_delete(property_map);
        }
        am_free(input);
        
    } while (outer_loop == AM_TRUE);
    
    if (am_validation_skipped) {
        install_log("configuration parameter validation skipped");
        fprintf(stdout, "\nValidating... Skipped.\n");
        validated = AM_TRUE;
    } else {
        install_log("validating configuration parameters...");
        fprintf(stdout, "\nValidating...\n");

        rv = am_agent_login(0, openam_url, agent_user, agent_password, agent_realm, NULL, &net_options,
                &agent_token, NULL, NULL, NULL);

        if (rv != AM_SUCCESS) {
            fprintf(stderr, "\nError validating OpenAM - Agent configuration.\n"
                    "See installation log %s file for more details. Exiting.\n", log_path);
            install_log("error validating OpenAM agent configuration");
            exit_status = EXIT_FAILURE;
        } else {
            fprintf(stdout, "\nValidating... Success.\n");
            install_log("validating configuration parameters... success");
            validated = AM_TRUE;
        }

        if (agent_token != NULL) {
            fprintf(stdout, "\nCleaning up validation data...\n");
            am_agent_logout(0, openam_url, agent_token, &net_options);
            free(agent_token);
            agent_token = NULL;
        }
    }

    if (validated) {
        fprintf(stdout, "\nCreating configuration...\n");
        /* create the agent instance and apply container-specific setup */

        if (instance_type != AM_I_UNKNOWN) {
            rv = create_agent_instance(instance_type == AM_I_IIS ? iis_status : 0,
                    server_conf /* site id for IIS */, openam_url, agent_realm, agent_url,
                    agent_user, agent_password, uid, gid, property_map);
        } else {
            rv = AM_NOT_IMPLEMENTED;
        }

        if (rv == AM_SUCCESS) {
            fprintf(stdout, "\nInstallation complete.\n");
            install_log("installation complete");
        } else {
            fprintf(stderr, "\nInstallation failed.\n"
                    "See installation log %s file for more details. Exiting.\n", log_path);
            install_log("installation error: %s", am_strerror(rv));
            exit_status = EXIT_FAILURE;
        }
        
    } else {
        fprintf(stderr, "\nInstallation failed.\n"
                "See installation log %s file for more details. Exiting.\n", log_path);
        install_log("installation error");
        exit_status = EXIT_FAILURE;
    }

    AM_FREE(openam_url, agent_url, agent_realm, agent_user, agent_password);
    
    if (property_map) {
        property_map_delete(property_map);
    }
    
#ifdef _WIN32
    SetConsoleMode(cons_handle, old_mode);
    SetConsoleCtrlHandler((PHANDLER_ROUTINE) exit_handler, FALSE);
#endif
    install_log("installation exit");
    am_net_shutdown();
}

/*******************************************************************************************************************/

/**
 * The important thing to know about the way this function works is that the arguments are:
 *
 * argv[1] == --s
 * argv[2] = Apache/nginx: path to configuration file; IIS: SiteId; Varnish: path to VMODS directory
 * argv[3] = OpenAM URL
 * argv[4] = Agent URL
 * argv[5] = Realm
 * argv[6] = Agent name
 * argv[7] = File containing the agent password
 * argv[8] = OPTIONAL "--changeOwner" argument saying whether to change instance directory/file ownership data
 * argv[9] = OPTIONAL "--acceptLicence" argument
 * argv[10] = OPTIONAL "--forceInstall" argument.
 */
static void install_silent(int argc, char** argv) {
    char lic_file_path[AM_URI_SIZE];
    am_bool_t lic_accepted = AM_FALSE, record_license = AM_FALSE, am_validation_skipped = AM_FALSE;

    install_log("%s for %s server silent installation", DESCRIPTION,
            am_container_str(instance_type));
    fprintf(stdout, "\n%s for %s Server installation.\n\n", DESCRIPTION,
            am_container_str(instance_type));

    snprintf(lic_file_path, sizeof(lic_file_path), "%s%s", app_path, LICENSE_FILE);
    
    if ((argc > 8 && strcasecmp(argv[8], "--forceInstall") == 0) ||
            (argc > 9 && strcasecmp(argv[9], "--forceInstall") == 0) ||
            (argc > 10 && strcasecmp(argv[10], "--forceInstall") == 0)) {
        install_log("installer run with --forceInstall option");
        am_validation_skipped = AM_TRUE;
    }

    if (license_already_accepted()) {
        lic_accepted = AM_TRUE;
        install_log("license was accepted earlier");
    } else if ((argc > 8 && strcasecmp(argv[8], "--acceptLicence") == 0) ||
            (argc > 9 && strcasecmp(argv[9], "--acceptLicence") == 0) ||
            (argc > 10 && strcasecmp(argv[10], "--acceptLicence") == 0)) {
        record_license = lic_accepted = AM_TRUE;
    } else {
        /* display a license */
        char *input, *lic_data = load_file(lic_file_path, NULL);
        if (lic_data != NULL) {
            fprintf(stdout, "Please read the following License Agreement carefully:\n\n%s\n", lic_data);
            free(lic_data);
        }
        input = prompt_and_read("Do you completely agree with all the terms and conditions \n"
                "of this License Agreement (yes/no): [no]:");
        if (ISVALID(input) && strcasecmp(input, "yes") == 0) {
            record_license = lic_accepted = AM_TRUE;
        }
        am_free(input);
    }

    if (!lic_accepted) {
        install_log("license was not accepted");
        fprintf(stdout, "\nYou need to accept the License terms and conditions to continue.\n");
        am_net_options_delete(&net_options);
        exit(EXIT_FAILURE);
    }

    if (argc >= 8) {
        int rv = AM_ERROR;
        am_bool_t validated = AM_FALSE;
        char *agent_token = NULL;
        char *agent_password;
        uid_t *uid = NULL;
        gid_t *gid = NULL;
        char *conf;
        const char *server_conf = argv[2];
#ifndef _WIN32
        char nginx_conf[AM_URI_SIZE];

        if (instance_type == AM_I_NGINX) {
            if (!nginx_configuration_path(server_conf, nginx_conf)) {
                exit_status = EXIT_FAILURE;
                return;
            }
            server_conf = nginx_conf;
        }
#endif

        if (instance_type == AM_I_APACHE) {
            conf = load_file(argv[2], NULL);
            if (conf != NULL) {
                find_user(conf, &uid, &gid);
                find_group(conf, &gid);
                free(conf);
            } else {
                fprintf(stderr, "\nError reading config file %s. Exiting.\n", argv[2]);
                install_log("exiting install because config file %s is not readable", argv[2]);
                am_net_options_delete(&net_options);
                exit(EXIT_FAILURE);
            }
#if !defined(_WIN32)
            /**
             * If not running as root, we cannot offer to chown directories.
             */
            if (getuid() != 0) {
                AM_FREE(uid, gid);
                uid = NULL;
                gid = NULL;
            }
#endif
            if (!((argc > 8 && strcasecmp(argv[8], "--changeOwner") == 0) ||
                    (argc > 9 && strcasecmp(argv[9], "--changeOwner") == 0) ||
                    (argc > 10 && strcasecmp(argv[10], "--changeOwner") == 0))) {
                AM_FREE(uid, gid);
                uid = NULL;
                gid = NULL;
            }
        }

        if (record_license) {
            if (!record_license_acceptance(uid != NULL)) {
                fprintf(stderr, "\nFailed to record license acceptance.\n");
                exit_status = EXIT_FAILURE;
                AM_FREE(uid, gid);
                return;
            }
            install_log("license accepted");
        }

        agent_password = load_file(argv[7], NULL);
        if (agent_password == NULL) {
            fprintf(stdout, "\nError reading password file %s. Exiting.\n", argv[7]);
            install_log("installation exit");
            am_net_options_delete(&net_options);
            AM_FREE(uid, gid);
            exit(EXIT_FAILURE);
        }

        trim(agent_password, '\n');
        trim(agent_password, '\r');

        am_net_init();

        if (am_validation_skipped) {
            install_log("configuration parameter validation skipped");
            fprintf(stdout, "\nValidating... Skipped.\n");
            validated = AM_TRUE;
        } else {
            install_log("validating configuration parameters...");
            fprintf(stdout, "\nValidating...\n");

            rv = am_agent_login(0, argv[3], argv[6], agent_password, argv[5], NULL, &net_options,
                    &agent_token, NULL, NULL, NULL);
            if (rv != AM_SUCCESS) {
                fprintf(stderr, "\nError validating OpenAM - Agent configuration.\n");
                install_log("error validating OpenAM agent configuration");
                exit_status = EXIT_FAILURE;
            } else {
                fprintf(stdout, "\nValidating... Success.\n");
                install_log("validating configuration parameters... success");
                validated = AM_TRUE;
            }

            if (agent_token != NULL) {
                fprintf(stdout, "\nCleaning up validation data...\n");
                am_agent_logout(0, argv[3], agent_token, &net_options);
                free(agent_token);
                agent_token = NULL;
            }
        }

        if (validated) {
            fprintf(stdout, "\nCreating configuration...\n");
            property_map_t *property_map = property_map_create();

            if (instance_type != AM_I_UNKNOWN) {

                rv = AM_SUCCESS;
                if (instance_type == AM_I_IIS) {
                    int iis_status = test_module(argv[2]);
                    if (iis_status == ADMIN_IIS_MOD_ERROR) {
                        install_log("Unknown site id: %s", argv[2]);
                        fprintf(stderr, "\nError: unknown site id %s.\n\n", argv[2]);
                        rv = AM_ERROR;
                    } else if (iis_status == ADMIN_IIS_MOD_LOCAL) {
                        install_log("IIS server site %s is already configured with %s", argv[2], DESCRIPTION);
                        fprintf(stderr, "\nError: this server site is already configured with %s module.\n\n", DESCRIPTION);
                        rv = AM_ERROR;
                    }
                }

                if (rv == AM_SUCCESS) {
                    rv = create_agent_instance(0, server_conf, argv[3], argv[5],
                            argv[4], argv[6], agent_password, uid, gid, property_map);
                }

            } else {
                rv = AM_NOT_IMPLEMENTED;
            }

            if (rv == AM_SUCCESS) {
                fprintf(stdout, "\nInstallation complete.\n");
                install_log("installation complete");
            } else {
                fprintf(stderr, "\nInstallation failed.\n"
                        "See installation log %s file for more details. Exiting.\n", log_path);
                install_log("installation error: %s", am_strerror(rv));
                exit_status = EXIT_FAILURE;
            }

            if (property_map != NULL) {
                property_map_delete(property_map);
            }
        } else {
            fprintf(stderr, "\nInstallation failed.\n"
                    "See installation log %s file for more details. Exiting.\n", log_path);
            install_log("installation error");
            exit_status = EXIT_FAILURE;
        }

        AM_FREE(agent_password, uid, gid);
        am_net_shutdown();
    } else {
        fprintf(stderr, "\nInvalid arguments. Installation exit.\n");
        exit_status = EXIT_FAILURE;
    }
    install_log("installation exit");
}

static void delete_conf_entry_list(struct am_conf_entry **list) {
    struct am_conf_entry *t = *list;
    if (t != NULL) {
        delete_conf_entry_list(&t->next);
        free(t);
        t = NULL;
    }
}

static void list_instances(int argc, char **argv) {
    struct am_conf_entry *list = NULL, *e, *t;
    int rv = am_read_instances(instance_config, &list);
    if (rv <= 0) {
        if (rv < 0) {
            fprintf(stderr, "\nError reading agent configuration.\n");
            exit_status = EXIT_FAILURE;
        } else {
            fprintf(stdout, "\nNo agent configuration exists.\n");
        }
        delete_conf_entry_list(&list);
        return;
    }

    fprintf(stdout, "\n%s configuration instances:\n\n", DESCRIPTION);

    AM_LIST_FOR_EACH(list, e, t) {
        fprintf(stdout,
                "   id:            %s\n"
                "   configuration: %s\n"
                "   server/site:   %s\n\n", e->name, e->path, e->web);
    }
    delete_conf_entry_list(&list);
    fprintf(stdout, "\n");
}

static void remove_instance(int argc, char **argv) {
    struct am_conf_entry *list = NULL, *e, *t;
    FILE *lock;
    int rv;
    char prompt[AM_PATH_SIZE];
    if (argc != 3) {
        fprintf(stdout, "\nNo agent configuration specified.\n");
        return;
    }

    /* Select the entry under the lock so it cannot change before confirmation. */
    lock = lock_instance_inventory();
    if (lock == NULL) {
        exit_status = EXIT_FAILURE;
        return;
    }

    rv = am_read_instances(instance_config, &list);
    if (rv <= 0) {
        fprintf(stderr, "\nError reading agent configuration.\n");
        delete_conf_entry_list(&list);
        fclose(lock);
        exit_status = EXIT_FAILURE;
        return;
    }

    rv = AM_NOT_FOUND;

    AM_LIST_FOR_EACH(list, e, t) {
        if (strcmp(e->name, argv[2]) == 0) {
            switch (instance_type) {
#ifndef _WIN32
                case AM_I_NGINX:
                {
                    char *input;
                    fprintf(stdout, "\nRemove this directive from %s and its included files:\n", e->web);
                    print_nginx_directive("openam_agent_configuration", e->path, AGENT_CONF_SUFFIX);
                    fprintf(stdout, "Remove or disable the associated openam_agent directives.\n");
                    fprintf(stdout, "\nWhen no other instance uses the module, remove its load directive:\n");
                    print_nginx_directive("load_module", app_path, NGINX_MODULE_PATH);
                    fprintf(stdout, "\nTest the configuration. If nginx is running, reload it and wait "
                            "for workers using this instance to exit.\n");
                    input = prompt_and_read("\nHave you updated the configuration and stopped all workers using this instance?"
                            " (yes/no): [no]:");
                    rv = AM_SUCCESS;
                    if (!ISVALID(input) || strcasecmp(input, "yes") != 0) {
                        am_free(input);
                        break;
                    }
                    am_free(input);

                    fprintf(stdout, "\nRemoving %s configuration...\n", e->name);
                    if (!remove_instance_directory(e->path)) break;
                    if (!remove_instance_configuration(instance_config, e->name)) break;
                    fprintf(stdout, "\nRemoving %s configuration... Done.\n", e->name);
                    break;
                }
#endif
                case AM_I_APACHE:
                {
                    char *input = prompt_and_read("\nWarning! This procedure will remove all "DESCRIPTION" references from \nWeb server configuration."
                            " In case you are running "DESCRIPTION" in a\nmulti-virtualhost mode, an uninstallation must be carried out manually.\n\nContinue (yes/no): [no]:");
                    rv = AM_SUCCESS;
                    if (!ISVALID(input) || strncasecmp(input, "y", 1) != 0) {
                        am_free(input);
                        break;
                    }
                    am_free(input);
                    fprintf(stdout, "\nRemoving %s configuration...\n", e->name);
                    /* Remove all agent directives before removing the instance files. */
                    if (!remove_instance_configuration(e->web, NULL)) break;
                    /* delete agent instance configuration directory */
                    if (!remove_instance_directory(e->path)) break;
                    /* remove agent instance configuration */
                    if (!remove_instance_configuration(instance_config, e->name)) break;
                    fprintf(stdout, "\nRemoving %s configuration... Done.\n", e->name);
                    break;
                }
                case AM_I_IIS:
                {
                    char *input = NULL;
                    char iis_instc_file[AM_URI_SIZE];
                    snprintf(prompt, sizeof (prompt), "\nWarning! This procedure will remove %s configuration from IIS Site %s."
                            "\n\nContinue (yes/no): [no]:", e->name, e->web);
                    input = prompt_and_read(prompt);
                    rv = AM_SUCCESS;
                    if (!ISVALID(input) || strncasecmp(input, "y", 1) != 0) {
                        am_free(input);
                        break;
                    }
                    am_free(input);
                    snprintf(iis_instc_file, sizeof (iis_instc_file),
                            "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf",
                            e->path);

                    fprintf(stdout, "\nRemoving %s configuration...\n", e->name);
                    /* remove IIS module in the site (global module configuration remains) */
                    disable_module(e->web, iis_instc_file);
                    /* delete agent instance configuration directory */
                    if (!remove_instance_directory(e->path)) break;
                    /* remove agent instance configuration */
                    if (!remove_instance_configuration(instance_config, e->name)) break;
                    fprintf(stdout, "\nRemoving %s configuration... Done.\n", e->name);
                    break;
                }
                case AM_I_VARNISH:
                {
                    char vmod_path[AM_URI_SIZE];
                    char *input = prompt_and_read("\nWarning! This procedure will remove all "DESCRIPTION" references from \nWeb server configuration."
                            "\n\nContinue (yes/no): [no]:");
                    rv = AM_SUCCESS;
                    if (!ISVALID(input) || strncasecmp(input, "y", 1) != 0) {
                        am_free(input);
                        break;
                    }
                    am_free(input);
                    snprintf(vmod_path, sizeof (vmod_path),
                            "%s"FILE_PATH_SEP"libvmod_am."LIB_FILE_EXT, e->web);
                    fprintf(stdout, "\nRemoving %s configuration...\n", e->name);
                    unlink(vmod_path);
                    /* delete agent instance configuration directory */
                    if (!remove_instance_directory(e->path)) break;
                    /* remove agent instance configuration */
                    if (!remove_instance_configuration(instance_config, e->name)) break;
                    fprintf(stdout, "\nRemoving %s configuration... Done.\n", e->name);
                    break;
                }
            }
        }
    }

    delete_conf_entry_list(&list);
    fclose(lock);

    if (rv == AM_NOT_FOUND) {
        fprintf(stderr, "\nUnknown \"%s\" instance configuration.\n", LOGEMPTY(argv[2]));
        exit_status = EXIT_FAILURE;
    }
}

static void remove_global(int argc, char **argv) {
    int rv;
    struct am_conf_entry *list = NULL, *e, *t;
    FILE *lock;
    char *input = prompt_and_read("\nWarning! This procedure will remove all "DESCRIPTION" references from \nIIS Server configuration."
            "\n\nContinue (yes/no): [no]:");
    if (!ISVALID(input) || strcasecmp(input, "yes") != 0) {
        am_free(input);
        return;
    }
    am_free(input);

    if (!prepare_instance_parent(AM_FALSE)) {
        exit_status = EXIT_FAILURE;
        return;
    }
    lock = lock_instance_inventory();
    if (lock == NULL) {
        exit_status = EXIT_FAILURE;
        return;
    }

    rv = am_read_instances(instance_config, &list);
    if (rv < 0) {
        fprintf(stderr, "\nError reading agent configuration.\n");
        delete_conf_entry_list(&list);
        fclose(lock);
        exit_status = EXIT_FAILURE;
        return;
    }
    if (rv > 0) {
        AM_LIST_FOR_EACH(list, e, t) {
            if (strstr(e->web, "conf") == NULL) {/* all, except Apache agent */
                char iis_instc_file[AM_URI_SIZE];
                snprintf(iis_instc_file, sizeof(iis_instc_file),
                        "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf",
                        e->path);
                /* disable agent module in the Site */
                disable_module(e->web, iis_instc_file);
                /* delete agent instance configuration directory */
                if (!remove_instance_directory(e->path)) continue;
                /* remove agent instance configuration */
                remove_instance_configuration(instance_config, e->name);
            }
        }
    }
    delete_conf_entry_list(&list);
    if (exit_status != EXIT_FAILURE) {
        fprintf(stdout, "\nRemoving agent module from IIS Server configuration...\n");
        remove_module();
        fprintf(stdout, "\nRemoving agent module from IIS Server configuration... Done.\n");
    }
    fclose(lock);
}

static void enable_iis_mod(int argc, char **argv) {
    struct am_conf_entry *list = NULL, *e, *t;
    int rv;
    if (argc != 3) {
        fprintf(stdout, "\nNo agent configuration specified.\n");
        return;
    }
    rv = am_read_instances(instance_config, &list);
    if (rv <= 0) {
        if (rv < 0) {
            fprintf(stderr, "\nError reading agent configuration.\n");
            exit_status = EXIT_FAILURE;
        }
        delete_conf_entry_list(&list);
        return;
    }

    AM_LIST_FOR_EACH(list, e, t) {
        if (strcmp(e->name, argv[2]) == 0) {
            if (instance_type == AM_I_IIS) {
                char iis_instc_file[AM_URI_SIZE];
                snprintf(iis_instc_file, sizeof(iis_instc_file),
                        "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf",
                        e->path);
                fprintf(stdout, "\nEnabling %s module configuration in site %s...\n", e->name, e->web);
                enable_module(e->web, iis_instc_file);
                fprintf(stdout, "\nEnabling %s module configuration in site %s... Done.\n", e->name, e->web);
            }
        }
    }
    delete_conf_entry_list(&list);
}

static void disable_iis_mod(int argc, char **argv) {
    struct am_conf_entry *list = NULL, *e, *t;
    int rv;
    if (argc != 3) {
        fprintf(stdout, "\nNo agent configuration specified.\n");
        return;
    }

    rv = am_read_instances(instance_config, &list);
    if (rv <= 0) {
        if (rv < 0) {
            fprintf(stderr, "\nError reading agent configuration.\n");
            exit_status = EXIT_FAILURE;
        }
        delete_conf_entry_list(&list);
        return;
    }

    AM_LIST_FOR_EACH(list, e, t) {
        if (strcmp(e->name, argv[2]) == 0) {
            if (instance_type == AM_I_IIS) {
                char iis_instc_file[AM_URI_SIZE];
                snprintf(iis_instc_file, sizeof(iis_instc_file),
                        "%s"FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf",
                        e->path);
                fprintf(stdout, "\nDisabling %s module configuration in site %s...\n", e->name, e->web);
                disable_module(e->web, iis_instc_file);
                fprintf(stdout, "\nDisabling %s module configuration in site %s... Done.\n", e->name, e->web);
            }
        }
    }
    delete_conf_entry_list(&list);
}

static void archive_files(int argc, char **argv) {
    int i;
    time_t tv;
    struct tm fd;
    zipFile zf = NULL;
    struct am_namevalue *all = NULL, *e, *t;

    if (argc < 4) return;

    zf = zipOpen(argv[2], APPEND_STATUS_CREATE);
    if (zf == NULL) {
        return;
    }

    /* read all directory/file info (recursive) */
    for (i = 3; i < argc; i++) {
        read_directory(argv[i], &all);
    }

    time(&tv);
    localtime_r(&tv, &fd);

    if (all != NULL) {
        fprintf(stdout, "Adding to %s:\n", argv[2]);
    }

    AM_LIST_FOR_EACH(all, e, t) {
        zip_fileinfo zi;
        size_t off = 0;
        uLong file_mode = 0;
        /* fix path prefixes */
        if (e->n[0] == '/') {
            off = 1;
        }

        memset(&zi, 0, sizeof(zi));
        zi.tmz_date.tm_sec = fd.tm_sec;
        zi.tmz_date.tm_min = fd.tm_min;
        zi.tmz_date.tm_hour = fd.tm_hour;
        zi.tmz_date.tm_mday = fd.tm_mday;
        zi.tmz_date.tm_mon = fd.tm_mon;
        zi.tmz_date.tm_year = fd.tm_year;
#ifdef _WIN32
        {
            char fname[AM_URI_SIZE];
            char dir[AM_URI_SIZE];
            char drive[AM_PATH_SIZE];
            char ext[AM_PATH_SIZE];
            if (_splitpath_s(e->n,
                    drive, sizeof(drive) - 1,
                    dir, sizeof(dir) - 1,
                    fname, sizeof(fname) - 1,
                    ext, sizeof(ext) - 1) != 0) {
                continue;
            }
            if (dir[0] == '\\') {
                off = 1;
            }
            if (dir[0] == '\\' && dir[1] == '\\') {
                off = 2;
            }
            off += strlen(drive);
        }
#endif
        fprintf(stdout, "  %s\n", e->n);
#ifndef _WIN32
        if (e->ns == 1) {
            /* a directory */
            file_mode = (S_IFDIR | 0755) << 16L;
        } else {
            /* a file */
            if (strstr(e->n, "agentadmin") != NULL || strstr(e->n, ".so") != NULL) {
                file_mode = 0755 << 16L; /* we need execute bit set for these two */
            } else {
                file_mode = 0644 << 16L;
            }
        }
        zi.external_fa = file_mode;
#endif
        zipOpenNewFileInZip(zf, e->n + off, &zi,
                NULL, 0, NULL, 0, NULL, Z_DEFLATED, Z_BEST_COMPRESSION);
        if (e->ns == 1) {
            /* a directory */
            zipCloseFileInZip(zf);
        } else {
            /* a file */
            FILE *f = fopen(e->n, "rb");
            if (f != NULL) {
                int rb;
                unsigned char b[1024];
                while (!feof(f)) {
                    rb = (int) fread(b, 1, sizeof(b), f);
                    zipWriteInFileInZip(zf, b, rb);
                }
                fclose(f);
            }
            zipCloseFileInZip(zf);
        }
    }
    zipClose(zf, NULL);
    delete_am_namevalue_list(&all);
}

static void modify_ownership(int argc, char **argv) {
    int rv;
    if (argc == 4) {
        int shared_log = AM_FALSE;
#ifdef _WIN32
        static const char pool_prefix[] = "IIS APPPOOL\\";
        char requested[AM_URI_SIZE], agent_log[AM_URI_SIZE];
        DWORD requested_size = GetFullPathNameA(argv[3], sizeof(requested), requested, NULL);
        DWORD log_size = GetFullPathNameA(log_path_dir, sizeof(agent_log), agent_log, NULL);
        if (requested_size > 0 && requested_size < sizeof(requested) && log_size > 0 && log_size < sizeof(agent_log)) {
            PathRemoveBackslashA(requested);
            PathRemoveBackslashA(agent_log);
            shared_log = _stricmp(requested, agent_log) == 0 &&
                    _strnicmp(argv[2], pool_prefix, sizeof(pool_prefix) - 1) == 0;
        }
#endif
        rv = add_directory_acl(NULL, argv[3], argv[2], shared_log);
        fprintf(stdout, "\nAdding \"%s\" to \"%s\" ACLs with status: %s.\n",
                argv[2], argv[3], am_strerror(rv));
        if (rv != AM_SUCCESS) {
            exit_status = EXIT_FAILURE;
        }
    }
}

#ifdef _WIN32

static void admin_atexit(void) {
    if (win_init) {
        CoUninitialize();
    }
}

#endif

int main(int argc, char **argv) {
    int i;
    char tm[64];
    struct tm now;
    char instance_type_mod[AM_URI_SIZE];

    struct command_line params[] = {
        { "--i", install_interactive },
        { "--s", install_silent },
        { "--l", list_instances },
        { "--r", remove_instance },
#ifdef _WIN32
        { "--n", list_iis_sites },
        { "--g", remove_global },
        { "--e", enable_iis_mod },
        { "--d", disable_iis_mod },
        { "--o", modify_ownership },
#endif
        { "--v", show_version },
        { "--k", generate_key },
        { "--p", password_encrypt },
        { "--d", password_decrypt },
        { "--a", archive_files },
        { NULL }
    };

#ifdef SOLARIS
    if (argc > 1 && strcmp(argv[1], "--rotate-log") == 0) {
        if (argc != 3 || argv[2][0] != '/') {
            fprintf(stderr, "Usage: agentadmin --rotate-log /absolute/path/to/agent.log\n");
            return EXIT_FAILURE;
        }
        if (am_log_rotate_external(argv[2]) != 0) {
            fprintf(stderr, "Could not rotate %s: %s\n", argv[2], strerror(errno));
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
#endif
    
    if (!validate_os_version()) {
#ifdef _WIN32
        fprintf(stderr, "\nYou are running unsupported Microsoft Windows OS version.\n"
                DESCRIPTION" supports Microsoft Windows 2008R2 or newer.\n\n");
#endif
        exit(EXIT_FAILURE);
    }

#ifdef _WIN32
    if (argc > 1 && strcmp(argv[1], "--v") != 0 && strcmp(argv[1], "--a") != 0
            && strcmp(argv[1], "--k") != 0 && strcmp(argv[1], "--p") != 0
            && strcmp(argv[1], "--d") != 0
            && !IsUserAnAdmin()) {
        fprintf(stderr, "\nYou need Administrator privileges to run "DESCRIPTION" agentadmin.\n\n");
        exit(EXIT_FAILURE);
    }

    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) {
        fprintf(stderr, "\nFailed to initialize COM.\n\n");
        exit(EXIT_FAILURE);
    }
    win_init = AM_TRUE;
    atexit(admin_atexit);
#endif
    
    if (argc > 1) {
        time_t tv;
        time(&tv);
        localtime_r(&tv, &now);
        strftime(tm, sizeof (tm) - 1, "%Y%m%d%H%M%S", &now);

        /* get agentadmin path */
        am_bin_path(app_path, sizeof (app_path) - 1);

#ifndef _WIN32
        struct stat nginx_module;
        int nginx_module_len = snprintf(instance_type_mod, sizeof(instance_type_mod),
                "%s"NGINX_MODULE_PATH, app_path);
        am_bool_t nginx_package = nginx_module_len >= 0 &&
                (size_t) nginx_module_len < sizeof(instance_type_mod) &&
                stat(instance_type_mod, &nginx_module) == 0 && S_ISREG(nginx_module.st_mode);
        if (nginx_package && (!nginx_path_valid(app_path) || strchr(app_path, '\\') != NULL)) {
            fprintf(stderr, "\nThe nginx agent installation path cannot contain control characters or backslashes.\n");
            return EXIT_FAILURE;
        }
#endif

        /* The shared runtime directory retains the worker grants. */
        snprintf(log_path_dir, sizeof(log_path_dir), "%s.."FILE_PATH_SEP"log", app_path);
        if (strcmp(argv[1], "--a") != 0) {
            am_make_path(log_path_dir, NULL);
        }
        if (!strcasecmp(argv[1], "--i") || !strcasecmp(argv[1], "--s")) {
            char directory[AM_URI_SIZE];
            int dir_len = snprintf(directory, sizeof(directory), "%s.."FILE_PATH_SEP"install-log", app_path);
            int log_len;

            if (dir_len < 0 || (size_t) dir_len >= sizeof(directory)) {
                fprintf(stderr, "\nThe installation log directory path is too long.\n");
                return EXIT_FAILURE;
            }
            log_len = snprintf(log_path, sizeof(log_path), "%s"FILE_PATH_SEP"install_%s.log", directory, tm);
            if (log_len < 0 || (size_t) log_len >= sizeof(log_path)) {
                fprintf(stderr, "\nThe installation log path is too long.\n");
                return EXIT_FAILURE;
            }
#ifdef _WIN32
            DWORD status = prepare_install_log_directory(directory);
            if (status != ERROR_SUCCESS) {
                fprintf(stderr, "\nCould not secure the installation log directory %s (Windows error: %lu).\n",
                        directory, (unsigned long) status);
                return EXIT_FAILURE;
            }
#else
            if (prepare_install_log_directory(directory) != 0) {
                fprintf(stderr, "\nCould not secure the installation log directory %s (%s).\n",
                        directory, strerror(errno));
                return EXIT_FAILURE;
            }
#endif
        }

        /* instances directory */
        snprintf(instance_path, sizeof (instance_path),
                "%s.."FILE_PATH_SEP"instances",
                app_path);

        /* agent configuration template */
        snprintf(config_template, sizeof (config_template),
                "%s.."FILE_PATH_SEP"config"FILE_PATH_SEP"agent.conf.template",
                app_path);

        /* instances configuration file (internal) */
        snprintf(instance_config, sizeof (instance_config),
                "%s.."FILE_PATH_SEP"instances"FILE_PATH_SEP".agents",
                app_path);

#ifdef _WIN32
        if (uses_instance_inventory(argv[1]) && !validate_instance_parent(AM_TRUE)) {
            return EXIT_FAILURE;
        }
#endif

        /* and add a license tracker path */
        snprintf(license_tracker_path, sizeof (license_tracker_path),
                "%s.."FILE_PATH_SEP"instances"FILE_PATH_SEP".license",
                app_path);

        /* determine installer type */
        snprintf(instance_type_mod, sizeof (instance_type_mod),
                "%s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"mod_openam."LIB_FILE_EXT, app_path);
        if (file_exists(instance_type_mod)) {
            instance_type = AM_I_APACHE;
        }
        snprintf(instance_type_mod, sizeof (instance_type_mod),
                "%s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"mod_iis_openam_32."LIB_FILE_EXT, app_path);
        if (file_exists(instance_type_mod)) {
            instance_type = AM_I_IIS;
        }
        snprintf(instance_type_mod, sizeof (instance_type_mod),
                "%s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"mod_iis_openam_64."LIB_FILE_EXT, app_path);
        if (file_exists(instance_type_mod)) {
            instance_type = AM_I_IIS;
        }
        snprintf(instance_type_mod, sizeof (instance_type_mod),
                "%s.."FILE_PATH_SEP"lib"FILE_PATH_SEP"libvmod_am."LIB_FILE_EXT, app_path);
        if (file_exists(instance_type_mod)) {
            snprintf(instance_config_template, sizeof (instance_config_template),
                    "%s.."FILE_PATH_SEP"config"FILE_PATH_SEP"agent.vcl.template",
                    app_path);
            instance_type = AM_I_VARNISH;
        }
#ifndef _WIN32
        if (nginx_package) instance_type = AM_I_NGINX;
#endif

        /* read environment variables and create am_net_options */
        memset(&net_options, 0, sizeof (am_net_options_t));
        for (i = 0; i < ARRAY_SIZE(ssl_variables); i++) {
            char *env = getenv(ssl_variables[i]);
            if (ISVALID(env)) {
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_KEY) == 0) {
                    net_options.cert_key_file = strdup(env);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_CERT) == 0) {
                    net_options.cert_file = strdup(env);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_CA) == 0) {
                    net_options.cert_ca_file = strdup(env);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_CIPHERS) == 0) {
                    net_options.ciphers = strdup(env);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_OPTIONS) == 0) {
                    net_options.tls_opts = strdup(env);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_KEY_PASSWORD) == 0) {
                    net_options.cert_key_pass = strdup(env);
                    if (net_options.cert_key_pass != NULL) {
                        net_options.cert_key_pass_sz = (int) strlen(net_options.cert_key_pass);
                    }
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_SSL_SCHANNEL) == 0) {
                    net_options.secure_channel_disable = !strcmp(env, "0") || !strcasecmp(env, "off") || !strcasecmp(env, "false");
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_PROXY_HOST) == 0) {
                    net_options.proxy_host = strdup(env);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_PROXY_PORT) == 0) {
                    net_options.proxy_port = (int) strtol(env, NULL, 10);
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_PROXY_PASSWORD) == 0) {
                    net_options.proxy_password = strdup(env);
                    if (net_options.proxy_password != NULL) {
                        net_options.proxy_password_sz = (int) strlen(net_options.proxy_password);
                    }
                }
                if (strcmp(ssl_variables[i], AM_INSTALL_PROXY_USER) == 0) {
                    net_options.proxy_user = strdup(env);
                }
            }
        }
        net_options.local = net_options.cert_trust = AM_TRUE;
        net_options.keepalive = AM_FALSE;
        net_options.notif_enable = AM_FALSE;
        net_options.log = install_log;

        /* run through the cli options */
        for (i = 0; params[i].option; ++i) {
            if (!strcasecmp(argv[1], params[i].option)) {
                params[i].handler(argc, argv);
                am_net_options_delete(&net_options);
                return exit_status;
            }
        }
    }

    fprintf(stdout, "\n%s\n"
            "Usage: agentadmin <option> [<arguments>]\n\n"
            "The available options are:\n\n"
            "Install agent instance (interactive):\n"
            " agentadmin --i\n\n"
            "Install agent instance (silent):\n"
            " agentadmin --s \"web-server configuration file, directory or site parameter\" \\\n"
            "                \"OpenAM URL\" \"Agent URL\" \"realm\" \"agent user id\" \\\n"
            "                \"path to the agent password file\" [--changeOwner] [--acceptLicence] [--forceInstall]\n\n"
            "List configured agent instances:\n"
            " agentadmin --l\n\n"
#ifdef SOLARIS
            "Rotate an externally managed log as its owner:\n"
            " agentadmin --rotate-log /absolute/path/to/agent.log\n\n"
#endif
#ifdef _WIN32
            "List IIS Server Sites:\n"
            " agentadmin --n\n\n"
            "Remove agent module from IIS Server:\n"
            " agentadmin --g\n\n"
            "Enable agent module in IIS Server site:\n"
            " agentadmin --e agent_1\n\n"
            "Disable agent module in IIS Server site:\n"
            " agentadmin --d agent_1\n\n"
            "Modify Access Control Lists (ACLs) for files and folders:\n"
            " agentadmin --o \"IIS APPPOOL\\AgentSite\" \"C:\\web_agents\\iis_agent\\instances\\agent_1\"\n\n"
#endif
            "Uninstall agent instance:\n"
            " agentadmin --r agent_1\n\n"
            "Generate encryption key:\n"
            " agentadmin --k\n\n"
            "Encrypt password:\n"
            " agentadmin --p \"key\" \"password\"\n\n"
            "Build and version information:\n"
            " agentadmin --v\n\n", DESCRIPTION);

    am_net_options_delete(&net_options);
    return EXIT_SUCCESS;
}
