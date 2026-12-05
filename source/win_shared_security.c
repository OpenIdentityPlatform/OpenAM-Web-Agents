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

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "win_shared_security.h"

static void *read_token(HANDLE token, TOKEN_INFORMATION_CLASS type, DWORD *error) {
    DWORD size = 0;
    void *data;
    GetTokenInformation(token, type, NULL, 0, &size);
    if (size == 0) {
        *error = GetLastError();
        return NULL;
    }
    data = malloc(size);
    if (data == NULL) {
        *error = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    if (!GetTokenInformation(token, type, data, size, &size)) {
        *error = GetLastError();
        free(data);
        return NULL;
    }
    return data;
}

static BOOL is_pool_sid(PSID sid) {
    SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    /* IIS virtual accounts are members of the S-1-5-82 SID namespace. */
    return IsValidSid(sid) && *GetSidSubAuthorityCount(sid) == 6 &&
            memcmp(GetSidIdentifierAuthority(sid), &nt_authority, sizeof(nt_authority)) == 0 &&
            *GetSidSubAuthority(sid, 0) == 82;
}

static DWORD read_pool_access(am_win_access_t *access, PSID own_pool) {
    HMODULE module;
    char path[32768];
    DWORD length, error;
    PACL acl = NULL;
    BOOL own_pool_found = FALSE;

    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR) read_pool_access, &module)) {
        return GetLastError();
    }
    length = GetModuleFileNameA(module, path, sizeof(path));
    if (length == 0) return GetLastError();
    if (length == sizeof(path) || !PathRemoveFileSpecA(path) ||
            strlen(path) + sizeof("\\..\\log") > sizeof(path)) {
        return ERROR_BAD_PATHNAME;
    }
    strcat(path, "\\..\\log");
    error = GetNamedSecurityInfoA(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            NULL, NULL, &acl, NULL, &access->directory);
    if (error != ERROR_SUCCESS) return error;
    if (acl == NULL || !IsValidAcl(acl) || acl->AceCount == 0) return ERROR_INVALID_ACL;

    access->workers = calloc(acl->AceCount, sizeof(*access->workers));
    if (access->workers == NULL) return ERROR_NOT_ENOUGH_MEMORY;
    for (DWORD i = 0; i < acl->AceCount; i++) {
        ACCESS_ALLOWED_ACE *ace;
        PSID sid;
        DWORD j;
        if (!GetAce(acl, i, (void **) &ace)) return GetLastError();
        /* agentadmin assigns explicit, inheritable grants on this directory for installed sites. */
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
                (ace->Header.AceFlags & (INHERITED_ACE | INHERIT_ONLY_ACE | OBJECT_INHERIT_ACE))
                        != OBJECT_INHERIT_ACE ||
                (ace->Mask & (FILE_ADD_FILE | GENERIC_WRITE | GENERIC_ALL)) == 0) {
            continue;
        }
        sid = &ace->SidStart;
        if (!is_pool_sid(sid)) continue;
        if (EqualSid(sid, own_pool)) own_pool_found = TRUE;
        for (j = 0; j < access->count && !EqualSid(access->workers[j], sid); j++) {}
        if (j == access->count) access->workers[access->count++] = sid;
    }
    return own_pool_found ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

BOOL am_win_file_readable(const char *path) {
    HANDLE file = CreateFileA(path, FILE_READ_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    CloseHandle(file);
    return TRUE;
}

DWORD am_win_access_init(am_win_access_t *access) {
    HANDLE token;
    TOKEN_GROUPS *groups = NULL;
    PSID pool = NULL;
    DWORD error = ERROR_SUCCESS;

    memset(access, 0, sizeof(*access));
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    access->account = read_token(token, TokenUser, &error);
    if (access->account != NULL) groups = read_token(token, TokenGroups, &error);
    CloseHandle(token);
    if (groups != NULL) {
        if (is_pool_sid(access->account->User.Sid)) {
            pool = access->account->User.Sid;
        } else {
            /* IIS also inserts the pool SID when it runs under a custom account. */
            for (DWORD i = 0; i < groups->GroupCount; i++) {
                if ((groups->Groups[i].Attributes & SE_GROUP_ENABLED) != 0 &&
                        is_pool_sid(groups->Groups[i].Sid)) {
                    pool = groups->Groups[i].Sid;
                    break;
                }
            }
        }
        if (pool != NULL) {
            error = read_pool_access(access, pool);
        } else {
            access->workers = malloc(sizeof(*access->workers));
            if (access->workers == NULL) {
                error = ERROR_NOT_ENOUGH_MEMORY;
            } else {
                access->workers[0] = access->account->User.Sid;
                access->count = 1;
            }
        }
    }
    free(groups);
    if (error != ERROR_SUCCESS) am_win_access_destroy(access);
    return error;
}

void am_win_access_destroy(am_win_access_t *access) {
    free(access->workers);
    free(access->account);
    if (access->directory != NULL) LocalFree(access->directory);
    memset(access, 0, sizeof(*access));
}

DWORD am_win_security_init(am_win_security_t *security, const am_win_access_t *access, DWORD worker_rights) {
    const WELL_KNOWN_SID_TYPE types[] = {WinLocalSystemSid, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid};
    BYTE sids[3][SECURITY_MAX_SID_SIZE];
    const DWORD ace_space = FIELD_OFFSET(ACCESS_ALLOWED_ACE, SidStart) + SECURITY_MAX_SID_SIZE;
    DWORD acl_size, error;
    DWORD rights = worker_rights | READ_CONTROL;
    DWORD management = rights | WRITE_DAC | WRITE_OWNER | DELETE;

    memset(security, 0, sizeof(*security));
    if (access->count > (MAXWORD - sizeof(ACL)) / ace_space - ARRAYSIZE(types)) {
        return ERROR_INVALID_ACL;
    }
    for (DWORD i = 0; i < ARRAYSIZE(types); i++) {
        DWORD size = sizeof(sids[i]);
        if (!CreateWellKnownSid(types[i], NULL, sids[i], &size)) return GetLastError();
    }
    acl_size = sizeof(ACL) + (access->count + ARRAYSIZE(types)) * ace_space;
    security->dacl = malloc(acl_size);
    if (security->dacl == NULL) return ERROR_NOT_ENOUGH_MEMORY;
    /* The OWNER RIGHTS entry suppresses the owner's implicit WRITE_DAC permission. */
    if (!InitializeAcl(security->dacl, acl_size, ACL_REVISION) ||
            !AddAccessAllowedAce(security->dacl, ACL_REVISION, management, sids[0]) ||
            !AddAccessAllowedAce(security->dacl, ACL_REVISION, management, sids[1]) ||
            !AddAccessAllowedAce(security->dacl, ACL_REVISION, READ_CONTROL, sids[2])) {
        goto fail;
    }
    for (DWORD i = 0; i < access->count; i++) {
        PSID sid = access->workers[i];
        if (!EqualSid(sid, sids[0]) && !EqualSid(sid, sids[1]) &&
                !AddAccessAllowedAce(security->dacl, ACL_REVISION, rights, sid)) {
            goto fail;
        }
    }
    if (!InitializeSecurityDescriptor(&security->descriptor, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorDacl(&security->descriptor, TRUE, security->dacl, FALSE) ||
            !SetSecurityDescriptorControl(&security->descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        goto fail;
    }
    security->attributes.nLength = sizeof(security->attributes);
    security->attributes.lpSecurityDescriptor = &security->descriptor;
    return ERROR_SUCCESS;

fail:
    error = GetLastError();
    am_win_security_destroy(security);
    return error;
}

void am_win_security_destroy(am_win_security_t *security) {
    free(security->dacl);
    security->dacl = NULL;
}

DWORD am_win_security_check(HANDLE handle, SE_OBJECT_TYPE type, const am_win_security_t *security) {
    PSECURITY_DESCRIPTOR descriptor = NULL;
    PACL actual = NULL;
    PACL expected = security->dacl;
    SECURITY_DESCRIPTOR_CONTROL control;
    DWORD revision;
    DWORD error = GetSecurityInfo(handle, type, DACL_SECURITY_INFORMATION,
            NULL, NULL, &actual, NULL, &descriptor);
    if (error != ERROR_SUCCESS) return error;
    error = ERROR_ACCESS_DENIED;
    if (actual != NULL && IsValidAcl(actual) && actual->AceCount == expected->AceCount &&
            (type != SE_FILE_OBJECT || (GetSecurityDescriptorControl(descriptor, &control, &revision) &&
            (control & SE_DACL_PROTECTED) != 0))) {
        DWORD i = 0;
        for (; i < expected->AceCount; i++) {
            ACE_HEADER *want, *got;
            DWORD j = 0;
            if (!GetAce(expected, i, (void **) &want)) break;
            for (; j < actual->AceCount; j++) {
                if (GetAce(actual, j, (void **) &got) &&
                        got->AceSize == want->AceSize && memcmp(want, got, want->AceSize) == 0) {
                    break;
                }
            }
            if (j == actual->AceCount) break;
        }
        if (i == expected->AceCount) error = ERROR_SUCCESS;
    }
    LocalFree(descriptor);
    return error;
}

HANDLE am_win_shared_mutex(const char *name, am_win_security_t *security, BOOL *created) {
    HANDLE mutex = CreateMutexExA(&security->attributes, name, CREATE_MUTEX_INITIAL_OWNER,
            SYNCHRONIZE | READ_CONTROL);
    DWORD error = GetLastError();
    if (mutex == NULL) return NULL;
    if (created != NULL) *created = error != ERROR_ALREADY_EXISTS;
    if (error != ERROR_ALREADY_EXISTS) return mutex;

    error = am_win_security_check(mutex, SE_KERNEL_OBJECT, security);
    if (error == ERROR_SUCCESS) {
        DWORD wait = WaitForSingleObject(mutex, INFINITE);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) return mutex;
        error = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
    }
    CloseHandle(mutex);
    SetLastError(error);
    return NULL;
}

HANDLE am_win_shared_mapping(HANDLE file, uint64_t size, const char *name,
        am_win_security_t *security, BOOL *opened) {
    const DWORD desired = AM_WIN_MAPPING_ACCESS | READ_CONTROL;
    DWORD error;
    HANDLE mapping = OpenFileMappingA(desired, FALSE, name);

    *opened = TRUE;
    if (mapping == NULL && GetLastError() == ERROR_FILE_NOT_FOUND) {
        mapping = CreateFileMappingA(file, &security->attributes, PAGE_READWRITE,
                (DWORD) (size >> 32), (DWORD) size, name);
        error = GetLastError();
        if (mapping != NULL) {
            *opened = error == ERROR_ALREADY_EXISTS;
        } else if (error == ERROR_ACCESS_DENIED) {
            /* Another worker can create a mapping after the failed open. */
            mapping = OpenFileMappingA(desired, FALSE, name);
            if (mapping == NULL && GetLastError() == ERROR_FILE_NOT_FOUND) SetLastError(error);
        }
    }
    if (mapping != NULL && *opened) {
        error = am_win_security_check(mapping, SE_KERNEL_OBJECT, security);
        if (error != ERROR_SUCCESS) {
            CloseHandle(mapping);
            SetLastError(error);
            return NULL;
        }
    }
    return mapping;
}
#endif
