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

#ifndef WIN_SHARED_SECURITY_H
#define WIN_SHARED_SECURITY_H

#ifdef _WIN32

#include <stdint.h>
#include <windows.h>
#include <aclapi.h>

#define AM_WIN_MAPPING_ACCESS (FILE_MAP_READ | FILE_MAP_WRITE)
#define AM_WIN_EVENT_ACCESS (SYNCHRONIZE | EVENT_MODIFY_STATE)
#define AM_WIN_FILE_ACCESS (FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)

typedef struct {
    PSID *workers;
    DWORD count;
    PSECURITY_DESCRIPTOR directory;
    TOKEN_USER *account;
} am_win_access_t;

typedef struct {
    SECURITY_ATTRIBUTES attributes;
    SECURITY_DESCRIPTOR descriptor;
    PACL dacl;
} am_win_security_t;

BOOL am_win_file_readable(const char *path);
DWORD am_win_access_init(am_win_access_t *access);
void am_win_access_destroy(am_win_access_t *access);
DWORD am_win_security_init(am_win_security_t *security, const am_win_access_t *access, DWORD worker_rights);
void am_win_security_destroy(am_win_security_t *security);
DWORD am_win_security_check(HANDLE handle, SE_OBJECT_TYPE type, const am_win_security_t *security);
HANDLE am_win_shared_mutex(const char *name, am_win_security_t *security, BOOL *created);
HANDLE am_win_shared_mapping(HANDLE file, uint64_t size, const char *name,
        am_win_security_t *security, BOOL *opened);

#endif
#endif
