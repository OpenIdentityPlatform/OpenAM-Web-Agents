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
 * Copyright 2026 3A Systems, LLC.
 */

#include <windows.h>
#include <stdio.h>

int wmain(int argc, wchar_t **argv) {
    HMODULE module;
    if (argc != 2) return 2;
    module = LoadLibraryW(argv[1]);
    if (module == NULL || GetProcAddress(module, "RegisterModule") == NULL) {
        fwprintf(stderr, L"%ls: unable to load RegisterModule (Windows error %lu)\n", argv[1], GetLastError());
        return 1;
    }
    FreeLibrary(module);
    return 0;
}
