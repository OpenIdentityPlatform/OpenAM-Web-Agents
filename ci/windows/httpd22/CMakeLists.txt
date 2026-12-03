#
# The contents of this file are subject to the terms of the Common Development and
# Distribution License (the License). You may not use this file except in compliance with the
# License.
#
# You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
# specific language governing permission and limitations under the License.
#
# When distributing Covered Software, include this CDDL Header Notice in each file and include
# the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
# Header, with the fields enclosed by brackets [] replaced by your own identifying
# information: "Portions copyright [year] [name of copyright owner]".
#
# Copyright 2026 3A Systems, LLC.
#

cmake_minimum_required(VERSION 3.20)
project(Httpd22Windows C)
# Apache 2.2 predates CMake. Take its core/MPM source list from the release's
# Visual C++ project, without its x86-specific VC6 compiler and linker flags.
file(STRINGS "${HTTPD_SOURCE}/libhttpd.dsp" entries REGEX "^SOURCE=.*\\.c$")
foreach(entry IN LISTS entries)
    string(REPLACE "SOURCE=.\\" "" relative "${entry}")
    string(REPLACE "\\" "/" relative "${relative}")
    list(APPEND sources "${HTTPD_SOURCE}/${relative}")
endforeach()
set(mpm "${HTTPD_SOURCE}/server/mpm/winnt")
# mpm_common.c owns this array; the WinNT MPM in 2.2 also defines it.
file(READ "${mpm}/mpm_winnt.c" winnt_source)
string(REPLACE "char ap_coredump_dir[MAX_STRING_LEN];" "extern char ap_coredump_dir[MAX_STRING_LEN];"
    winnt_source "${winnt_source}")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/mpm_winnt.c" "${winnt_source}")
list(REMOVE_ITEM sources "${mpm}/mpm_winnt.c")
list(APPEND sources "${CMAKE_CURRENT_BINARY_DIR}/mpm_winnt.c")
include_directories("${CMAKE_INSTALL_PREFIX}/include" "${HTTPD_SOURCE}/include" "${HTTPD_SOURCE}/os/win32"
    "${HTTPD_SOURCE}/modules/http" "${HTTPD_SOURCE}/modules/proxy" "${HTTPD_SOURCE}/modules/mappers"
    "${HTTPD_SOURCE}/modules/generators" "${HTTPD_SOURCE}/modules/filters" "${mpm}" "${CMAKE_CURRENT_BINARY_DIR}")
add_executable(gen_test_char "${HTTPD_SOURCE}/server/gen_test_char.c")
add_custom_command(OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/test_char.h" DEPENDS gen_test_char
    COMMAND $<TARGET_FILE:gen_test_char> > "${CMAKE_CURRENT_BINARY_DIR}/test_char.h" VERBATIM)
add_library(libhttpd SHARED ${sources} "${CMAKE_CURRENT_BINARY_DIR}/test_char.h")
target_compile_definitions(libhttpd PRIVATE WIN32 AP_DECLARE_EXPORT PCRE_STATIC _CRT_SECURE_NO_WARNINGS)
target_link_libraries(libhttpd PRIVATE "${CMAKE_INSTALL_PREFIX}/lib/libapr-1.lib"
    "${CMAKE_INSTALL_PREFIX}/lib/libaprutil-1.lib" "${CMAKE_INSTALL_PREFIX}/lib/pcre.lib"
    kernel32 user32 advapi32 ws2_32 mswsock)
add_executable(httpd "${HTTPD_SOURCE}/server/main.c")
target_link_libraries(httpd PRIVATE libhttpd "${CMAKE_INSTALL_PREFIX}/lib/libapr-1.lib"
    "${CMAKE_INSTALL_PREFIX}/lib/libaprutil-1.lib")
install(TARGETS libhttpd httpd RUNTIME DESTINATION bin ARCHIVE DESTINATION lib)
install(DIRECTORY "${HTTPD_SOURCE}/include/" DESTINATION include FILES_MATCHING PATTERN "*.h")
install(FILES "${HTTPD_SOURCE}/os/win32/os.h" "${mpm}/mpm.h" "${mpm}/mpm_default.h" DESTINATION include)
