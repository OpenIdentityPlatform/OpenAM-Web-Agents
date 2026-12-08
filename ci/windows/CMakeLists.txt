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
project(WebAgentWindows LANGUAGES C CXX RC)
get_filename_component(repo "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
# xmltok_impl.c and xmltok_ns.c are included by xmltok.c.
set(expat "${repo}/expat/xmlparse.c" "${repo}/expat/xmlrole.c" "${repo}/expat/xmltok.c"
    "${repo}/expat/xcs.c" "${repo}/expat/random_rand_s.c")
if(MSVC)
    set_property(SOURCE ${expat} APPEND PROPERTY COMPILE_OPTIONS /std:c11)
endif()
add_compile_definitions(WIN32 _CRT_SECURE_NO_WARNINGS XML_STATIC)

# httpd and its dependencies use the DLL CRT. The shipped agent uses the static CRT.
if(HTTPD_SUPPORT_LIBS)
    add_library(expat STATIC ${expat})
    target_include_directories(expat PRIVATE "${repo}/expat")
    install(TARGETS expat ARCHIVE DESTINATION lib)
    install(FILES "${repo}/expat/expat.h" "${repo}/expat/expat_external.h" DESTINATION include)
    return()
endif()

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
file(GLOB core "${repo}/source/*.c")
set(admin "${repo}/source/admin.c" "${repo}/source/admin_iis.c")
list(REMOVE_ITEM core ${admin})
file(GLOB pcre2 "${repo}/pcre2/*.c")
set_source_files_properties(${pcre2} PROPERTIES COMPILE_DEFINITIONS HAVE_CONFIG_H)
file(GLOB zlib "${repo}/zlib/*.c")
file(GLOB llhttp "${repo}/llhttp/*.c")
add_library(agent_core OBJECT ${core} ${pcre2} ${expat} ${zlib} ${llhttp})
target_compile_definitions(agent_core PUBLIC ZLIB_WINAPI AM_BINARY_LICENSE PCRE2_CODE_UNIT_WIDTH=8 PCRE2_STATIC
    "$<$<CONFIG:Debug>:DEBUG>")
target_include_directories(agent_core PUBLIC "${CMAKE_CURRENT_BINARY_DIR}" "${repo}/source" "${repo}/pcre2"
    "${repo}/expat" "${repo}/zlib" "${repo}/llhttp")
target_link_libraries(agent_core INTERFACE kernel32 user32 ws2_32 crypt32 advapi32 shlwapi shell32 secur32)

# The generated header lives with the build, including when both IIS ABIs are built.
# Force it ahead of a source/version.h left over from a previous make build.
target_compile_options(agent_core PUBLIC "$<$<COMPILE_LANGUAGE:C,CXX>:/FI${CMAKE_CURRENT_BINARY_DIR}/version.h>")

if(AGENT_CODEQL)
    file(GLOB codeql_vendors "${repo}/cmocka/*.c" "${repo}/llhttp/*.c")
    set_source_files_properties(${expat} ${pcre2} ${zlib} ${codeql_vendors} "${repo}/source/http_parser.c"
        PROPERTIES HEADER_FILE_ONLY TRUE)
endif()

function(add_agent_binary target type)
    if(AGENT_CODEQL)
        add_library(${target} OBJECT ${ARGN})
    elseif(type STREQUAL "EXECUTABLE")
        add_executable(${target} ${ARGN})
    else()
        add_library(${target} ${type} ${ARGN})
    endif()
endfunction()

if(AGENT_UNIT_TESTS)
    target_compile_definitions(agent_core PUBLIC UNIT_TEST)
    file(GLOB test_sources CONFIGURE_DEPENDS "${repo}/tests/*.c")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${test_sources})
    # Register the public test functions described in tests/README, in Makefile order.
    set(signature "^[ \t]*void[ \t]+test_[A-Za-z0-9_]+[ \t]*\\([ \t]*void[ \t]*\\*[ \t]*\\*[ \t]*state[ \t]*\\)")
    foreach(source IN LISTS test_sources)
        file(STRINGS "${source}" declarations REGEX "${signature}")
        foreach(declaration IN LISTS declarations)
            string(REGEX MATCH "test_[A-Za-z0-9_]+" name "${declaration}")
            string(APPEND prototypes "void ${name}(void **state);\n")
            string(APPEND cases "    cmocka_unit_test(${name}),\n")
        endforeach()
    endforeach()
    file(CONFIGURE OUTPUT tests.h CONTENT "${prototypes}const struct CMUnitTest tests[] = {\n${cases}};\n")
    add_agent_binary(agent_tests EXECUTABLE ${test_sources} "${repo}/cmocka/cmocka.c")
    target_include_directories(agent_tests PRIVATE "${repo}/cmocka")
    target_compile_definitions(agent_tests PRIVATE CMOCKA_STATIC HAVE_SIGNAL_H HAVE_MSVC_THREAD_LOCAL_STORAGE HAVE__SNPRINTF_S HAVE__VSNPRINTF_S)
    target_link_libraries(agent_tests PRIVATE agent_core)
    return()
endif()

function(resource binary type description output)
    if(AGENT_CODEQL)
        return()
    endif()
    file(READ "${repo}/source/version.rc.template" template)
    string(REPLACE [[..\source\version.h]] "version.h" template "${template}")
    string(REPLACE "_FILE_NAME_" "${binary}" template "${template}")
    string(REPLACE "_FILE_TYPE_" "${type}" template "${template}")
    string(REPLACE "DESCRIPTION" "\"${description}\"" template "${template}")
    set(rc "${CMAKE_CURRENT_BINARY_DIR}/${binary}.rc")
    file(WRITE "${rc}" "${template}")
    set(${output} "${rc}" PARENT_SCOPE)
endfunction()

if(AGENT_TARGET STREQUAL "iis")
    set(server_version "7.5, 8.x")
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(suffix 64)
    else()
        set(suffix 32)
    endif()
    set(module "mod_iis_openam_${suffix}")
    resource("${module}.dll" VFT_DLL "OpenAM Web Agent" rc)
    set_source_files_properties("${repo}/source/iis/agent.c" PROPERTIES LANGUAGE CXX)
    add_agent_binary(${module} MODULE "${repo}/source/iis/agent.c" "${rc}")
    target_link_libraries(${module} PRIVATE agent_core oleaut32)
    if(NOT AGENT_CODEQL)
        if(CMAKE_SIZEOF_VOID_P EQUAL 4)
            target_link_options(${module} PRIVATE "/EXPORT:RegisterModule=_RegisterModule@12")
        else()
            target_link_options(${module} PRIVATE /EXPORT:RegisterModule)
        endif()
    endif()
    add_agent_binary(check_iis EXECUTABLE check_iis.c)
else()
    set(module mod_openam)
    resource("${module}.dll" VFT_DLL "OpenAM Web Agent" rc)
    add_library(${module} MODULE "${repo}/source/apache/agent.c" "${rc}")
    target_include_directories(${module} PRIVATE "${HTTPD_PREFIX}/include")
    target_compile_definitions(${module} PRIVATE APACHE2)
    if(AGENT_TARGET STREQUAL "apache24")
        target_compile_definitions(${module} PRIVATE APACHE24)
        set(server_version "2.4.x")
    else()
        set(server_version "2.2.x")
    endif()
    target_link_libraries(${module} PRIVATE agent_core "${HTTPD_PREFIX}/lib/libhttpd.lib"
        "${HTTPD_PREFIX}/lib/libapr-1.lib" "${HTTPD_PREFIX}/lib/libaprutil-1.lib")
endif()
if(NOT AGENT_TARGET STREQUAL "iis" OR CMAKE_SIZEOF_VOID_P EQUAL 4)
    resource(agentadmin.exe VFT_APP "OpenAM Web Agent Administration Utility" rc)
    add_agent_binary(agentadmin EXECUTABLE ${admin} "${rc}")
    target_compile_definitions(agentadmin PRIVATE "SERVER_VERSION=\"${server_version}\"")
    target_link_libraries(agentadmin PRIVATE agent_core ole32 oleaut32 ahadmin)
endif()
