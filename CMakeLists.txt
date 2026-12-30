cmake_minimum_required(VERSION 3.24)

project(UgaritDBMS VERSION 1.0.0 LANGUAGES C CXX)

# The version that VERSION() returns.
file(READ versions.json _versions)
string(JSON UGARIT_VERSION GET "${_versions}" version)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS versions.json)

if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "14.2")
    message(FATAL_ERROR
        "UgaritDB requires GCC >= 14.2 for C23 internals (found ${CMAKE_C_COMPILER_VERSION}). "
        "On Ubuntu/Debian, configure with -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14.")
endif()
if(CMAKE_C_COMPILER_ID MATCHES "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "18.1")
    message(FATAL_ERROR
        "UgaritDB requires Clang >= 18.1 (found ${CMAKE_C_COMPILER_VERSION}).")
endif()

include(CheckCSourceCompiles)
set(_UGARIT_SAVED_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS}")
set(CMAKE_REQUIRED_FLAGS "-std=c23")
check_c_source_compiles("
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error \"C23 (-std=c23) macro floor not met\"
#endif
static_assert(1);
int main(void) {
    bool ok = true;
    const void *p = nullptr;
    return (ok && p == nullptr) ? 0 : 1;
}
" UGARIT_HAVE_C23_FEATURES)
set(CMAKE_REQUIRED_FLAGS "${_UGARIT_SAVED_REQUIRED_FLAGS}")
if(NOT UGARIT_HAVE_C23_FEATURES)
    message(FATAL_ERROR
        "Compiler ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} failed the C23 feature probe.")
endif()

option(UGARIT_WERROR "Treat compiler warnings as errors (ON in dev/CI presets, OFF for packagers)" OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON) # For scripts/static_analysis.py
set(UGARIT_EDITION "Enterprise" CACHE STRING "Ugarit edition: Enterprise or Lite")
set_property(CACHE UGARIT_EDITION PROPERTY STRINGS "Enterprise" "Lite")
option(UGARIT_ENABLE_ASAN "Enable AddressSanitizer + UndefinedBehaviorSanitizer (Linux/Clang)" OFF)
option(UGARIT_ENABLE_TSAN "Enable ThreadSanitizer (Linux/Clang; mutually exclusive with ASan)" OFF)
option(UGARIT_REQUIRE_OPENSSL4 "Require OpenSSL >= 4.0 at configure time" OFF)
option(UGARIT_ENABLE_PKCS11 "Enable PKCS#11 KEK wrap/unwrap support" OFF)
option(UGARIT_DBMS_BUILD_FUZZER "Build the Linux Clang SQL parser fuzzer" OFF)
option(UGARIT_BUILD_TESTS "Build and register UgaritDB conformance tests" ON)

if(UGARIT_ENABLE_ASAN AND UGARIT_ENABLE_TSAN)
    message(FATAL_ERROR "UGARIT_ENABLE_ASAN and UGARIT_ENABLE_TSAN cannot be enabled together")
endif()

if(NOT UGARIT_EDITION STREQUAL "Enterprise" AND NOT UGARIT_EDITION STREQUAL "Lite")
    message(FATAL_ERROR "UGARIT_EDITION must be 'Enterprise' or 'Lite', got '${UGARIT_EDITION}'")
endif()

set(UGARIT_COMMON_WARNING_FLAGS -Wall -Wextra -Wpedantic)
if(UGARIT_WERROR)
    list(APPEND UGARIT_COMMON_WARNING_FLAGS -Werror)
endif()

set(UGARIT_SANITIZER_FLAGS "")
if(UGARIT_ENABLE_ASAN)
    set(UGARIT_SANITIZER_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
elseif(UGARIT_ENABLE_TSAN)
    set(UGARIT_SANITIZER_FLAGS -fsanitize=thread -fno-omit-frame-pointer)
endif()

set(UGARIT_TEST_TIMEOUT 300)
if(UGARIT_SANITIZER_FLAGS)
    set(UGARIT_TEST_TIMEOUT 1200) # The checkers make programs up to ten times slower.
endif()

if(WIN32)
    # As much stack for every thread as on Linux. Windows gives 1 MiB otherwise.
    add_link_options(-Wl,--stack,8388608)
endif()

set(UGARIT_FRAMEWORK_DIR "" CACHE PATH "Path to Ugarit-Framwork source tree")
if(NOT UGARIT_FRAMEWORK_DIR)
    foreach(_fw_candidate IN ITEMS
        "${CMAKE_CURRENT_SOURCE_DIR}/../ugarit-framework"
        "${CMAKE_CURRENT_SOURCE_DIR}/../Ugarit-Framwork"
        "${CMAKE_CURRENT_SOURCE_DIR}/../IBS-Ugarit-Framwork"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/Ugarit-Framwork")
        if(EXISTS "${_fw_candidate}/CMakeLists.txt")
            set(UGARIT_FRAMEWORK_DIR "${_fw_candidate}")
            break()
        endif()
    endforeach()
endif()
if(NOT EXISTS "${UGARIT_FRAMEWORK_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
        "Missing Ugarit-Framwork at '${UGARIT_FRAMEWORK_DIR}'. Clone Ugarit-Framwork alongside UgaritDB or pass -DUGARIT_FRAMEWORK_DIR=...")
endif()

# The language of procedures, functions and triggers is a project of its own.
set(UGARITSCRIPT_DIR "" CACHE PATH "Path to the UgaritScript source tree")
if(NOT UGARITSCRIPT_DIR)
    foreach(_script_candidate IN ITEMS
        "${CMAKE_CURRENT_SOURCE_DIR}/../UgaritScript"
        "${CMAKE_CURRENT_SOURCE_DIR}/../ugaritscript"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/UgaritScript")
        if(EXISTS "${_script_candidate}/CMakeLists.txt")
            set(UGARITSCRIPT_DIR "${_script_candidate}")
            break()
        endif()
    endforeach()
endif()
if(NOT EXISTS "${UGARITSCRIPT_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
        "Missing UgaritScript at '${UGARITSCRIPT_DIR}'. Clone UgaritScript alongside UgaritDB or pass -DUGARITSCRIPT_DIR=...")
endif()

add_subdirectory("${UGARIT_FRAMEWORK_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/_fw" EXCLUDE_FROM_ALL)
add_subdirectory("${UGARITSCRIPT_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/_script" EXCLUDE_FROM_ALL)
find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)

add_library(ugarit_dbms STATIC
    src/cpp/database.cpp
    src/cpp/tls_server.cpp
    src/cpp/sql_parser.cpp
    src/cpp/sql_binder.cpp
    src/cpp/sql_optimizer.cpp
    src/cpp/sql_planner.cpp
    src/cpp/sql_reindex.cpp
    src/cpp/governance/governance.cpp
    src/cpp/governance/statements.cpp
    src/cpp/graphs.cpp
    src/cpp/cluster_database.cpp
    src/cpp/sql_codec.cpp
    src/cpp/change_streams.cpp
    src/cpp/models.cpp
    src/cpp/foreign.cpp
    src/cpp/foreign_postgres.cpp
    src/cpp/pipes.cpp
    src/cpp/prepared.cpp
    src/cpp/cluster_share.cpp
    src/cpp/foreign_odbc.cpp
    src/cpp/sql_executor.cpp
    src/cpp/sql_monitor.cpp
    src/cpp/sql_catalog.cpp
    src/cpp/sql_rows.cpp
    src/cpp/column_store.cpp
    src/cpp/batch.cpp
    src/cpp/rest.cpp
    src/cpp/alerts.cpp
    src/cpp/object_usage.cpp
    src/cpp/sql_security.cpp
    src/cpp/table_reclamation.cpp
    src/cpp/client_sdk.cpp
    src/cpp/scripts.cpp
    src/cpp/ddl_triggers.cpp
    src/cpp/debugging.cpp
    src/cpp/jobs.cpp
    src/cpp/sql_analytics.cpp
)
add_library(ugarit::dbms ALIAS ugarit_dbms)
add_library(ugarit::client ALIAS ugarit_dbms)

target_include_directories(ugarit_dbms
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

set_target_properties(ugarit_dbms PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_link_libraries(ugarit_dbms PUBLIC ugarit::script ugarit::framework)
target_link_libraries(ugarit_dbms PRIVATE OpenSSL::SSL Threads::Threads ${CMAKE_DL_LIBS})
if(WIN32)
    target_link_libraries(ugarit_dbms PRIVATE ws2_32 advapi32 crypt32)
endif()
file(READ "${UGARITSCRIPT_DIR}/versions.json" _script_versions)
string(JSON UGARITSCRIPT_VERSION GET "${_script_versions}" version)
target_compile_definitions(ugarit_dbms PRIVATE UGARIT_VERSION="${UGARIT_VERSION}" UGARITSCRIPT_VERSION="${UGARITSCRIPT_VERSION}")
target_compile_options(ugarit_dbms PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
if(UGARIT_SANITIZER_FLAGS)
    target_link_options(ugarit_dbms PUBLIC ${UGARIT_SANITIZER_FLAGS})
endif()

# DBTEST, the sample database, is part of ugarit-admin.
file(READ packaging/dbtest/dbtest.sql UGARIT_DBTEST_SQL)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS packaging/dbtest/dbtest.sql)
file(CONFIGURE OUTPUT dbtest_sql.hpp @ONLY CONTENT
    "inline constexpr char kDbtestSql[] = R\"dbtest(@UGARIT_DBTEST_SQL@)dbtest\";\n")
add_executable(ugarit-admin tools/ugarit_admin.cpp tools/governance.cpp)
target_include_directories(ugarit-admin PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
add_executable(ugarit-cli tools/ugarit_cli.cpp)
add_executable(ugarit-server tools/ugarit_server.cpp)
set_target_properties(ugarit-admin ugarit-cli ugarit-server PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)
if(WIN32)
    # Arguments and paths are UTF-8, as inside the database, and not in the code page of the system.
    enable_language(RC)
    add_library(ugarit_utf8 OBJECT packaging/windows/utf8.rc)
    foreach(program ugarit-admin ugarit-cli ugarit-server)
        target_sources(${program} PRIVATE $<TARGET_OBJECTS:ugarit_utf8>)
        set_property(TARGET ${program} APPEND PROPERTY LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/packaging/windows/utf8.manifest)
    endforeach()
endif()
target_link_libraries(ugarit-admin PRIVATE ugarit::dbms)
target_link_libraries(ugarit-cli PRIVATE ugarit::client ugarit::script)
target_link_libraries(ugarit-server PRIVATE ugarit::dbms)
target_compile_options(ugarit-admin PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
target_compile_options(ugarit-cli PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
target_compile_options(ugarit-server PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})

if(UGARIT_BUILD_TESTS)
    include(CTest)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)

    add_test(
        NAME d1_framework_pin_check
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/verify_framework_pin.py
            --root ${CMAKE_CURRENT_SOURCE_DIR}
    )

    add_executable(d1_lifecycle_test tests/test_d1_lifecycle.cpp)
    set_target_properties(d1_lifecycle_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d1_lifecycle_test PRIVATE ugarit::dbms)
    target_compile_options(d1_lifecycle_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d1_lifecycle_test COMMAND d1_lifecycle_test)

    add_executable(d1_crash_recovery_test tests/test_d1_crash_recovery.cpp)
    set_target_properties(d1_crash_recovery_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d1_crash_recovery_test PRIVATE ugarit::dbms)
    target_compile_options(d1_crash_recovery_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d1_crash_recovery_test COMMAND d1_crash_recovery_test)

    add_executable(d2_sql_frontend_test tests/test_d2_sql_frontend.cpp)
    set_target_properties(d2_sql_frontend_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d2_sql_frontend_test PRIVATE ugarit::dbms)
    target_compile_options(d2_sql_frontend_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d2_sql_frontend_test COMMAND d2_sql_frontend_test)

    add_executable(d3_sql_row_test tests/test_d3_sql_rows.cpp)
    set_target_properties(d3_sql_row_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d3_sql_row_test PRIVATE ugarit::dbms)
    target_compile_options(d3_sql_row_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d3_sql_row_test COMMAND d3_sql_row_test)

    add_executable(d4_sql_security_test tests/test_d4_sql_security.cpp)
    set_target_properties(d4_sql_security_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d4_sql_security_test PRIVATE ugarit::dbms)
    target_compile_options(d4_sql_security_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d4_sql_security_test COMMAND d4_sql_security_test)

    add_executable(d5_loopback_fixture tests/d5_loopback_fixture.cpp)
    add_executable(d5_loopback_client tests/d5_loopback_client.cpp)
    set_target_properties(d5_loopback_fixture d5_loopback_client PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d5_loopback_fixture PRIVATE ugarit::dbms)
    target_link_libraries(d5_loopback_client PRIVATE ugarit::dbms OpenSSL::SSL)
    target_compile_options(d5_loopback_fixture PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    target_compile_options(d5_loopback_client PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d5_loopback_tls_test
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_d5_loopback.py
                $<TARGET_FILE:d5_loopback_fixture> $<TARGET_FILE:d5_loopback_client>)
    add_test(NAME d5_deployment_tls_test
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_d5_loopback.py
                $<TARGET_FILE:d5_loopback_fixture> $<TARGET_FILE:d5_loopback_client> deployment)
    add_test(NAME d5_ipv6_tls_test
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_d5_loopback.py
                $<TARGET_FILE:d5_loopback_fixture> $<TARGET_FILE:d5_loopback_client> ipv6)
    set_tests_properties(d5_loopback_tls_test d5_deployment_tls_test d5_ipv6_tls_test PROPERTIES TIMEOUT 180)

    add_executable(d6_abi_c17_test tests/test_d6_abi_c17.c)
    set_target_properties(d6_abi_c17_test PROPERTIES
        C_STANDARD 17
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_link_libraries(d6_abi_c17_test PRIVATE ugarit::client)
    target_compile_options(d6_abi_c17_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d6_abi_c17_test COMMAND d6_abi_c17_test)

    add_test(
        NAME d6_cffi_abi_gate
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_d6_cffi_abi.py
            --compiler ${CMAKE_C_COMPILER}
            --header ${CMAKE_CURRENT_SOURCE_DIR}/include/ugarit/libugarit.h
            --include-dir ${CMAKE_CURRENT_SOURCE_DIR}/include
            --framework-include-dir ${UGARIT_FRAMEWORK_DIR}/include
    )

    add_executable(d6_c17_client_e2e tests/d6_c17_client_e2e.c)
    set_target_properties(d6_c17_client_e2e PROPERTIES
        C_STANDARD 17
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_link_libraries(d6_c17_client_e2e PRIVATE ugarit::client)
    target_compile_options(d6_c17_client_e2e PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    if(NOT WIN32)
        target_link_libraries(d6_c17_client_e2e PRIVATE m)
    endif()

    add_test(
        NAME d6_sdk_cli_e2e_test
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_d6_sdk_cli_e2e.py
            $<TARGET_FILE:ugarit-admin>
            $<TARGET_FILE:ugarit-server>
            $<TARGET_FILE:ugarit-cli>
            $<TARGET_FILE:d6_c17_client_e2e>
    )
    set_tests_properties(d6_sdk_cli_e2e_test PROPERTIES TIMEOUT 180)
    add_executable(old_format_dbtest tests/old_format_dbtest.cpp)
    set_target_properties(old_format_dbtest PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    target_link_libraries(old_format_dbtest PRIVATE ugarit::dbms)
    target_include_directories(old_format_dbtest PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
    target_compile_options(old_format_dbtest PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    foreach(_case IN ITEMS create load restore letters convert keys python)
        add_test(NAME dbtest_${_case}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_dbtest.py ${_case}
                    $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli> $<TARGET_FILE:old_format_dbtest>)
        set_tests_properties(dbtest_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} ENVIRONMENT PYTHONUTF8=1)
    endforeach()
    foreach(_case IN ITEMS stopped server)
        add_test(NAME governance_tool_${_case}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_governance_tool.py ${_case}
                    $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli>)
        set_tests_properties(governance_tool_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} ENVIRONMENT PYTHONUTF8=1)
    endforeach()
    foreach(_case IN ITEMS cancel pool)
        add_executable(${_case}_client tests/${_case}_client.cpp)
        set_target_properties(${_case}_client PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
        target_link_libraries(${_case}_client PRIVATE ugarit::client Threads::Threads)
        target_compile_options(${_case}_client PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
        add_test(NAME audit_server_${_case}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_audit_server.py ${_case}
                    $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli> $<TARGET_FILE:${_case}_client>)
        set_tests_properties(audit_server_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} RUN_SERIAL ON)
    endforeach()
    add_executable(cluster_client tests/cluster_client.cpp)
    set_target_properties(cluster_client PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
    target_link_libraries(cluster_client PRIVATE ugarit::client Threads::Threads)
    target_compile_options(cluster_client PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME audit_cluster_failover
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_audit_cluster.py failover
                $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli> $<TARGET_FILE:cluster_client>)
    set_tests_properties(audit_cluster_failover PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} RUN_SERIAL ON)
    if(UGARIT_EDITION STREQUAL "Lite")
        set_tests_properties(audit_server_pool PROPERTIES ENVIRONMENT "UGARIT_LITE=1")
    endif()
    add_test(NAME audit_alerts_delivery
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_audit_alerts.py
                $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli>)
    set_tests_properties(audit_alerts_delivery PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT})
    foreach(_case IN ITEMS postgres odbc hostile)
        add_test(NAME audit_foreign_${_case}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_audit_foreign.py ${_case}
                    $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli>)
        set_tests_properties(audit_foreign_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} SKIP_RETURN_CODE 77)
    endforeach()
    foreach(_case IN ITEMS requests sessions hostile)
        add_test(NAME audit_rest_${_case}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_audit_rest.py ${_case}
                    $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli>)
        set_tests_properties(audit_rest_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} RUN_SERIAL ON)
    endforeach()
    foreach(_case IN ITEMS quick_replies idle_connections statement_limits memory create_users edition_limit_${UGARIT_EDITION})
        add_test(NAME audit_server_${_case}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_audit_server.py ${_case}
                    $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server> $<TARGET_FILE:ugarit-cli>)
        set_tests_properties(audit_server_${_case} PROPERTIES TIMEOUT 180 RUN_SERIAL ON) # They measure time
    endforeach()

    add_executable(d7_column_store_test tests/test_d7_column_store.cpp)
    set_target_properties(d7_column_store_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d7_column_store_test PRIVATE ugarit::dbms)
    target_compile_options(d7_column_store_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d7_column_store_test COMMAND d7_column_store_test)
    set_tests_properties(d7_column_store_test PROPERTIES TIMEOUT 180)

    add_executable(d7b_delta_merge_test tests/test_d7b_delta_merge.cpp)
    set_target_properties(d7b_delta_merge_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d7b_delta_merge_test PRIVATE ugarit::dbms)
    target_compile_options(d7b_delta_merge_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d7b_delta_merge_test COMMAND d7b_delta_merge_test)
    set_tests_properties(d7b_delta_merge_test PROPERTIES TIMEOUT 180)

    add_executable(d7c_table_conversion_test tests/test_d7c_table_conversion.cpp)
    set_target_properties(d7c_table_conversion_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d7c_table_conversion_test PRIVATE ugarit::dbms)
    target_compile_options(d7c_table_conversion_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d7c_table_conversion_test COMMAND d7c_table_conversion_test)
    set_tests_properties(d7c_table_conversion_test PROPERTIES TIMEOUT 180)

    add_executable(d7d_ugaritscript_u1_test tests/test_d7d_ugaritscript_u1.cpp)
    set_target_properties(d7d_ugaritscript_u1_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d7d_ugaritscript_u1_test PRIVATE ugarit::dbms)
    target_compile_options(d7d_ugaritscript_u1_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d7d_ugaritscript_u1_test COMMAND d7d_ugaritscript_u1_test)
    set_tests_properties(d7d_ugaritscript_u1_test PROPERTIES TIMEOUT 180)

    add_executable(d8_analytics_avx2_test tests/test_d8_analytics_avx2.cpp)
    set_target_properties(d8_analytics_avx2_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(d8_analytics_avx2_test PRIVATE ugarit::dbms)
    target_compile_options(d8_analytics_avx2_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME d8_analytics_avx2_test COMMAND d8_analytics_avx2_test)
    set_tests_properties(d8_analytics_avx2_test PROPERTIES TIMEOUT 180)

    add_executable(v1_sql_query_engine_test tests/test_v1_sql_query_engine.cpp)
    set_target_properties(v1_sql_query_engine_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(v1_sql_query_engine_test PRIVATE ugarit::dbms)
    target_compile_options(v1_sql_query_engine_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME v1_sql_query_engine_test COMMAND v1_sql_query_engine_test)
    set_tests_properties(v1_sql_query_engine_test PROPERTIES TIMEOUT 180)

    add_executable(v1_types_ddl_views_triggers_test tests/test_v1_types_ddl_views_triggers.cpp)
    set_target_properties(v1_types_ddl_views_triggers_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(v1_types_ddl_views_triggers_test PRIVATE ugarit::dbms)
    target_compile_options(v1_types_ddl_views_triggers_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME v1_types_ddl_views_triggers_test COMMAND v1_types_ddl_views_triggers_test)
    set_tests_properties(v1_types_ddl_views_triggers_test PROPERTIES TIMEOUT 180)

    add_executable(v1_remote_tx_governance_partition_test tests/test_v1_remote_tx_governance_partition.cpp)
    set_target_properties(v1_remote_tx_governance_partition_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(v1_remote_tx_governance_partition_test PRIVATE ugarit::dbms)
    target_compile_options(v1_remote_tx_governance_partition_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME v1_remote_tx_governance_partition_test COMMAND v1_remote_tx_governance_partition_test)
    set_tests_properties(v1_remote_tx_governance_partition_test PROPERTIES TIMEOUT 180)

    add_executable(v1_sql_pipeline_modules_test tests/test_v1_sql_pipeline_modules.cpp)
    set_target_properties(v1_sql_pipeline_modules_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(v1_sql_pipeline_modules_test PRIVATE ugarit::dbms)
    target_compile_options(v1_sql_pipeline_modules_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME v1_sql_pipeline_modules_test COMMAND v1_sql_pipeline_modules_test)
    set_tests_properties(v1_sql_pipeline_modules_test PROPERTIES TIMEOUT 180)

    add_executable(v1_metadata_monitor_json_matview_test tests/test_v1_metadata_monitor_json_matview.cpp)
    set_target_properties(v1_metadata_monitor_json_matview_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(v1_metadata_monitor_json_matview_test PRIVATE ugarit::dbms)
    target_compile_options(v1_metadata_monitor_json_matview_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME v1_metadata_monitor_json_matview_test COMMAND v1_metadata_monitor_json_matview_test)
    set_tests_properties(v1_metadata_monitor_json_matview_test PROPERTIES TIMEOUT 180)

    add_executable(v1_join_limit_73_test tests/test_v1_join_limit_73.cpp)
    set_target_properties(v1_join_limit_73_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(v1_join_limit_73_test PRIVATE ugarit::dbms)
    target_compile_options(v1_join_limit_73_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME v1_join_limit_73_test COMMAND v1_join_limit_73_test)
    set_tests_properties(v1_join_limit_73_test PROPERTIES TIMEOUT 180)
    # Regression tests for the 1.0.0 audit, one process per case
    set(audit_critical_cases null_cascade drop_dependencies bigint_overflow prepared_recursion
        deep_expression runaway_recursion)
    set(audit_data_cases decimal_sums json_text index_reads schemas unique_index correlated_aliases lag_and_lead region_totals version unique_keys keys_from_1_0_0 orphans foreign_key_reads foreign_key_speed shifting_keys parameters mixed_type_joins
        recursive_queries)
    set(audit_access_cases recursive_name column_grants labels row_policies masking role_and_column_grants audit_log
        savepoints catalog_visibility verifier_users)
    set(audit_limits_cases text_size statement_time statement_memory unicode_text self_joins)
    set(audit_log_cases checkpoint_by_size checkpoint_by_time log_limit idle_proof)
    set(audit_sql_cases distinct_order insert_calculations binary_values copy_to_client drop_cascade union_and_division search_path result_kinds deep_cascades)
    set(audit_backup_cases online archive archive_away rights)
    set(audit_planner_cases estimates join_order many_joins statistics methods index_scans hidden logical)
    set(audit_locks_cases waiting deadlock for_update lock_table rights stops stress closing busy)
    set(audit_storage_cases convert convert_stopped small_cache vacuum by_itself new_key new_key_stopped_1 new_key_stopped_2 protected_keys in_use large_transaction damaged_page)
    set(audit_columns_cases encodings same_as_rows_1 same_as_rows_2 same_as_rows_3 skipped_blocks many_deletes older_tables)
    set(audit_partitions_cases same_as_plain_1 same_as_plain_2 same_as_plain_3 same_as_plain_4 storage changes rules older_tables)
    set(audit_memory_cases same_results_1 same_results_2 uses_disk files many_at_once subqueries)
    set(audit_indexes_cases dbtest transactions reindex reindex_stopped damaged definitions same_as_plain_1 same_as_plain_2 same_as_plain_3 same_as_plain_4)
    set(audit_parallel_cases rows columns partitions little_memory stops settings scheduler many_sessions)
    set(audit_alerts_cases full_disk full_log failed_backup restart rules channels)
    set(audit_geometry_cases same_as_geos functions rules same_as_proj earth_rules earth_index same_as_plain_1 same_as_plain_2)
    set(audit_series_cases functions series by_hour rules forecasts dbtest retention windows_1 windows_2)
    set(audit_aggregates_cases statistics sets lists windows same_rows same_columns divided dbtest)
    set(audit_alter_cases rename_table rename_column types rules dbtest)
    set(audit_json_cases type build change table dbtest)
    set(audit_xml_cases same_as_libxml functions table_function attacks)
    set(audit_graphs_cases dbtest random_graphs rules large)
    set(audit_foreign_cases dbtest parquet damaged rules)
    set(audit_pipes_cases rules once dbtest sending sending_once sending_gap sending_dbtest)
    set(audit_streams_cases reconnect_rows reconnect_columns others rules keep dbtest)
    set(audit_continuous_cases same_rows same_columns worker numbers rules dbtest)
    set(audit_models_cases same_as_onnxruntime networks training dbtest rules limits)
    set(audit_cluster_cases join rules lost_main promote majority check share new_vote dbtest uses away away_copy stress_1 stress_2)
    set(audit_divided_cases dbtest new_server joins queries stopped rules meanwhile space backup turns stress_1 stress_2)
    set(audit_prepared_cases rules after_crash locks streams cluster stress)
    set(audit_merge_cases conflict merge rules rights sessions same_as_single dbtest)
    set(audit_import_cases options rejects rules batches sessions rights dbtest large)
    set(audit_quality_cases scores refuse changes rules health every rights restart)
    set(audit_governance_cases domains rights guards changes maturity restart)
    set(audit_operations_cases components unused uses restart)
    set(audit_scripts_cases language errors routines triggers packages tools jobs rights guide commits ddl python names debugger)
    set(UGARIT_AUDIT_TESTS operations scripts governance quality import merge prepared pipes alter aggregates json cluster divided models continuous streams foreign graphs xml series geometry alerts critical data access limits log sql backup planner locks storage columns partitions memory indexes parallel)
    foreach(_test IN LISTS UGARIT_AUDIT_TESTS)
        add_executable(audit_${_test}_test tests/test_audit_${_test}.cpp)
        set_target_properties(audit_${_test}_test PROPERTIES
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        target_link_libraries(audit_${_test}_test PRIVATE ugarit::dbms)
        target_include_directories(audit_${_test}_test PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
        target_compile_definitions(audit_${_test}_test PRIVATE UGARIT_TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests" UGARITSCRIPT_DIR="${UGARITSCRIPT_DIR}" UGARIT_TEST_PYTHON="${Python3_EXECUTABLE}")
        target_compile_options(audit_${_test}_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
        foreach(_case IN LISTS audit_${_test}_cases)
            add_test(NAME audit_${_test}_${_case} COMMAND audit_${_test}_test ${_case})
            set_tests_properties(audit_${_test}_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT})
            if(_test STREQUAL "access")
                # The same rules for the REST interface
                add_test(NAME audit_rest_access_${_case} COMMAND audit_access_test ${_case})
                set_tests_properties(audit_rest_access_${_case} PROPERTIES TIMEOUT ${UGARIT_TEST_TIMEOUT} ENVIRONMENT "UGARIT_TEST_REST=1")
            endif()
        endforeach()
    endforeach()
    if(NOT UGARIT_TEST_TIMEOUT GREATER 600)
        # 2,000 logins and many queries, slow in debug builds on a busy computer
        set_tests_properties(audit_server_pool audit_divided_queries audit_parallel_partitions PROPERTIES TIMEOUT 600)
    endif()
endif()

if(UGARIT_DBMS_BUILD_FUZZER)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "The DBMS SQL parser fuzzer requires Linux and Clang")
    endif()
    # Compile the parser directly so its branches are visible to the fuzzer.
    add_executable(fuzz_sql_parser tests/fuzz_sql_parser.cpp src/cpp/sql_parser.cpp src/cpp/xml.cpp)
    target_compile_features(fuzz_sql_parser PRIVATE cxx_std_20)
    set_target_properties(fuzz_sql_parser PROPERTIES CXX_EXTENSIONS OFF)
    target_link_libraries(fuzz_sql_parser PRIVATE ugarit::dbms)
    target_compile_options(fuzz_sql_parser PRIVATE ${UGARIT_COMMON_WARNING_FLAGS}
        -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(fuzz_sql_parser PRIVATE -fsanitize=fuzzer,address,undefined)
    if(UGARIT_BUILD_TESTS)
        file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/sql-fuzz-generated")
        add_test(NAME d2_sql_parser_fuzz_smoke COMMAND fuzz_sql_parser -runs=2000 -max_len=4096
            "-dict=${CMAKE_CURRENT_SOURCE_DIR}/tests/sql_parser.dict"
            "${CMAKE_CURRENT_BINARY_DIR}/sql-fuzz-generated"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/sql_parser_seeds")
    endif()
endif()

include(GNUInstallDirs)
install(TARGETS ugarit-server ugarit-admin ugarit-cli
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(TARGETS ugarit_dbms ugaritscript ugarit_framework
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(FILES include/ugarit/libugarit.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ugarit
)
install(FILES ${UGARIT_FRAMEWORK_DIR}/include/ugarit/framework/ugarit_abi.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ugarit/framework
)
install(FILES README.md LICENSE NOTICE packaging/dbtest/dbtest.sql
    DESTINATION ${CMAKE_INSTALL_DOCDIR}
)
if(WIN32)
    install(FILES
        packaging/windows/Install-UgaritService.ps1
        packaging/windows/Uninstall-UgaritService.ps1
        packaging/windows/ugarit-server.conf.example
        DESTINATION share/ugarit-dbms/windows
    )
elseif(APPLE)
    install(FILES
        packaging/macos/com.ugarit.dbms.plist
        packaging/macos/ugarit-server.conf.example
        DESTINATION share/ugarit-dbms/macos
    )
elseif(UNIX)
    install(FILES
        packaging/linux/ugarit-dbms.service
        packaging/linux/ugarit-server.conf.example
        packaging/linux/install.sh
        packaging/linux/uninstall.sh
        packaging/linux/ugarit-dbms-setup
        DESTINATION share/ugarit-dbms/linux
    )
endif()
