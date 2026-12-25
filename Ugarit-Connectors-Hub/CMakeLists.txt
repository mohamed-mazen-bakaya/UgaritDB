cmake_minimum_required(VERSION 3.24)

project(UgaritConnectorsHub VERSION 1.0.0 LANGUAGES C CXX)

option(UGARIT_WERROR "Treat compiler warnings as errors (ON in dev/CI presets)" OFF)
option(UGARIT_CONNECTORS_BUILD_TESTS "Build and register Ugarit Connectors Hub tests" ON)

set(UGARIT_COMMON_WARNING_FLAGS -Wall -Wextra -Wpedantic)
if(UGARIT_WERROR)
    list(APPEND UGARIT_COMMON_WARNING_FLAGS -Werror)
endif()

# The hub lives inside the UgaritDB tree and builds as its own package.
get_filename_component(UGARIT_DBMS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
if(NOT EXISTS "${UGARIT_DBMS_DIR}/include/ugarit/libugarit.h")
    message(FATAL_ERROR
        "Missing UgaritDB at '${UGARIT_DBMS_DIR}'. Build Ugarit-Connectors-Hub from inside the UgaritDB source tree.")
endif()

set(UGARIT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(UGARIT_DBMS_BUILD_FUZZER OFF CACHE BOOL "" FORCE)
add_subdirectory("${UGARIT_DBMS_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/_dbms" EXCLUDE_FROM_ALL)

find_package(Threads REQUIRED)

add_subdirectory(connectors/pgproxy)

if(UGARIT_CONNECTORS_BUILD_TESTS)
    include(CTest)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)

    add_custom_target(k1_test_deps ALL DEPENDS ugarit-admin ugarit-server)

    add_test(
        NAME k1_dbms_abi_check
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/verify_dbms_abi.py
    )

    add_test(
        NAME k1_pgproxy_e2e_test
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/connectors/pgproxy/tests/test_k1_pgproxy_e2e.py
            $<TARGET_FILE:ugarit-admin>
            $<TARGET_FILE:ugarit-server>
            $<TARGET_FILE:ugarit-pgproxy>
    )
    set_tests_properties(k1_pgproxy_e2e_test PROPERTIES TIMEOUT 180)
endif()

install(FILES LICENSE DESTINATION .)
install(FILES connectors/pgproxy/README.md DESTINATION .)
