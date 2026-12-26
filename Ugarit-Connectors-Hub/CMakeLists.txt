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

# The drivers are shared libraries that contain the static ones.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(UGARIT_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(UGARIT_DBMS_BUILD_FUZZER OFF CACHE BOOL "" FORCE)
add_subdirectory("${UGARIT_DBMS_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/_dbms" EXCLUDE_FROM_ALL)

find_package(Threads REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)

add_subdirectory(connectors/pgproxy)
add_subdirectory(connectors/client)
add_subdirectory(connectors/odbc)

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

    # Runs a command while a throwaway server is up.
    set(WITH_SERVER ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/with_server.py
        $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server>)

    add_test(NAME k4_python_driver_test
        COMMAND ${CMAKE_COMMAND} -E env UGARIT_CLIENT_LIBRARY=$<TARGET_FILE:ugarit_client>
            ${WITH_SERVER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/python/tests/test_python_driver.py)
    set_tests_properties(k4_python_driver_test PROPERTIES TIMEOUT 180)

    find_program(NODE_PROGRAM node)
    if(NODE_PROGRAM)
        add_test(NAME k4_dbgate_client_test
            COMMAND ${WITH_SERVER} ${NODE_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/dbgate-plugin/tests/test_client.js)
        set_tests_properties(k4_dbgate_client_test PROPERTIES TIMEOUT 180)
    endif()

    if(TARGET ugaritodbc)
        add_test(NAME k3_odbc_driver_test
            COMMAND ${WITH_SERVER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/odbc/tests/run_odbc_test.py
                $<TARGET_FILE:ugaritodbc> $<TARGET_FILE:ugarit-odbc-test>)
        set_tests_properties(k3_odbc_driver_test PROPERTIES TIMEOUT 180)
    endif()
endif()

install(FILES LICENSE DESTINATION .)
install(FILES README.md DESTINATION .)
install(FILES connectors/pgproxy/README.md DESTINATION pgproxy)
