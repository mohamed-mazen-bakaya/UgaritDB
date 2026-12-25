cmake_minimum_required(VERSION 3.24)

project(UgaritConnectorsHub VERSION 1.0.0 LANGUAGES C CXX)

option(UGARIT_WERROR "Treat compiler warnings as errors (ON in dev/CI presets)" OFF)
option(UGARIT_CONNECTORS_BUILD_TESTS "Build and register Ugarit Connectors Hub tests" ON)

set(UGARIT_COMMON_WARNING_FLAGS -Wall -Wextra -Wpedantic)
if(UGARIT_WERROR)
    list(APPEND UGARIT_COMMON_WARNING_FLAGS -Werror)
endif()

set(UGARIT_DBMS_DIR "" CACHE PATH "Path to Ugarit-DBMS source tree")
if(NOT UGARIT_DBMS_DIR)
    foreach(_dbms_cand IN ITEMS
        "${CMAKE_CURRENT_SOURCE_DIR}/../Ugarit-DBMS"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/Ugarit-DBMS")
        if(EXISTS "${_dbms_cand}/CMakeLists.txt")
            set(UGARIT_DBMS_DIR "${_dbms_cand}")
            break()
        endif()
    endforeach()
endif()
if(NOT EXISTS "${UGARIT_DBMS_DIR}/CMakeLists.txt")
    message(FATAL_ERROR
        "Missing Ugarit-DBMS at '${UGARIT_DBMS_DIR}'. Place Ugarit-DBMS alongside Ugarit-Connectors-Hub or pass -DUGARIT_DBMS_DIR=...")
endif()

if(NOT UGARIT_FRAMEWORK_DIR)
    foreach(_fw_cand IN ITEMS
        "${CMAKE_CURRENT_SOURCE_DIR}/../Ugarit-Framwork"
        "${CMAKE_CURRENT_SOURCE_DIR}/../IBS-Ugarit-Framwork"
        "${UGARIT_DBMS_DIR}/../Ugarit-Framwork"
        "${UGARIT_DBMS_DIR}/../IBS-Ugarit-Framwork"
        "${UGARIT_DBMS_DIR}/third_party/Ugarit-Framwork")
        if(EXISTS "${_fw_cand}/CMakeLists.txt")
            set(UGARIT_FRAMEWORK_DIR "${_fw_cand}" CACHE PATH "Path to Ugarit-Framwork source tree" FORCE)
            break()
        endif()
    endforeach()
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
        NAME k1_dbms_pin_check
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/scripts/verify_dbms_pin.py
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
