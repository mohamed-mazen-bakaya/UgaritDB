cmake_minimum_required(VERSION 3.24)

project(UgaritConnectorsHub VERSION 1.0.0 LANGUAGES C CXX)

option(UGARIT_WERROR "Treat compiler warnings as errors (ON in dev/CI presets)" OFF)
option(UGARIT_CONNECTORS_BUILD_TESTS "Build and register Ugarit Connectors Hub tests" ON)
set(UGARIT_BOUNCYCASTLE_DIR "" CACHE PATH "Folder with the jars bcprov, bcutil and bctls. Turns on the JDBC tests")
set(UGARIT_DBGATE_TOOLS_DIR "" CACHE PATH "Folder of the npm package dbgate-tools. Turns on the test of the DbGate plugin")

set(UGARIT_PGJDBC_JAR "" CACHE FILEPATH "The PostgreSQL driver of Java. Turns on the test that edits rows with it, as DBeaver does")
option(UGARIT_TEST_EXCEL "Test the ODBC driver with the Microsoft Excel of this computer" OFF)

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
add_subdirectory(connectors/mysqlproxy)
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

    add_test(NAME k5_mysqlproxy_test
        COMMAND ${WITH_SERVER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/mysqlproxy/tests/test_mysqlproxy.py $<TARGET_FILE:ugarit-mysqlproxy>)
    set_tests_properties(k5_mysqlproxy_test PROPERTIES TIMEOUT 180 ENVIRONMENT "UGARIT_TEST_DATABASE=dbtest;PYTHONUTF8=1")

    # And while a cluster of three servers is up, whose main server stops.
    set(WITH_CLUSTER ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/with_cluster.py
        $<TARGET_FILE:ugarit-admin> $<TARGET_FILE:ugarit-server>)
    add_test(NAME k1_pgproxy_cluster_test
        COMMAND ${WITH_CLUSTER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/pgproxy/tests/test_cluster.py $<TARGET_FILE:ugarit-pgproxy>)
    add_test(NAME k4_python_cluster_test
        COMMAND ${CMAKE_COMMAND} -E env UGARIT_CLIENT_LIBRARY=$<TARGET_FILE:ugarit_client>
            ${WITH_CLUSTER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/python/tests/test_cluster.py)
    add_test(NAME k5_mysqlproxy_cluster_test
        COMMAND ${WITH_CLUSTER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/mysqlproxy/tests/test_mysql_cluster.py $<TARGET_FILE:ugarit-mysqlproxy>)
    set_tests_properties(k1_pgproxy_cluster_test k4_python_cluster_test k5_mysqlproxy_cluster_test PROPERTIES TIMEOUT 180)

    find_program(NODE_PROGRAM node)
    if(NODE_PROGRAM)
        add_test(NAME k4_dbgate_cluster_test
            COMMAND ${WITH_CLUSTER} ${NODE_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/dbgate-plugin/tests/test_cluster.js)
        set_tests_properties(k4_dbgate_cluster_test PROPERTIES TIMEOUT 180)
        add_test(NAME k4_dbgate_client_test
            COMMAND ${WITH_SERVER} ${NODE_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/dbgate-plugin/tests/test_client.js)
        set_tests_properties(k4_dbgate_client_test PROPERTIES TIMEOUT 180)
        if(UGARIT_DBGATE_TOOLS_DIR)
            add_test(NAME k4_dbgate_plugin_build COMMAND ${NODE_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/dbgate-plugin/build.js)
            add_test(NAME k4_dbgate_plugin_test
                COMMAND ${WITH_SERVER} ${NODE_PROGRAM} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/dbgate-plugin/tests/test_plugin.js ${UGARIT_DBGATE_TOOLS_DIR})
            set_tests_properties(k4_dbgate_plugin_build PROPERTIES FIXTURES_SETUP dbgate_plugin)
            set_tests_properties(k4_dbgate_plugin_test PROPERTIES FIXTURES_REQUIRED dbgate_plugin TIMEOUT 180)
        endif()
    endif()

    find_program(GO_PROGRAM go)
    if(GO_PROGRAM AND NOT WIN32)
        add_test(NAME k4_go_driver_test COMMAND ${WITH_SERVER} ${GO_PROGRAM} test -count=1 .
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/connectors/go)
        # go test gives a test no input, so this one is started by itself.
        add_test(NAME k4_go_cluster_test COMMAND ${WITH_CLUSTER} sh -c
            "${GO_PROGRAM} test -c -o '${CMAKE_CURRENT_BINARY_DIR}/go_cluster_test' . && exec '${CMAKE_CURRENT_BINARY_DIR}/go_cluster_test' -test.v -test.run 'TestCluster|TestAddresses'"
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/connectors/go)
        set_tests_properties(k4_go_driver_test k4_go_cluster_test PROPERTIES TIMEOUT 300
            ENVIRONMENT "CGO_LDFLAGS=-L$<TARGET_FILE_DIR:ugarit_client>;LD_LIBRARY_PATH=$<TARGET_FILE_DIR:ugarit_client>")
    endif()

    find_program(CARGO_PROGRAM cargo)
    if(CARGO_PROGRAM AND NOT WIN32)
        add_test(NAME k4_rust_crate_test COMMAND ${WITH_SERVER} ${CARGO_PROGRAM} test --offline -j 2
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/connectors/rust)
        add_test(NAME k4_rust_cluster_test COMMAND ${WITH_CLUSTER} ${CARGO_PROGRAM} test --offline -j 2 --test server
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/connectors/rust)
        set_tests_properties(k4_rust_crate_test k4_rust_cluster_test PROPERTIES RESOURCE_LOCK cargo TIMEOUT 300
            ENVIRONMENT "UGARIT_CLIENT_LIB_DIR=$<TARGET_FILE_DIR:ugarit_client>;LD_LIBRARY_PATH=$<TARGET_FILE_DIR:ugarit_client>;CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/rust")
    endif()

    if(UGARIT_PGJDBC_JAR)
        find_program(JAVA_PROGRAM java REQUIRED)
        add_test(NAME k1_pgproxy_java_test
            COMMAND ${WITH_SERVER} ${JAVA_PROGRAM} -cp ${UGARIT_PGJDBC_JAR} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/pgproxy/tests/PgJdbcTest.java $<TARGET_FILE:ugarit-pgproxy>)
        set_tests_properties(k1_pgproxy_java_test PROPERTIES TIMEOUT 180 ENVIRONMENT "UGARIT_TEST_DATABASE=dbtest")
    endif()

    if(UGARIT_BOUNCYCASTLE_DIR)
        find_program(JAVA_PROGRAM java REQUIRED)
        set(JDBC_DIR ${CMAKE_CURRENT_BINARY_DIR}/jdbc)
        add_test(NAME k2_jdbc_build
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/jdbc/build.py --bouncycastle ${UGARIT_BOUNCYCASTLE_DIR} --out ${JDBC_DIR})
        set_tests_properties(k2_jdbc_build PROPERTIES FIXTURES_SETUP jdbc)
        add_test(NAME k2_jdbc_cluster_test
            COMMAND ${WITH_CLUSTER} ${JAVA_PROGRAM} -cp ${JDBC_DIR}/ugarit-jdbc.jar ${CMAKE_CURRENT_SOURCE_DIR}/connectors/jdbc/tests/JdbcTest.java)
        set_tests_properties(k2_jdbc_cluster_test PROPERTIES FIXTURES_REQUIRED jdbc TIMEOUT 180)
        foreach(certificate 0 1)
            add_test(NAME k2_jdbc_driver_test_${certificate}
                COMMAND ${WITH_SERVER} ${JAVA_PROGRAM} -cp ${JDBC_DIR}/ugarit-jdbc.jar
                    ${CMAKE_CURRENT_SOURCE_DIR}/connectors/jdbc/tests/JdbcTest.java)
            set_tests_properties(k2_jdbc_driver_test_${certificate} PROPERTIES FIXTURES_REQUIRED jdbc TIMEOUT 180
                ENVIRONMENT "UGARIT_TEST_CLIENT_CERT=${certificate}")
        endforeach()
    endif()

    if(TARGET ugaritodbc)
        add_test(NAME k3_odbc_driver_test
            COMMAND ${WITH_SERVER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/odbc/tests/run_odbc_test.py
                $<TARGET_FILE:ugaritodbc> $<TARGET_FILE:ugarit-odbc-test>)
        add_test(NAME k3_odbc_cluster_test
            COMMAND ${WITH_CLUSTER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/odbc/tests/run_odbc_test.py
                $<TARGET_FILE:ugaritodbc> $<TARGET_FILE:ugarit-odbc-test>)
        set_tests_properties(k3_odbc_driver_test k3_odbc_cluster_test PROPERTIES TIMEOUT 180)
        if(WIN32 AND UGARIT_TEST_EXCEL) # Excel reads the sample database DBTEST.
            add_test(NAME k3_odbc_excel_test
                COMMAND ${WITH_SERVER} ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/connectors/odbc/tests/run_odbc_test.py $<TARGET_FILE:ugaritodbc>
                    powershell -NoProfile -ExecutionPolicy Bypass -File ${CMAKE_CURRENT_SOURCE_DIR}/connectors/odbc/tests/test_excel.ps1)
            set_tests_properties(k3_odbc_excel_test PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE ENVIRONMENT "UGARIT_TEST_DATABASE=dbtest;PYTHONUTF8=1")
        endif()
    endif()
endif()

install(FILES LICENSE DESTINATION .)
install(FILES README.md DESTINATION .)
install(FILES connectors/pgproxy/README.md DESTINATION pgproxy)
install(FILES connectors/mysqlproxy/README.md DESTINATION mysqlproxy)
