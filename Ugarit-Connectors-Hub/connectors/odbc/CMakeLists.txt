# ODBC 3.8 driver. Unix needs the unixODBC headers and libodbcinst.
if(WIN32)
    set(ODBC_INSTALLER odbccp32)
    set(ODBC_MANAGER odbc32)
else()
    find_path(ODBC_INCLUDE_DIR sql.h)
    find_library(ODBC_INSTALLER odbcinst)
    find_library(ODBC_MANAGER odbc)
    if(NOT ODBC_INCLUDE_DIR OR NOT ODBC_INSTALLER OR NOT ODBC_MANAGER)
        message(STATUS "unixODBC was not found: the ODBC driver is not built")
        return()
    endif()
endif()

add_library(ugaritodbc SHARED
    src/api.cpp
    src/catalog.cpp
    src/convert.cpp
    src/info.cpp
    src/statement.cpp
    src/text.cpp
    $<$<PLATFORM_ID:Windows>:${CMAKE_CURRENT_SOURCE_DIR}/src/exports.def>
    "${UGARIT_DBMS_DIR}/src/cpp/client_sdk.cpp"
)
set_target_properties(ugaritodbc PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    PREFIX ""
    OUTPUT_NAME "$<IF:$<PLATFORM_ID:Windows>,ugaritodbc,libugaritodbc>"
)
target_include_directories(ugaritodbc PRIVATE "${UGARIT_DBMS_DIR}/include")
if(ODBC_INCLUDE_DIR)
    target_include_directories(ugaritodbc SYSTEM PRIVATE "${ODBC_INCLUDE_DIR}")
endif()
if(WIN32)
    # Other programs load this library, and would not find DLLs beside it. The
    # static OpenSSL comes first, so the linker takes it.
    get_filename_component(OPENSSL_STATIC_DIR "${OPENSSL_SSL_LIBRARY}" DIRECTORY)
    find_library(OPENSSL_STATIC_SSL NAMES libssl.a HINTS "${OPENSSL_STATIC_DIR}" REQUIRED NO_DEFAULT_PATH)
    find_library(OPENSSL_STATIC_CRYPTO NAMES libcrypto.a HINTS "${OPENSSL_STATIC_DIR}" REQUIRED NO_DEFAULT_PATH)
    target_link_libraries(ugaritodbc PRIVATE "${OPENSSL_STATIC_SSL}" "${OPENSSL_STATIC_CRYPTO}")
    target_link_options(ugaritodbc PRIVATE -static)
endif()
target_link_libraries(ugaritodbc PRIVATE ugarit::framework OpenSSL::SSL Threads::Threads ${ODBC_INSTALLER})
target_compile_options(ugaritodbc PRIVATE ${UGARIT_COMMON_WARNING_FLAGS})
if(WIN32)
    target_link_libraries(ugaritodbc PRIVATE ws2_32 advapi32 bcrypt crypt32 user32)
elseif(NOT APPLE)
    target_link_options(ugaritodbc PRIVATE -Wl,--exclude-libs,ALL)
endif()
install(TARGETS ugaritodbc RUNTIME DESTINATION bin LIBRARY DESTINATION lib)
install(FILES README.md DESTINATION odbc)
if(WIN32)
    install(FILES install/install-odbc-driver.ps1 DESTINATION odbc)
endif()

if(UGARIT_CONNECTORS_BUILD_TESTS)
    add_executable(ugarit-odbc-test tests/test_odbc_driver.cpp)
    set_target_properties(ugarit-odbc-test PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
    if(ODBC_INCLUDE_DIR)
        target_include_directories(ugarit-odbc-test SYSTEM PRIVATE "${ODBC_INCLUDE_DIR}")
    endif()
    target_link_libraries(ugarit-odbc-test PRIVATE ${ODBC_MANAGER})
    target_compile_options(ugarit-odbc-test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS})
endif()
