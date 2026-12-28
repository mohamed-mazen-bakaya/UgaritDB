# The queries of the clients on the system tables run in SQLite. It is linked statically,
# so the packages need nothing more.
find_path(UGARIT_SQLITE_INCLUDE_DIR sqlite3.h REQUIRED)
find_library(UGARIT_SQLITE_LIBRARY NAMES libsqlite3.a sqlite3 REQUIRED)

add_executable(ugarit-mysqlproxy
    src/main.cpp
    src/my_wire.cpp
    src/my_tls.cpp
    src/my_sql.cpp
    src/my_translate.cpp
    src/my_define.cpp
    src/my_catalog.cpp
    src/my_session.cpp
)

set_target_properties(ugarit-mysqlproxy PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_link_libraries(ugarit-mysqlproxy PRIVATE ugarit::client OpenSSL::SSL Threads::Threads ${UGARIT_SQLITE_LIBRARY} ${CMAKE_DL_LIBS})
target_include_directories(ugarit-mysqlproxy SYSTEM PRIVATE ${UGARIT_SQLITE_INCLUDE_DIR})
if(WIN32)
    target_link_libraries(ugarit-mysqlproxy PRIVATE ws2_32)
endif()

target_compile_options(ugarit-mysqlproxy PRIVATE ${UGARIT_COMMON_WARNING_FLAGS})

install(TARGETS ugarit-mysqlproxy RUNTIME DESTINATION bin)
