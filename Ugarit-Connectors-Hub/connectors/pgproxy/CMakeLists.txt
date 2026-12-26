# The queries of the clients on the system tables run in SQLite. It is linked statically,
# so the packages need nothing more.
find_path(UGARIT_SQLITE_INCLUDE_DIR sqlite3.h REQUIRED)
find_library(UGARIT_SQLITE_LIBRARY NAMES libsqlite3.a sqlite3 REQUIRED)

add_executable(ugarit-pgproxy
    src/main.cpp
    src/pg_wire.cpp
    src/pg_session.cpp
    src/pg_catalog.cpp
    src/pg_commands.cpp
)

set_target_properties(ugarit-pgproxy PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_link_libraries(ugarit-pgproxy PRIVATE ugarit::client Threads::Threads ${UGARIT_SQLITE_LIBRARY} ${CMAKE_DL_LIBS})
target_include_directories(ugarit-pgproxy SYSTEM PRIVATE ${UGARIT_SQLITE_INCLUDE_DIR})
if(WIN32)
    target_link_libraries(ugarit-pgproxy PRIVATE ws2_32)
endif()

target_compile_options(ugarit-pgproxy PRIVATE ${UGARIT_COMMON_WARNING_FLAGS})

install(TARGETS ugarit-pgproxy RUNTIME DESTINATION bin)
