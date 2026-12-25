add_executable(ugarit-pgproxy
    src/main.cpp
    src/pg_wire.cpp
    src/pg_session.cpp
)

set_target_properties(ugarit-pgproxy PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_link_libraries(ugarit-pgproxy PRIVATE ugarit::client Threads::Threads)
if(WIN32)
    target_link_libraries(ugarit-pgproxy PRIVATE ws2_32)
endif()

target_compile_options(ugarit-pgproxy PRIVATE ${UGARIT_COMMON_WARNING_FLAGS})

install(TARGETS ugarit-pgproxy RUNTIME DESTINATION bin)
