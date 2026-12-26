# libugarit.h as a shared library, for the drivers that load it at run time.
add_library(ugarit_client SHARED "${UGARIT_DBMS_DIR}/src/cpp/client_sdk.cpp")
set_target_properties(ugarit_client PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    PREFIX ""
    OUTPUT_NAME "$<IF:$<PLATFORM_ID:Windows>,ugarit_client,libugarit_client>"
)
target_include_directories(ugarit_client PUBLIC "${UGARIT_DBMS_DIR}/include")
target_compile_definitions(ugarit_client PUBLIC UGARIT_SHARED PRIVATE UGARIT_BUILDING_LIBRARY)
target_link_libraries(ugarit_client PRIVATE ugarit::framework OpenSSL::SSL Threads::Threads)
target_include_directories(ugarit_client PUBLIC $<TARGET_PROPERTY:ugarit_framework,INTERFACE_INCLUDE_DIRECTORIES>)
if(WIN32)
    target_link_libraries(ugarit_client PRIVATE ws2_32 advapi32 crypt32)
elseif(NOT APPLE)
    target_link_options(ugarit_client PRIVATE -Wl,--exclude-libs,ALL)
endif()
target_compile_options(ugarit_client PRIVATE ${UGARIT_COMMON_WARNING_FLAGS})
install(TARGETS ugarit_client RUNTIME DESTINATION bin LIBRARY DESTINATION lib ARCHIVE DESTINATION lib)