cmake_minimum_required(VERSION 3.22)
project(shoof LANGUAGES CXX)

option(SHOOF_NOBLE_DEB "Build an Ubuntu 24.04 amd64 DEB" OFF)
option(SHOOF_FEDORA_RPM "Build a Fedora 44 x86_64 RPM" OFF)
set(SHOOF_PACKAGE_VERSION "0.1.6" CACHE STRING "Version for native packages")
if(SHOOF_NOBLE_DEB AND SHOOF_FEDORA_RPM)
    message(FATAL_ERROR "Select one package format per build")
endif()
if((SHOOF_NOBLE_DEB OR SHOOF_FEDORA_RPM) AND
   NOT SHOOF_PACKAGE_VERSION MATCHES "^[0-9]+[.][0-9]+[.][0-9]+(~rc[1-9][0-9]*)?$")
    message(FATAL_ERROR "Set SHOOF_PACKAGE_VERSION to a release or release candidate version")
endif()

find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets DBus)
if(SHOOF_FEDORA_RPM)
    find_package(Protobuf 3.19.6 REQUIRED)
else()
    find_package(Protobuf 3.21 REQUIRED)
endif()
find_package(gRPC CONFIG REQUIRED)
find_package(SQLite3 3.31 REQUIRED)

set(SHOOF_OPEN_SNITCH_PROTO "${CMAKE_CURRENT_SOURCE_DIR}/third_party/opensnitch/ui.proto"
    CACHE FILEPATH "Path to OpenSnitch v1.8.0 proto/ui.proto")
if(NOT EXISTS "${SHOOF_OPEN_SNITCH_PROTO}")
    message(FATAL_ERROR "Set SHOOF_OPEN_SNITCH_PROTO to OpenSnitch v1.8.0 proto/ui.proto")
endif()
get_filename_component(schema "${SHOOF_OPEN_SNITCH_PROTO}" ABSOLUTE)
get_filename_component(schema_dir "${schema}" DIRECTORY)
get_filename_component(schema_name "${schema}" NAME)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${schema}")
file(SHA256 "${schema}" schema_hash)
if(NOT schema_name STREQUAL "ui.proto" OR
   NOT schema_hash STREQUAL "62de7d3661c33558daeae1092cd7eb98cdc05179695f5d41f166b1c8f7ffbd06")
    message(FATAL_ERROR "Expected the unchanged OpenSnitch v1.8.0 proto/ui.proto")
endif()

set(generated "${CMAKE_CURRENT_BINARY_DIR}/generated")
add_custom_command(
    OUTPUT "${generated}/ui.pb.cc" "${generated}/ui.pb.h"
           "${generated}/ui.grpc.pb.cc" "${generated}/ui.grpc.pb.h"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${generated}"
    COMMAND protobuf::protoc "--proto_path=${schema_dir}"
            "--cpp_out=${generated}" "--grpc_out=${generated}"
            "--plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>" "${schema}"
    DEPENDS "${schema}" protobuf::protoc gRPC::grpc_cpp_plugin
    VERBATIM
)
add_library(opensnitch_protocol STATIC "${generated}/ui.pb.cc" "${generated}/ui.grpc.pb.cc")
target_include_directories(opensnitch_protocol PUBLIC "${generated}")
target_link_libraries(opensnitch_protocol PUBLIC protobuf::libprotobuf gRPC::grpc++)

set(noble_schema "${CMAKE_CURRENT_SOURCE_DIR}/third_party/opensnitch/noble/ui.proto")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${noble_schema}")
file(SHA256 "${noble_schema}" noble_schema_hash)
if(NOT noble_schema_hash STREQUAL "96568758240fed5a9c984c71789ad17bc934324149dd4d6a397b41c7b406dc7d")
    message(FATAL_ERROR "Expected the unchanged Ubuntu OpenSnitch 1.5.8.1 proto/ui.proto")
endif()
# Both stock schemas use the same Protobuf package, but their Rule messages differ.
file(READ "${noble_schema}" noble_proto)
string(REPLACE "package protocol;" "package shoof_legacy;" noble_proto "${noble_proto}")
file(CONFIGURE OUTPUT "${generated}/legacy_ui.proto" CONTENT "${noble_proto}" @ONLY)
set(legacy_rpc_paths "${CMAKE_CURRENT_SOURCE_DIR}/cmake/LegacyRpcPaths.cmake")
add_custom_command(
    OUTPUT "${generated}/legacy_ui.pb.cc" "${generated}/legacy_ui.pb.h"
           "${generated}/legacy_ui.grpc.pb.cc" "${generated}/legacy_ui.grpc.pb.h"
    COMMAND protobuf::protoc "--proto_path=${generated}"
            "--cpp_out=${generated}" "--grpc_out=${generated}"
            "--plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>" "${generated}/legacy_ui.proto"
    COMMAND "${CMAKE_COMMAND}" "-DGENERATED=${generated}" -P "${legacy_rpc_paths}"
    DEPENDS "${generated}/legacy_ui.proto" "${legacy_rpc_paths}" protobuf::protoc gRPC::grpc_cpp_plugin
    VERBATIM
)
target_sources(opensnitch_protocol PRIVATE "${generated}/legacy_ui.pb.cc" "${generated}/legacy_ui.grpc.pb.cc")

add_library(shoof_service STATIC src/ui_service.cpp src/legacy_ui_service.cpp)
target_include_directories(shoof_service PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(shoof_service PUBLIC cxx_std_20)
target_compile_options(shoof_service PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(shoof_service PUBLIC Qt6::Core opensnitch_protocol)

add_library(shoof_history STATIC src/activity_history.cpp src/activity_history_store.cpp)
target_include_directories(shoof_history PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_features(shoof_history PUBLIC cxx_std_20)
target_compile_options(shoof_history PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(shoof_history PUBLIC Qt6::Core PRIVATE SQLite::SQLite3)

set(shoof_dashboard_sources
    data/icons.qrc
    src/network_monitor.cpp src/bandwidth_meter.cpp src/country_map.cpp third_party/geography/geography.qrc
    src/dashboard.cpp src/appearance.cpp src/theme_preferences.cpp
    src/activity_export_file.cpp src/rule_draft.cpp src/blocklist_draft.cpp)
add_executable(shoof src/main.cpp src/connection_prompt.cpp src/local_socket.cpp src/prompt_notification.cpp
    src/prompt_notification.h ${shoof_dashboard_sources})
set_target_properties(shoof PROPERTIES AUTOMOC ON AUTORCC ON)
target_compile_features(shoof PRIVATE cxx_std_20)
target_compile_definitions(shoof PRIVATE SHOOF_VERSION="${SHOOF_PACKAGE_VERSION}")
target_compile_options(shoof PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(shoof PRIVATE Qt6::Widgets Qt6::DBus shoof_service shoof_history)

include(CTest)
if(BUILD_TESTING)
    add_executable(ui_service_test tests/ui_service_test.cpp)
    target_link_libraries(ui_service_test PRIVATE shoof_service)
    add_test(NAME ui_service COMMAND ui_service_test)
    set_tests_properties(ui_service PROPERTIES TIMEOUT 10)

    add_executable(connection_prompt_test tests/connection_prompt_test.cpp src/connection_prompt.cpp src/appearance.cpp)
    set_target_properties(connection_prompt_test PROPERTIES AUTOMOC ON)
    target_link_libraries(connection_prompt_test PRIVATE Qt6::Widgets shoof_service)
    add_test(NAME connection_prompt COMMAND connection_prompt_test)
    set_tests_properties(connection_prompt PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 10)

    add_executable(bandwidth_meter_test tests/bandwidth_meter_test.cpp src/bandwidth_meter.cpp)
    set_target_properties(bandwidth_meter_test PROPERTIES AUTOMOC ON)
    target_include_directories(bandwidth_meter_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(bandwidth_meter_test PRIVATE cxx_std_20)
    target_link_libraries(bandwidth_meter_test PRIVATE Qt6::Widgets)
    add_test(NAME bandwidth_meter COMMAND bandwidth_meter_test)
    set_tests_properties(bandwidth_meter PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 10)

    add_executable(dashboard_test tests/dashboard_test.cpp ${shoof_dashboard_sources})
    set_target_properties(dashboard_test PROPERTIES AUTOMOC ON AUTORCC ON)
    target_include_directories(dashboard_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(dashboard_test PRIVATE cxx_std_20)
    target_link_libraries(dashboard_test PRIVATE Qt6::Widgets Qt6::DBus)
    add_test(NAME dashboard COMMAND dashboard_test)
    set_tests_properties(dashboard PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 10)

    add_executable(rule_draft_test tests/rule_draft_test.cpp src/rule_draft.cpp)
    target_include_directories(rule_draft_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(rule_draft_test PRIVATE cxx_std_20)
    target_link_libraries(rule_draft_test PRIVATE Qt6::Core)
    add_test(NAME rule_draft COMMAND rule_draft_test)
    set_tests_properties(rule_draft PROPERTIES TIMEOUT 10)

    add_executable(blocklist_draft_test tests/blocklist_draft_test.cpp src/blocklist_draft.cpp)
    target_include_directories(blocklist_draft_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(blocklist_draft_test PRIVATE cxx_std_20)
    target_link_libraries(blocklist_draft_test PRIVATE Qt6::Widgets)
    add_test(NAME blocklist_draft COMMAND blocklist_draft_test)
    set_tests_properties(blocklist_draft PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen" TIMEOUT 10)

    add_executable(activity_export_file_test tests/activity_export_file_test.cpp src/activity_export_file.cpp)
    target_include_directories(activity_export_file_test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(activity_export_file_test PRIVATE cxx_std_20)
    target_link_libraries(activity_export_file_test PRIVATE Qt6::Core)
    add_test(NAME activity_export_file COMMAND activity_export_file_test)
    set_tests_properties(activity_export_file PROPERTIES TIMEOUT 10)

    add_executable(activity_history_store_test tests/activity_history_store_test.cpp)
    target_link_libraries(activity_history_store_test PRIVATE shoof_history SQLite::SQLite3)
    add_test(NAME activity_history_store COMMAND activity_history_store_test)
    set_tests_properties(activity_history_store PROPERTIES TIMEOUT 10)

    add_executable(activity_history_test tests/activity_history_test.cpp)
    target_link_libraries(activity_history_test PRIVATE shoof_history SQLite::SQLite3)
    add_test(NAME activity_history COMMAND activity_history_test)
    set_tests_properties(activity_history PROPERTIES TIMEOUT 10)
endif()

include(GNUInstallDirs)
install(TARGETS shoof RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(PROGRAMS packaging/shoof-verify-daemon DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}")
install(FILES data/shoof.desktop DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
install(FILES data/shoof.svg DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps")
install(FILES data/shoof.png DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/128x128/apps")
install(FILES LICENSE third_party/opensnitch/README.md third_party/geography/NOTICE.md
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/shoof")

if(SHOOF_NOBLE_DEB)
    install(FILES packaging/copyright DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/shoof")
    install(PROGRAMS packaging/install-shoof DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}" RENAME shoof-setup)
    include(cmake/NoblePackage.cmake)
elseif(SHOOF_FEDORA_RPM)
    include(cmake/FedoraPackage.cmake)
endif()
