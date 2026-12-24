cmake_host_system_information(RESULT codename QUERY DISTRIB_VERSION_CODENAME)
if(CMAKE_CROSSCOMPILING OR NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64" OR
   NOT codename STREQUAL "noble" OR NOT Qt6_VERSION VERSION_EQUAL "6.4.2" OR
   NOT Protobuf_VERSION VERSION_EQUAL "3.21.12" OR NOT gRPC_VERSION VERSION_EQUAL "1.51.1")
    message(FATAL_ERROR "Build the Noble package on Ubuntu 24.04 amd64 or a Noble-based host with its distribution dependencies")
endif()

set(SHOOF_DEB_MAINTAINER "" CACHE STRING "Name and email for the local DEB builder")
if(NOT SHOOF_DEB_MAINTAINER MATCHES "^[^<>\r\n]+ <[^<> \r\n@]+@[^<> \r\n@]+>$")
    message(FATAL_ERROR "Set SHOOF_DEB_MAINTAINER to a name and email (Name <email>)")
endif()

set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGE_VERSION "${SHOOF_PACKAGE_VERSION}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Native Linux frontend for OpenSnitch")
set(CPACK_DEBIAN_FILE_NAME "DEB-DEFAULT")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${SHOOF_DEB_MAINTAINER}")
set(CPACK_DEBIAN_PACKAGE_SECTION "net")
set(CPACK_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_DEBIAN_PACKAGE_CONTROL_EXTRA
    "${PROJECT_SOURCE_DIR}/packaging/deb/postinst;${PROJECT_SOURCE_DIR}/packaging/deb/prerm;${PROJECT_SOURCE_DIR}/packaging/deb/postrm")
set(CPACK_DEBIAN_PACKAGE_CONTROL_STRICT_PERMISSION ON)
# The Wayland plug-in is loaded dynamically, and an extracted SDK has no dpkg ownership data for gRPC.
# SQLite's open flags and database settings require a newer version than its linked symbols.
set(CPACK_DEBIAN_PACKAGE_DEPENDS
    "qt6-wayland, libgrpc++1.51t64 (>= 1.51.1), libgrpc29t64 (>= 1.51.1), libsqlite3-0 (>= 3.31.0), python3 (>= 3.11)")
# Installing the frontend alone must not pull in or start the firewall daemon.
set(CPACK_DEBIAN_PACKAGE_SUGGESTS "opensnitch (= 1.8.0-1)")
include(CPack)
