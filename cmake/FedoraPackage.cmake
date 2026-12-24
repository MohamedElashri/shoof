cmake_host_system_information(RESULT distro QUERY DISTRIB_ID)
cmake_host_system_information(RESULT release QUERY DISTRIB_VERSION_ID)
if(CMAKE_CROSSCOMPILING OR NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64" OR
   NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT distro STREQUAL "fedora" OR NOT release STREQUAL "44")
    message(FATAL_ERROR "Build the Fedora package on Fedora Linux 44 x86_64 with its distribution dependencies")
endif()

set(CPACK_GENERATOR "RPM")
set(CPACK_PACKAGE_VERSION "${SHOOF_PACKAGE_VERSION}")
set(CPACK_PACKAGE_VENDOR "shoof contributors")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Native Linux frontend for OpenSnitch")
set(CPACK_RPM_PACKAGE_URL "https://github.com/MohamedElashri/shoof")
set(CPACK_PACKAGING_INSTALL_PREFIX "/usr")
set(CPACK_PACKAGE_RELOCATABLE OFF)
set(CPACK_INSTALL_DEFAULT_DIRECTORY_PERMISSIONS
    OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
set(CPACK_RPM_FILE_NAME "RPM-DEFAULT")
set(CPACK_RPM_PACKAGE_ARCHITECTURE "x86_64")
# The bundled OpenSnitch schema retains its upstream GPL-3.0 license.
set(CPACK_RPM_PACKAGE_LICENSE "GPL-3.0-or-later AND GPL-3.0-only AND CC-BY-4.0")
set(CPACK_RPM_PACKAGE_RELEASE "1")
set(CPACK_RPM_PACKAGE_RELEASE_DIST ON)
set(CPACK_RPM_PACKAGE_RELOCATABLE OFF)
# Fedora 44's Qt Widgets provider also ships the Wayland and XCB platform plugins.
set(CPACK_RPM_PACKAGE_AUTOREQPROV "yes")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION "/usr/libexec" "/usr/share/applications" "/usr/share/licenses")
set(CPACK_RPM_USER_FILELIST "%license /usr/share/licenses/shoof/LICENSE")
include(CPack)
