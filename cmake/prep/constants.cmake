# New mingw-w64 headers provide these declarations; avoid redeclaring the handle.
if(WIN32)
    include(CheckCXXSourceCompiles)
    check_cxx_source_compiles("#define WINVER 0x0A00\n#include <windows.h>\nint main() { HSYNTHETICPOINTERDEVICE p = nullptr; return p != nullptr; }" LUMA_NATIVE_SYNTHETIC_POINTER_DEVICE)
    if(LUMA_NATIVE_SYNTHETIC_POINTER_DEVICE)
        add_compile_definitions(LUMA_NATIVE_SYNTHETIC_POINTER_DEVICE=1)
    endif()
endif()

# source assets will be installed from this directory
set(SUNSHINE_SOURCE_ASSETS_DIR "${CMAKE_SOURCE_DIR}/src_assets")

# enable system tray, we will disable this later if we cannot find the required package config on linux
set(SUNSHINE_TRAY 1)

# The companion owns the notification area and pairing UI in managed builds.
# Default builds retain all upstream behavior. Authentication is unchanged.
option(LUMA_MANAGED_UI "Companion owns tray and pairing UI" OFF)
if(LUMA_MANAGED_UI)
    set(SUNSHINE_TRAY 0)
endif()
