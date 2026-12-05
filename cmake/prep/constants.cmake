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
