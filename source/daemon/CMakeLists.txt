file(GLOB _daemon_sources CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/source/*.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/source/*.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/source/*.s"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/*.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/*.hpp"
)

add_executable(daemon ${_daemon_sources})
onion_configure_executable(daemon C_STANDARD 11 CXX_STANDARD 20)
target_include_directories(daemon PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${ONIONHEN_THIRD_PARTY_DIR}/cjson"
)
add_dependencies(daemon onion_version)

# Home screen features (Welcome Hub / art logo) need libcurl + SQLite from the
# PS5 payload SDK homebrew prefix. CA bundle is embedded via .incbin.
set(ONION_CURL_ROOT "${PS5_PAYLOAD_SDK}/target/user/homebrew")
set(ONION_CURL_CA_BUNDLE "${ONION_CURL_ROOT}/etc/ca-bundle.crt")
if(NOT EXISTS "${ONION_CURL_ROOT}/include/curl/curl.h" OR
   NOT EXISTS "${ONION_CURL_ROOT}/lib/libcurl.a" OR
   NOT EXISTS "${ONION_CURL_ROOT}/lib/libsqlite3.a" OR
   NOT EXISTS "${ONION_CURL_CA_BUNDLE}")
  message(FATAL_ERROR
    "PS5 payload SDK libcurl/libsqlite3 and CA bundle are required for home screen features "
    "(looked in ${ONION_CURL_ROOT}).")
endif()
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/onion_daemon_curl_ca_bundle.h"
  "#define ONION_CURL_CA_BUNDLE \"${ONION_CURL_CA_BUNDLE}\"\n")
target_compile_definitions(daemon PRIVATE CURL_STATICLIB)
target_compile_options(daemon PRIVATE
  -include "${CMAKE_CURRENT_BINARY_DIR}/onion_daemon_curl_ca_bundle.h"
)
set_source_files_properties(
  "${CMAKE_CURRENT_SOURCE_DIR}/source/home_features.cpp"
  PROPERTIES OBJECT_DEPENDS "${ONION_CURL_CA_BUNDLE}"
)
target_include_directories(daemon SYSTEM PRIVATE "${ONION_CURL_ROOT}/include")
target_link_directories(daemon PRIVATE
  "${ONION_CURL_ROOT}/lib"
  "${PS5_PAYLOAD_SDK}/target/lib"
)
# Supervises private :9020 via external :9021 (raw ELF bytes), then restarts
# staged /data/OnionHEN/bin/util.elf via private :9020 file: URI.
target_link_libraries(daemon PRIVATE
  onion_ipc
  onion_settings
  onion_proc
  onion_rtld
  onion_fps
  onion_x64_reloc
  onion_platform
  onion_ready
  onion_lifecycle
  onion_patch
  onion_plugin_session
  onion_plugin_bridge
  onion_plugin_manager
  onion_elfldr
  onion_sprx
  onion_elfldr_remote
  NineS
  SceSystemService
  SceNotification
  SceRegMgr
  SceUserService
  SceNetCtl
  SceNet
  SceSysCore
  kernel_sys
  curl
  psl
  ssl
  crypto
  zstd
  z
  sqlite3
  png16
  webp
)
