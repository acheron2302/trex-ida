cmake_minimum_required(VERSION 3.25)

# Must be set before the first project()/enable_language().
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

project(trexida CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Exceptions must be on for every target: the core reports invariant violations by throwing
# (see include/trex/error.hpp). Stated explicitly so a stray reconfigure cannot lose it.
add_compile_options(/EHsc)

# Convention from the upstream trexida README and from scripts/build-*.bat: callers set
# `%IDASDK%` (the SDK root, e.g. `E:\dev\ida-sdk-9.3`) and optionally `%IDADIR%`. Two
# canonical layouts exist:
#     <IDA_SDK_DIR>/             CMakeLists.txt  src/  ida-cmake/    <-- SDK + sibling checked out
#     <IDA_SDK_DIR>/src/         CMakeLists.txt                ida-cmake/    <-- SDK src layout
# Accept either: `IDA_SDK_DIR` is the SDK root; `IDA_SDK_SRC_DIR` defaults to `<root>/src`.
set(IDA_SDK_DIR "$ENV{IDASDK}" CACHE PATH "IDA SDK root (parent of src/ and lib/)")
if(NOT IDA_SDK_SRC_DIR)
  if(EXISTS "${IDA_SDK_DIR}/include/hexrays.hpp")
    set(IDA_SDK_SRC_DIR "${IDA_SDK_DIR}")
  else()
    set(IDA_SDK_SRC_DIR "${IDA_SDK_DIR}/src")
  endif()
  # The derived value is written over whatever was cached, so an explicit -DIDA_SDK_DIR= on the
  # next configure re-derives it instead of keeping the previous run's SDK.
  set(IDA_SDK_SRC_DIR "${IDA_SDK_SRC_DIR}" CACHE PATH "IDA SDK src/ directory (contains include/, lib/)" FORCE)
endif()
set(IDA_SDK_SRC_DIR "${IDA_SDK_SRC_DIR}" CACHE PATH "IDA SDK src/ directory (contains include/, lib/)")
# A cached SDK that no longer matches the environment would silently build the plugin against
# the wrong ida-sdk tag, and the plugin then refuses to load in the running IDA. The paths are
# compared after normalization: CMake writes them with forward slashes, the environment may
# carry backslashes.
if(DEFINED ENV{IDASDK} AND NOT "$ENV{IDASDK}" STREQUAL "")
  file(REAL_PATH "${IDA_SDK_DIR}" TREX_SDK_CACHED)
  file(REAL_PATH "$ENV{IDASDK}" TREX_SDK_ENV)
  if(NOT TREX_SDK_CACHED STREQUAL TREX_SDK_ENV)
    message(FATAL_ERROR
      "IDASDK ($ENV{IDASDK}) differs from the cached IDA_SDK_DIR (${IDA_SDK_DIR}); "
      "delete the build directory or pass -DIDA_SDK_DIR= / -DIDA_SDK_SRC_DIR= explicitly")
  endif()
endif()
set(IDA_INSTALL_DIR "$ENV{IDADIR}" CACHE PATH "IDA installation directory (plugin DLL is deployed here)")
option(TREX_BUILD_TESTS "Build the test executables" ON)
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
  set(TREX_COMPILER_NAME "MSVC")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "IntelLLVM")
  if(NOT CMAKE_CXX_COMPILER MATCHES "icx-cl")
    message(FATAL_ERROR "IntelLLVM build requires the MSVC-compatible driver icx-cl, got: ${CMAKE_CXX_COMPILER}")
  endif()
  set(TREX_COMPILER_NAME "Intel oneAPI (icx-cl)")
else()
  message(FATAL_ERROR "Unsupported compiler id '${CMAKE_CXX_COMPILER_ID}': need MSVC or IntelLLVM (icx-cl)")
endif()
message(STATUS "trexida: compiler = ${TREX_COMPILER_NAME}")

if(NOT EXISTS "${IDA_SDK_SRC_DIR}/include/hexrays.hpp")
  message(FATAL_ERROR "IDA SDK headers not found at '${IDA_SDK_SRC_DIR}/include' (set -DIDA_SDK_DIR= or -DIDA_SDK_SRC_DIR=)")
endif()
# Older SDK tags (v9.2, v9.3.0-release, v9.3.0-sdk.1) put the Windows x64 import library in
# 'lib/x64_win_vc_64'; v9.3.0-sdk.2 and everything newer use 'lib/x64_win_64'. Same library, so
# accept either layout.
set(IDA_LIB "")
foreach(_ida_lib_dir "x64_win_64" "x64_win_vc_64")
  if(EXISTS "${IDA_SDK_SRC_DIR}/lib/${_ida_lib_dir}/ida.lib")
    set(IDA_LIB "${IDA_SDK_SRC_DIR}/lib/${_ida_lib_dir}/ida.lib")
  endif()
endforeach()
if(NOT IDA_LIB)
  message(FATAL_ERROR
    "IDA import library not found: no ida.lib in '${IDA_SDK_SRC_DIR}/lib/x64_win_64' or "
    "'${IDA_SDK_SRC_DIR}/lib/x64_win_vc_64' (set -DIDA_SDK_SRC_DIR=)")
endif()
message(STATUS "trexida: IDA import library = ${IDA_LIB}")

# ------------------------------------------------------------ ida settings ---
add_library(trex_ida_settings INTERFACE)
target_include_directories(trex_ida_settings INTERFACE "${IDA_SDK_SRC_DIR}/include")
target_compile_definitions(trex_ida_settings INTERFACE
  __NT__ __IDP__ __EA64__=1 _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE)
target_link_libraries(trex_ida_settings INTERFACE "${IDA_LIB}")
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
  target_compile_options(trex_ida_settings INTERFACE /W3 /wd4996 /wd4267 /wd4244 /wd4100)
else()
  target_compile_options(trex_ida_settings INTERFACE /W3 /wd4996 /wd4267 /wd4244 /wd4100)
endif()

# ------------------------------------------------------------------ targets ---
# Core: IDA-free, so it builds and runs without the SDK.
file(GLOB TREX_CORE_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/trex/*.cpp")
add_library(trex_core STATIC ${TREX_CORE_SOURCES})
target_include_directories(trex_core PUBLIC "${CMAKE_SOURCE_DIR}/include")

# Inter-procedural type propagation: IDA-free, uses only the core's public headers. Deliberately not
# linked into trex_port_cli, so the differential gate keeps exercising the untouched upstream path.
file(GLOB TREX_INTERPROC_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/analysis/*.cpp")
if(TREX_INTERPROC_SOURCES)
  add_library(trex_interproc STATIC ${TREX_INTERPROC_SOURCES})
  target_include_directories(trex_interproc PUBLIC "${CMAKE_SOURCE_DIR}/src")
  target_link_libraries(trex_interproc PUBLIC trex_core)
endif()

# Reference Ghidra-text frontend: IDA-free, used by the differential tests.
file(GLOB TREX_REF_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/frontends/lifted/*.cpp")
if(TREX_REF_SOURCES)
  add_library(trex_ref_frontend STATIC ${TREX_REF_SOURCES})
  target_link_libraries(trex_ref_frontend PUBLIC trex_core)
endif()

if(TREX_BUILD_TESTS AND TREX_REF_SOURCES)
  add_executable(trex_port_cli "${CMAKE_SOURCE_DIR}/tools/port_cli.cpp")
  target_link_libraries(trex_port_cli PRIVATE trex_ref_frontend)

  file(GLOB TREX_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/tests/*.cpp")
  if(TREX_TEST_SOURCES)
    add_executable(trex_unit_tests ${TREX_TEST_SOURCES})
    target_include_directories(trex_unit_tests PRIVATE "${CMAKE_SOURCE_DIR}/tests")
    # The type planner is IDA-free, so its decisions (offsets, extents, gaps) are unit-testable
    # without a database. Only that plugin source is pulled in; the rest of src/plugin needs the
    # IDA SDK.
    target_sources(trex_unit_tests PRIVATE
      "${CMAKE_SOURCE_DIR}/src/plugin/type_plan.cpp")
    target_include_directories(trex_unit_tests PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_compile_definitions(trex_unit_tests PRIVATE TREX_FIXTURE_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures/lifted")
    target_link_libraries(trex_unit_tests PRIVATE trex_ref_frontend)
    if(TARGET trex_interproc)
      target_link_libraries(trex_unit_tests PRIVATE trex_interproc)
    endif()
  endif()
endif()

# The plugin.
file(GLOB TREX_IDA_SOURCES CONFIGURE_DEPENDS
  "${CMAKE_SOURCE_DIR}/src/frontends/ida/*.cpp"
  "${CMAKE_SOURCE_DIR}/src/plugin/*.cpp")
add_library(trexida SHARED ${TREX_IDA_SOURCES})
set_target_properties(trexida PROPERTIES PREFIX "" OUTPUT_NAME "trexida")
target_include_directories(trexida PRIVATE
  "${CMAKE_SOURCE_DIR}/src/frontends/ida"
  "${CMAKE_SOURCE_DIR}/src/plugin")
target_link_libraries(trexida PRIVATE trex_core)
if(TARGET trex_interproc)
  target_link_libraries(trexida PRIVATE trex_interproc)
endif()
if(TREX_REF_SOURCES)
  target_link_libraries(trexida PRIVATE trex_ref_frontend)
endif()
target_link_libraries(trexida PRIVATE trex_ida_settings)

if(IDA_INSTALL_DIR)
  add_custom_command(TARGET trexida POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:trexida>" "${IDA_INSTALL_DIR}/plugins/"
    COMMENT "Deploying trexida to ${IDA_INSTALL_DIR}/plugins")

  # IDA searches the per-user plugin directory before <IDADIR>/plugins, so a copy left there
  # shadows every rebuild. Refresh such a copy instead of silently shipping a stale plugin.
  # (An `if(EXISTS)` guard is used because the directory is optional.)
  set(TREX_IDA_USER_PLUGIN_DIR "$ENV{APPDATA}/Hex-Rays/IDA Pro/plugins")
  if(EXISTS "${TREX_IDA_USER_PLUGIN_DIR}/trexida.dll")
    add_custom_command(TARGET trexida POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:trexida>" "${TREX_IDA_USER_PLUGIN_DIR}/"
      COMMENT "Refreshing the per-user copy in ${TREX_IDA_USER_PLUGIN_DIR} (it would shadow this build)")
  endif()
endif()
