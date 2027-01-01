cmake_minimum_required(VERSION 3.25)

# Must be set before the first project()/enable_language().
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

project(trexida CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Exceptions must be on for every target: the core reports invariant violations by throwing
# (see include/trex/error.hpp). Stated explicitly so a stray reconfigure cannot lose it.
# (MSVC and icx-cl need the flag; GCC and Clang enable exceptions by default and reject /EHsc.)
add_compile_options($<$<OR:$<CXX_COMPILER_ID:MSVC>,$<CXX_COMPILER_ID:IntelLLVM>>:/EHsc>)

# The core's log sink opens its file with `fopen`, which MSVC deprecates in favour of `fopen_s`.
# `fopen_s` does not exist on the other platforms this project builds for, so the deprecation is
# silenced project-wide instead - the plugin target already did this for itself.
add_compile_definitions($<$<CXX_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>)

# The static libraries are linked into the plugin shared object, so their objects must be
# position-independent: a no-op on Windows, required on Linux and macOS.
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Convention from the upstream trexida README and from scripts/build-*.bat: callers set
# `%IDASDK%` (the SDK root, e.g. `E:\dev\ida-sdk-9.3`) and optionally `%IDADIR%`. Two
# canonical layouts exist:
#     <IDA_SDK_DIR>/             CMakeLists.txt  src/  ida-cmake/    <-- SDK + sibling checked out
#     <IDA_SDK_DIR>/src/         CMakeLists.txt                ida-cmake/    <-- SDK src layout
# Accept either: `IDA_SDK_DIR` is the SDK root; `IDA_SDK_SRC_DIR` defaults to `<root>/src`.
set(IDA_SDK_DIR "$ENV{IDASDK}" CACHE PATH "IDA SDK root (parent of src/ and lib/)")
# The value this build derived itself. An explicit -DIDA_SDK_SRC_DIR= is never overwritten, but a
# cached value that this build produced is re-derived whenever IDA_SDK_DIR changes, so a new SDK
# cannot leave the previous run's headers and ida.lib in place. (The marker is only seeded when it
# does not exist yet: `CACHE INTERNAL` implies FORCE, so re-seeding it every configure would erase
# what the previous run recorded.)
if(NOT DEFINED TREX_SDK_SRC_AUTO)
  set(TREX_SDK_SRC_AUTO "" CACHE INTERNAL "IDA_SDK_SRC_DIR value derived from IDA_SDK_DIR")
endif()
if(NOT IDA_SDK_SRC_DIR OR "${IDA_SDK_SRC_DIR}" STREQUAL "${TREX_SDK_SRC_AUTO}")
  if(EXISTS "${IDA_SDK_DIR}/include/hexrays.hpp")
    set(IDA_SDK_SRC_DIR "${IDA_SDK_DIR}")
  else()
    set(IDA_SDK_SRC_DIR "${IDA_SDK_DIR}/src")
  endif()
  set(TREX_SDK_SRC_AUTO "${IDA_SDK_SRC_DIR}" CACHE INTERNAL "")
  set(IDA_SDK_SRC_DIR "${IDA_SDK_SRC_DIR}" CACHE PATH "IDA SDK src/ directory (contains include/, lib/)" FORCE)
endif()
set(IDA_SDK_SRC_DIR "${IDA_SDK_SRC_DIR}" CACHE PATH "IDA SDK src/ directory (contains include/, lib/)")
# A cached SDK that no longer matches the environment would silently build the plugin against
# the wrong ida-sdk tag, and the plugin then refuses to load in the running IDA. `IDASDK` may
# name either the SDK root or its `src/` directory (the build scripts pass the resolved `src/`
# path as -DIDA_SDK_DIR=), so the environment value is resolved the same way and compared
# against the directory this build actually uses. Both sides are normalized: CMake writes
# forward slashes, the environment may carry backslashes, and the two may differ by case, `..`
# or a symlink.
if(DEFINED ENV{IDASDK} AND NOT "$ENV{IDASDK}" STREQUAL "")
  set(TREX_SDK_ENV "$ENV{IDASDK}")
  if(NOT EXISTS "${TREX_SDK_ENV}/include/hexrays.hpp")
    set(TREX_SDK_ENV "${TREX_SDK_ENV}/src")
  endif()
  file(TO_CMAKE_PATH "${TREX_SDK_ENV}" TREX_SDK_ENV)
  file(TO_CMAKE_PATH "${IDA_SDK_SRC_DIR}" TREX_SDK_CACHED)
  if(EXISTS "${TREX_SDK_ENV}")
    file(REAL_PATH "${TREX_SDK_ENV}" TREX_SDK_ENV)
  endif()
  if(EXISTS "${TREX_SDK_CACHED}")
    file(REAL_PATH "${TREX_SDK_CACHED}" TREX_SDK_CACHED)
  endif()
  string(TOLOWER "${TREX_SDK_ENV}" TREX_SDK_ENV)
  string(TOLOWER "${TREX_SDK_CACHED}" TREX_SDK_CACHED)
  if(NOT TREX_SDK_CACHED STREQUAL TREX_SDK_ENV)
    message(FATAL_ERROR
      "IDASDK ($ENV{IDASDK}) resolves to ${TREX_SDK_ENV}, but this build uses ${IDA_SDK_SRC_DIR}; "
      "delete the build directory or pass -DIDA_SDK_DIR= / -DIDA_SDK_SRC_DIR= explicitly")
  endif()
endif()
set(IDA_INSTALL_DIR "$ENV{IDADIR}" CACHE PATH "IDA installation directory (plugin DLL is deployed here)")
option(TREX_BUILD_TESTS "Build the test executables" ON)
option(TREX_COVERAGE "Instrument project targets for llvm-cov source-based coverage (icx-cl only)" OFF)
if(TREX_COVERAGE AND WIN32)
  # The profile runtime in icx-cl 2026.1 crashes while writing the profile of an
  # incrementally linked image, so disable incremental linking for coverage builds.
  foreach(_kind EXE SHARED MODULE)
    foreach(_cfg DEBUG RELWITHDEBINFO)
      string(REPLACE "/Qoption,link,/INCREMENTAL" "/Qoption,link,/INCREMENTAL:NO"
        CMAKE_${_kind}_LINKER_FLAGS_${_cfg}
        "${CMAKE_${_kind}_LINKER_FLAGS_${_cfg}}")
    endforeach()
  endforeach()
endif()
function(trex_enable_coverage target)
  if(TREX_COVERAGE)
    target_compile_options(${target} PRIVATE -fprofile-instr-generate -fcoverage-mapping)
    target_link_options(${target} PRIVATE -fprofile-instr-generate)
  endif()
endfunction()
if(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
  set(TREX_COMPILER_NAME "MSVC")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "IntelLLVM")
  if(NOT CMAKE_CXX_COMPILER MATCHES "icx-cl")
    message(FATAL_ERROR "IntelLLVM build requires the MSVC-compatible driver icx-cl, got: ${CMAKE_CXX_COMPILER}")
  endif()
  set(TREX_COMPILER_NAME "Intel oneAPI (icx-cl)")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
  set(TREX_COMPILER_NAME "${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
else()
  message(FATAL_ERROR
    "Unsupported compiler id '${CMAKE_CXX_COMPILER_ID}': need MSVC, IntelLLVM (icx-cl), GCC or Clang")
endif()
message(STATUS "trexida: compiler = ${TREX_COMPILER_NAME}")

if(NOT EXISTS "${IDA_SDK_SRC_DIR}/include/hexrays.hpp")
  message(FATAL_ERROR "IDA SDK headers not found at '${IDA_SDK_SRC_DIR}/include' (set -DIDA_SDK_DIR= or -DIDA_SDK_SRC_DIR=)")
endif()
# ------------------------------------------------------- IDA import library ---
# The SDK's stub library is named per platform (ida.lib / libida.so / libida.dylib) and lives in
# a directory named per architecture and platform. Older SDK tags (v9.2, v9.3.0-release,
# v9.3.0-sdk.1) spell that directory with the compiler in it ('x64_win_vc_64',
# 'x64_linux_gcc_64', 'x64_mac_clang_64'); v9.3.0-sdk.2 and everything newer drop it
# ('x64_win_64', 'x64_linux_64', 'x64_mac_64'). Same library either way, so probe both layouts.
if(WIN32)
  set(TREX_LIB_NAME "ida.lib")
elseif(APPLE)
  set(TREX_LIB_NAME "libida.dylib")
else()
  set(TREX_LIB_NAME "libida.so")
endif()

# Resolve one architecture's stub library, or empty when this SDK tag does not ship it.
# Resolve the stub inside one directory: the documented name first, then the other spellings of
# the same library (IDA 9.5 ships the macOS stub as libida.tbd, others add a version suffix).
# The SDK puts libidalib next to it; that is a different library and never a match.
function(trex_stub_file_in_dir dir lib_name out)
  set(_found "")
  if(EXISTS "${dir}/${lib_name}")
    set(_found "${dir}/${lib_name}")
  else()
    # The same library under another spelling, but only for the platform the caller asked for:
    # IDA 9.5 ships the macOS stub as libida.tbd and some tags append a version, and the SDK puts
    # libidalib next to it, which is a different library.
    string(FIND "${lib_name}" "." _dot)
    math(EXPR _stem_len "${_dot}")
    string(SUBSTRING "${lib_name}" 0 ${_stem_len} _stem)
    string(SUBSTRING "${lib_name}" ${_dot} -1 _ext_wanted)
    set(_exts "${_ext_wanted}")
    if(_ext_wanted STREQUAL ".dylib")
      list(APPEND _exts ".tbd")
    elseif(_ext_wanted STREQUAL ".tbd")
      list(APPEND _exts ".dylib")
    endif()
    foreach(_ext ${_exts})
      file(GLOB _files "${dir}/${_stem}${_ext}" "${dir}/${_stem}${_ext}.*" "${dir}/${_stem}.*${_ext}")
      foreach(_file ${_files})
        get_filename_component(_name "${_file}" NAME)
        string(TOLOWER "${_name}" _name)
        if(NOT _name MATCHES "idalib")
          if(NOT _found OR _name STRLESS _best)
            set(_found "${_file}")
            set(_best "${_name}")
          endif()
        endif()
      endforeach()
    endforeach()
  endif()
  set(${out} "${_found}" PARENT_SCOPE)
endfunction()

# Resolve one architecture's stub library, empty when the SDK tag does not ship it.
function(trex_ida_lib_for_arch arch lib_name out)
  set(_found "")
  # The requested library's extension fixes the platform, so a Linux link can never land on the
  # macOS stub the SDK ships in the same tree (both directories exist for every architecture).
  string(FIND "${lib_name}" "." _dot)
  string(SUBSTRING "${lib_name}" ${_dot} -1 _ext)
  if(_ext STREQUAL ".dylib" OR _ext STREQUAL ".tbd")
    set(_platform "mac")
    set(_cands ${arch}_mac_64 "${arch}_mac_clang_64")
  elseif(_ext STREQUAL ".so")
    set(_platform "linux")
    set(_cands ${arch}_linux_64 "${arch}_linux_gcc_64")
  else()
    set(_platform "win")
    set(_cands ${arch}_win_64 "${arch}_win_vc_64")
  endif()
  file(GLOB _entries "${IDA_SDK_SRC_DIR}/lib/*")
  set(_names "")
  foreach(_entry ${_entries})
    get_filename_component(_name "${_entry}" NAME)
    string(TOLOWER "${_name}" _name)
    list(APPEND _names "${_name}")
  endforeach()
  # Documented spellings first, matched case-insensitively: the tags differ only in the case of
  # these directory names, which a case-sensitive runner sees and macOS hides.
  foreach(_cand ${_cands})
    string(TOLOWER "${_cand}" _cand)
    list(FIND _names "${_cand}" _index)
    if(NOT _index EQUAL -1)
      list(GET _entries ${_index} _dir)
      trex_stub_file_in_dir("${_dir}" "${lib_name}" _file)
      if(_file)
        set(_found "${_file}")
        break()
      endif()
    endif()
  endforeach()
  # Then whatever the tag called the directory for this architecture and platform.
  if(NOT _found)
    foreach(_entry ${_entries})
      get_filename_component(_name "${_entry}" NAME)
      string(TOLOWER "${_name}" _name)
      if(_name MATCHES "^${arch}_${_platform}")
        trex_stub_file_in_dir("${_entry}" "${lib_name}" _file)
        if(_file)
          set(_found "${_file}")
          break()
        endif()
      endif()
    endforeach()
  endif()
  # A tag that ships one multi-architecture stub at the top of lib/ instead of per-architecture
  # directories: take it when lipo confirms the requested architecture is one of its slices.
  if(NOT _found)
    trex_stub_file_in_dir("${IDA_SDK_SRC_DIR}/lib" "${lib_name}" _root_file)
    if(_root_file)
      set(_lipo_arch "${arch}")
      if(arch STREQUAL "x64")
        set(_lipo_arch "x86_64")
      endif()
      if(APPLE)
        execute_process(COMMAND lipo -archs "${_root_file}"
                        OUTPUT_VARIABLE _archs OUTPUT_STRIP_TRAILING_WHITESPACE
                        ERROR_QUIET RESULT_VARIABLE _lipo_rc)
        if(_lipo_rc EQUAL 0 AND _archs MATCHES "(^| )${_lipo_arch}( |$)")
          set(_found "${_root_file}")
        endif()
      else()
        set(_found "${_root_file}")
      endif()
    endif()
  endif()
  set(${out} "${_found}" PARENT_SCOPE)
endfunction()

set(TREX_ARCH "x64")
set(_trex_osx_n 0)
if(APPLE AND CMAKE_OSX_ARCHITECTURES)
  list(LENGTH CMAKE_OSX_ARCHITECTURES _trex_osx_n)
  list(GET CMAKE_OSX_ARCHITECTURES 0 _trex_first_arch)
else()
  set(_trex_first_arch "${CMAKE_SYSTEM_PROCESSOR}")
endif()
string(TOLOWER "${_trex_first_arch}" _trex_first_arch)
if(_trex_first_arch MATCHES "^(arm64|aarch64)$")
  set(TREX_ARCH "arm64")
endif()

set(IDA_LIB "")
if(_trex_osx_n GREATER 1)
  # Universal macOS: link against the per-architecture stubs merged with lipo, which is what the
  # SDK's own idasdkConfig.cmake does for CMAKE_OSX_ARCHITECTURES with several entries.
  set(_trex_parts "")
  foreach(_arch IN LISTS CMAKE_OSX_ARCHITECTURES)
    string(TOLOWER "${_arch}" _arch)
    if(_arch MATCHES "^(arm64|aarch64)$")
      set(_ida_arch "arm64")
    elseif(_arch MATCHES "^(x86_64|x64|amd64)$")
      set(_ida_arch "x64")
    else()
      message(FATAL_ERROR "Unsupported macOS architecture '${_arch}'")
    endif()
    trex_ida_lib_for_arch("${_ida_arch}" "${TREX_LIB_NAME}" _trex_part)
    if(NOT _trex_part)
      message(FATAL_ERROR
        "IDA stub library for '${_arch}' not found under '${IDA_SDK_SRC_DIR}/lib'")
    endif()
    list(APPEND _trex_parts "${_trex_part}")
  endforeach()
  set(_trex_merged "${CMAKE_BINARY_DIR}/_ida_universal/${TREX_LIB_NAME}")
  file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/_ida_universal")
  list(REMOVE_DUPLICATES _trex_parts)
  list(LENGTH _trex_parts _trex_part_count)
  if(_trex_part_count EQUAL 1)
    # One stub serves every architecture: copy it instead of asking lipo to merge one file. The
    # copy keeps its own name, which need not be the documented one (libida.tbd on SDK 9.5).
    file(COPY "${_trex_parts}" DESTINATION "${CMAKE_BINARY_DIR}/_ida_universal")
    get_filename_component(_trex_part_name "${_trex_parts}" NAME)
    set(_trex_merged "${CMAKE_BINARY_DIR}/_ida_universal/${_trex_part_name}")
  else()
    execute_process(COMMAND lipo -create ${_trex_parts} -output "${_trex_merged}"
                  RESULT_VARIABLE _trex_lipo_rc)
  if(NOT _trex_lipo_rc EQUAL 0)
    message(FATAL_ERROR "lipo failed merging the IDA stub libraries (${_trex_lipo_rc})")
  endif()
  endif()
  set(IDA_LIB "${_trex_merged}")
else()
  trex_ida_lib_for_arch("${TREX_ARCH}" "${TREX_LIB_NAME}" IDA_LIB)
endif()

if(NOT IDA_LIB)
      file(GLOB _trex_sdk_libdirs "${IDA_SDK_SRC_DIR}/lib/*")
    message(FATAL_ERROR
      "IDA import library '${TREX_LIB_NAME}' not found under '${IDA_SDK_SRC_DIR}/lib' "
      "for architecture '${_arch}' (the SDK tag ships: ${_trex_sdk_libdirs}); "
      "set -DIDA_SDK_SRC_DIR to the SDK's src directory")
endif()
message(STATUS "trexida: IDA import library = ${IDA_LIB}")

# ------------------------------------------------------------ ida settings ---
add_library(trex_ida_settings INTERFACE)
target_include_directories(trex_ida_settings INTERFACE "${IDA_SDK_SRC_DIR}/include")
target_compile_definitions(trex_ida_settings INTERFACE __IDP__ __EA64__=1)
target_link_libraries(trex_ida_settings INTERFACE "${IDA_LIB}")
if(WIN32)
  # __NT__ selects the Windows branch of the SDK headers; the CRT macros silence the deprecation
  # warnings the SDK's own string helpers would otherwise produce.
  target_compile_definitions(trex_ida_settings INTERFACE
    __NT__ _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE)
  target_compile_options(trex_ida_settings INTERFACE /W3 /wd4996 /wd4267 /wd4244 /wd4100)
else()
  # Exactly one platform macro: pro.h defines __UNIX__ itself for every non-__NT__ target, so
  # listing __UNIX__ here as well only duplicates what the SDK already guarantees. The plugin
  # entry point is declared by loader.hpp with default visibility, so hiding everything else
  # keeps the dynamic symbol table to the one symbol IDA looks up.
  if(APPLE)
    target_compile_definitions(trex_ida_settings INTERFACE __MAC__)
  else()
    target_compile_definitions(trex_ida_settings INTERFACE __LINUX__)
  endif()
  if(TREX_ARCH STREQUAL "arm64" AND _trex_osx_n LESS 2)
    target_compile_definitions(trex_ida_settings INTERFACE __ARM__)
  endif()
  # IDA's printf dialect adds %a for ::ea_t (see the qsnprintf documentation in pro.h), which
  # GCC's standard format checker reads as double and flags for every address the plugin logs.
  # msg()/warning() are declared AS_PRINTF, so the checker cannot be taught the extension.
  target_compile_options(trex_ida_settings INTERFACE
    -fno-strict-aliasing -fvisibility=hidden -Wno-format)
endif()

# ------------------------------------------------------------------ targets ---
# Core: IDA-free, so it builds and runs without the SDK.
file(GLOB TREX_CORE_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/trex/*.cpp")
add_library(trex_core STATIC ${TREX_CORE_SOURCES})
target_include_directories(trex_core PUBLIC "${CMAKE_SOURCE_DIR}/include")
# The core's log sink takes a std::mutex, which on Linux needs the pthread runtime.
find_package(Threads REQUIRED)
target_link_libraries(trex_core PUBLIC Threads::Threads)
trex_enable_coverage(trex_core)

# Inter-procedural type propagation: IDA-free, uses only the core's public headers. Deliberately not
# linked into trex_port_cli, so the differential gate keeps exercising the untouched upstream path.
file(GLOB TREX_INTERPROC_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/analysis/*.cpp")
if(TREX_INTERPROC_SOURCES)
  add_library(trex_interproc STATIC ${TREX_INTERPROC_SOURCES})
  target_include_directories(trex_interproc PUBLIC "${CMAKE_SOURCE_DIR}/src")
  target_link_libraries(trex_interproc PUBLIC trex_core)
  trex_enable_coverage(trex_interproc)
endif()

# Reference Ghidra-text frontend: IDA-free, used by the differential tests.
file(GLOB TREX_REF_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/src/frontends/lifted/*.cpp")
if(TREX_REF_SOURCES)
  add_library(trex_ref_frontend STATIC ${TREX_REF_SOURCES})
  target_link_libraries(trex_ref_frontend PUBLIC trex_core)
  trex_enable_coverage(trex_ref_frontend)
endif()

if(TREX_BUILD_TESTS AND TREX_REF_SOURCES)
  add_executable(trex_port_cli "${CMAKE_SOURCE_DIR}/tools/port_cli.cpp")
  target_link_libraries(trex_port_cli PRIVATE trex_ref_frontend)
  trex_enable_coverage(trex_port_cli)

  file(GLOB TREX_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/tests/*.cpp")
  if(TREX_TEST_SOURCES)
    include(FetchContent)
    set(BUILD_GMOCK ON CACHE BOOL "Build googlemock together with googletest" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "Do not install googletest" FORCE)
    FetchContent_Declare(googletest
      GIT_REPOSITORY https://github.com/google/googletest.git
      GIT_TAG v1.18.0
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(googletest)

    enable_testing()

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
    target_link_libraries(trex_unit_tests PRIVATE GTest::gmock_main)
    trex_enable_coverage(trex_unit_tests)
    add_test(NAME trex_unit_tests COMMAND trex_unit_tests)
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
trex_enable_coverage(trexida)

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
