cmake_minimum_required(VERSION 3.22.1)
project(hbprobe C)

set(NATIVE_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../native-core")

add_library(hbprobe SHARED
    jni_bridge.c
    "${NATIVE_CORE_DIR}/src/hb_snapshot.c"
    "${NATIVE_CORE_DIR}/src/hb_engine.c"
    "${NATIVE_CORE_DIR}/src/hb_ksu.c"
    "${NATIVE_CORE_DIR}/src/hb_zygisk.c"
    "${NATIVE_CORE_DIR}/src/hb_b2_appzygote.c"
    "${NATIVE_CORE_DIR}/src/hb_keystore_binder.c"
    "${NATIVE_CORE_DIR}/src/hb_json.c"
)

target_include_directories(hbprobe PRIVATE
    "${NATIVE_CORE_DIR}/include"
    "${NATIVE_CORE_DIR}/src"
)

target_compile_options(hbprobe PRIVATE
    -O2
    -Wall
    -Wextra
    -Wno-unused-parameter
    -fvisibility=hidden
    -fno-use-cxa-atexit
)

# Android 15/16/17/18 16KB ELF page-size alignment compliance
target_link_options(hbprobe PRIVATE
    -Wl,-z,max-page-size=16384
)

target_link_libraries(hbprobe
    log
    dl
)

# Batch 2: Pure-C zero-atexit 16KB-aligned canary libraries for B2 LinkerBlockAllocator LIFO test
foreach(CANARY hb_dummy_a hb_dummy_b)
    add_library(${CANARY} SHARED ${CANARY}.c)
    target_compile_options(${CANARY} PRIVATE
        -O2 -Wall -Wextra -fvisibility=hidden -fno-use-cxa-atexit
    )
    target_link_options(${CANARY} PRIVATE
        -Wl,-z,max-page-size=16384
    )
endforeach()

# B15: Minimal 16KB-aligned early task_io_accounting + Binder ioctl zero-delta library
add_library(hb_io_early SHARED hb_io_early.c)
target_include_directories(hb_io_early PRIVATE
    "${NATIVE_CORE_DIR}/src"
)
target_compile_options(hb_io_early PRIVATE
    -O2 -Wall -Wextra -Wno-unused-parameter -fvisibility=hidden -fno-use-cxa-atexit
)
target_link_options(hb_io_early PRIVATE
    -Wl,-z,max-page-size=16384
)
target_link_libraries(hb_io_early dl)
