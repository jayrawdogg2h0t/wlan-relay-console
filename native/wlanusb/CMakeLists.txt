cmake_minimum_required(VERSION 3.22)
project(wlanusb LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

set(LIBUSB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/libusb")
set(DEVOURER_DIR "${CMAKE_CURRENT_SOURCE_DIR}/devourer")

find_library(ANDROID_LOG_LIBRARY log REQUIRED)

execute_process(
    COMMAND sh "${LIBUSB_DIR}/build-aux/gen-describe.sh"
            "${LIBUSB_DIR}" "${LIBUSB_DIR}/libusb/version_describe.h"
    RESULT_VARIABLE LIBUSB_DESCRIBE_RESULT
    OUTPUT_QUIET
    ERROR_VARIABLE LIBUSB_DESCRIBE_ERROR)
if(NOT LIBUSB_DESCRIBE_RESULT EQUAL 0)
    message(FATAL_ERROR "libusb version header generation failed: ${LIBUSB_DESCRIBE_ERROR}")
endif()

add_library(wlanusb_libusb STATIC
    "${LIBUSB_DIR}/libusb/core.c"
    "${LIBUSB_DIR}/libusb/descriptor.c"
    "${LIBUSB_DIR}/libusb/hotplug.c"
    "${LIBUSB_DIR}/libusb/io.c"
    "${LIBUSB_DIR}/libusb/sync.c"
    "${LIBUSB_DIR}/libusb/strerror.c"
    "${LIBUSB_DIR}/libusb/os/linux_usbfs.c"
    "${LIBUSB_DIR}/libusb/os/events_posix.c"
    "${LIBUSB_DIR}/libusb/os/threads_posix.c"
    "${LIBUSB_DIR}/libusb/os/linux_netlink.c")
target_include_directories(wlanusb_libusb PUBLIC
    "${LIBUSB_DIR}/libusb"
    "${LIBUSB_DIR}/libusb/os"
    "${LIBUSB_DIR}/android")
target_compile_options(wlanusb_libusb PRIVATE -fvisibility=hidden -pthread)
target_link_libraries(wlanusb_libusb PUBLIC ${ANDROID_LOG_LIBRARY})

set(DEVOURER_LIBUSB_TARGET wlanusb_libusb CACHE STRING "" FORCE)
set(DEVOURER_LOG_MAX_LEVEL "WARN" CACHE STRING "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(DEVOURER_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
add_subdirectory("${DEVOURER_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/devourer")

add_library(wlanusb SHARED
    "${CMAKE_CURRENT_SOURCE_DIR}/jni/UsbWifiBridge.cpp")
target_include_directories(wlanusb PRIVATE "${DEVOURER_DIR}/src")
target_link_libraries(wlanusb PRIVATE
    devourer
    wlanusb_libusb
    ${ANDROID_LOG_LIBRARY})
target_compile_options(wlanusb PRIVATE -fexceptions)
