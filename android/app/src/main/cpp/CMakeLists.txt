cmake_minimum_required(VERSION 3.22.1)
project(clyntis_jni LANGUAGES C CXX)

add_library(clyntis_ffi SHARED IMPORTED)
set_target_properties(clyntis_ffi PROPERTIES
    IMPORTED_LOCATION "${CMAKE_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}/libclyntis_ffi.so"
    IMPORTED_SONAME "libclyntis_ffi.so"
)

add_library(clyntis_jni SHARED
    clyntis_jni.c
)

target_include_directories(clyntis_jni PRIVATE
    "${CMAKE_SOURCE_DIR}/../../../../../crates/ffi/include"
)

target_link_options(clyntis_jni PRIVATE
    "-Wl,-z,max-page-size=16384"
)

find_library(log-lib log)

target_link_libraries(clyntis_jni
    clyntis_ffi
    ${log-lib}
)
