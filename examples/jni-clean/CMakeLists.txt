cmake_minimum_required(VERSION 3.22.1)
project(vendorclean)

add_library(vendorclean SHARED ringbuf.cpp)
target_link_options(vendorclean PRIVATE "LINKER:-z,max-page-size=16384")
# Enabled via Gradle: -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON
