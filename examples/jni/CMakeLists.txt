cmake_minimum_required(VERSION 3.22.1)
project(vendortrap)

add_library(vendortrap SHARED ringbuf.cpp)
