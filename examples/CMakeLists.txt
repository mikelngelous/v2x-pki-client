cmake_minimum_required(VERSION 3.16)
project(v2xpki-examples CXX)

if(NOT TARGET v2xpki::facade)
    find_package(v2xpki REQUIRED)
endif()

add_executable(enrol_and_authorize enrol_and_authorize.cpp)
target_link_libraries(enrol_and_authorize PRIVATE v2xpki::facade)
target_compile_features(enrol_and_authorize PRIVATE cxx_std_17)
