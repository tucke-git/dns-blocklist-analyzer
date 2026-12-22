cmake_minimum_required(VERSION 3.16)
project(dns_analyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(dns-analyzer
    src/main.cpp
    src/networkRequest.cpp
    src/standardRequest.cpp
    src/telemetryRequest.cpp
    src/trafficManager.cpp
)

target_compile_options(dns-analyzer PRIVATE -Wall -Wextra)
