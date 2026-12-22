cmake_minimum_required(VERSION 3.16)
project(dns_analyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_executable(dns-analyzer
    src/main.cpp
    src/logParser.cpp
    src/networkRequest.cpp
    src/standardRequest.cpp
    src/telemetryRequest.cpp
    src/trafficManager.cpp
)

target_compile_options(dns-analyzer PRIVATE -Wall -Wextra)

include(CTest)
if(BUILD_TESTING)
    add_executable(log-parser-tests
        tests/logParser_test.cpp
        src/logParser.cpp
    )
    target_include_directories(log-parser-tests PRIVATE src)
    target_compile_options(log-parser-tests PRIVATE -Wall -Wextra)
    add_test(NAME log_parser_tests COMMAND log-parser-tests)
endif()
