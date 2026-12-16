cmake_minimum_required(VERSION 3.20)
project(lume_linux_app VERSION 0.1.0 LANGUAGES C)

find_package(PkgConfig REQUIRED)
pkg_check_modules(GTK4 REQUIRED IMPORTED_TARGET gtk4)

add_executable(lume-linux-app src/main.c)
target_link_libraries(lume-linux-app PRIVATE PkgConfig::GTK4)
target_compile_features(lume-linux-app PRIVATE c_std_11)
target_compile_options(lume-linux-app PRIVATE -Wall -Wextra -Wpedantic)
