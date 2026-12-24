# Release-only overlay of vcpkg's built-in x64-windows-static triplet.
# scripts/tags/build_oss_db.py only reads <triplet>/lib/*.lib and never uses
# debug/lib/, so skipping Debug builds cuts cold vcpkg compile time roughly in half.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_BUILD_TYPE release)
