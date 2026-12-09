# SPDX-License-Identifier: MIT
#
# Makefile for BPFDoor eBPF Conversion
# Supports both Linux and Windows eBPF (using eBPF for Windows)
#

# Detect platform
ifeq ($(OS),Windows_NT)
    PLATFORM := windows
else
    UNAME_S := $(shell uname -s)
    ifeq ($(UNAME_S),Linux)
        PLATFORM := linux
    else
        $(error Unsupported platform: $(UNAME_S))
    endif
endif

# Directories
SRC_DIR := .
OUT_DIR := out
INCLUDE_DIR := include

# Toolchain
CLANG := clang
CC := gcc

# Output files
BPF_OBJ_LINUX := $(OUT_DIR)/bpfdoor_ebpf.o
BPF_OBJ_WINDOWS := $(OUT_DIR)/bpfdoor_ebpf_windows.o
USERSPACE_LINUX := $(OUT_DIR)/bpfdoor_linux
USERSPACE_WINDOWS := $(OUT_DIR)/bpfdoor_windows.exe

# Compiler flags
COMMON_FLAGS := -Wall -Wextra -Wno-unused-value -O2 -g
INCLUDES := -I$(INCLUDE_DIR) -I../../ebpf-for-windows/include -I../../ebpf-for-windows/external/bpftool -I../../ebpf-for-windows/external/ebpf-verifier/src

# Linux-specific flags
LINUX_BPF_CFLAGS := -D__TARGET_ARCH_x86 -D__LINUX_BPF__ $(COMMON_FLAGS)
LINUX_BPF_INCLUDES := -I/usr/include/bpf -I/usr/include $(INCLUDES)
LINUX_USER_CFLAGS := $(COMMON_FLAGS)

# Windows-specific flags
WINDOWS_BPF_CFLAGS := $(COMMON_FLAGS) -DPLATFORM_WINDOWS
WINDOWS_USER_CFLAGS := $(COMMON_FLAGS)

.PHONY: all clean build-ebpf build-linux build-userspace-linux build-userspace-windows help

# Default target - show help
all: help

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

# eBPF Builds
ifeq ($(PLATFORM),windows)
build-ebpf: $(BPF_OBJ_WINDOWS)
else
build-ebpf: $(BPF_OBJ_LINUX)
endif

$(BPF_OBJ_LINUX): $(SRC_DIR)/bpfdoor_ebpf.c | $(OUT_DIR)
	@echo "=== Building eBPF for Linux ==="
	$(CLANG) $(LINUX_BPF_CFLAGS) $(LINUX_BPF_INCLUDES) \
		-target bpf \
		-D__BPF_TRACING__ \
		-c $< -o $@
	@echo "Built: $@"

$(BPF_OBJ_WINDOWS): $(SRC_DIR)/bpfdoor_ebpf.c | $(OUT_DIR)
	@echo "=== Building eBPF for Windows ==="
	$(CLANG) $(WINDOWS_BPF_CFLAGS) $(INCLUDES) \
		-target bpf \
		-O2 \
		-c $< -o $@
	@echo "Built: $@"

# Userspace Builds
# Convenience: build eBPF object + Linux userspace in one step
build-linux: $(BPF_OBJ_LINUX) $(USERSPACE_LINUX)

build-userspace-linux: $(USERSPACE_LINUX)

$(USERSPACE_LINUX): $(SRC_DIR)/bpfdoor_linux.c | $(OUT_DIR)
	@echo "=== Building Userspace for Linux ==="
	$(CC) $(LINUX_USER_CFLAGS) $< -o $@ -lbpf
	@echo "Built: $@"

build-userspace-windows: $(USERSPACE_WINDOWS)

$(USERSPACE_WINDOWS): $(SRC_DIR)/bpfdoor_windows.c | $(OUT_DIR)
	@echo "=== Building Userspace for Windows ==="
	$(CLANG) $(WINDOWS_USER_CFLAGS) $(INCLUDES) $< -o $@ -L../../ebpf-for-windows/x64/Debug -lEbpfApi
	@echo "Built: $@"

# Clean
clean:
	rm -rf $(OUT_DIR)

# Help
help:
	@echo "BPFDoor eBPF Conversion - Build System"
	@echo ""
	@echo "Targets:"
	@echo "  build-linux             Build eBPF object + Linux userspace in one step"
	@echo "  build-ebpf              Build eBPF filter (Linux by default, set PLATFORM=windows for Windows)"
	@echo "  build-userspace-linux   Build Linux userspace agent (bpfdoor_linux.c)"
	@echo "  build-userspace-windows Build Windows userspace agent"
	@echo "  clean                   Remove build artifacts"
	@echo ""
	@echo "Usage:"
	@echo "  make build-linux                        # compile everything for Linux"
	@echo "  make build-userspace-linux              # userspace only (uses prebuilt .o)"
	@echo "  make build-ebpf PLATFORM=windows"
	@echo "  make build-userspace-windows"
