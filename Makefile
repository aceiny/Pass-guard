# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -Iinclude
LDFLAGS = -lssl -lcrypto

# Directories
SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
DATA_DIR = data

# Target executable
TARGET = passguard

# Source files
SRCS = $(wildcard $(SRC_DIR)/*.c)

# Object files
OBJS = $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

# Default target
all: $(BUILD_DIR) $(DATA_DIR) $(TARGET)

# Create build directory
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Create data directory
$(DATA_DIR):
	mkdir -p $(DATA_DIR)

# Link object files to create executable
$(TARGET): $(OBJS)
	$(CC) $(OBJS) $(LDFLAGS) -o $(TARGET)
	@echo "Build complete: $(TARGET)"

# Compile source files to object files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	$(CC) $(CFLAGS) -c $< -o $@

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	rm -f $(TARGET)
	@echo "Clean complete"

# Clean everything including data
cleanall: clean
	rm -rf $(DATA_DIR)
	@echo "All files cleaned"

# Run the application
run: $(TARGET)
	./$(TARGET)

# Rebuild from scratch
rebuild: clean all

# Install dependencies (for reference)
install-deps:
	@echo "Make sure you have OpenSSL development libraries installed:"
	@echo "  Ubuntu/Debian: sudo apt-get install libssl-dev"
	@echo "  Fedora/RHEL:   sudo dnf install openssl-devel"
	@echo "  macOS:         brew install openssl"

.PHONY: all clean cleanall run rebuild install-deps