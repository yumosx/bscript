CC ?= cc
CPPFLAGS ?=
CFLAGS ?= -Wall -Wextra -g -O2
LDFLAGS ?=
LDLIBS ?=

CPPFLAGS += -Iinclude/bscript

BUILD_DIR := build
SRC_DIR := src
TEST_DIR := tests

SOURCES := $(wildcard $(SRC_DIR)/*.c)
OBJECTS := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/obj/%.o,$(SOURCES))
DEPS := $(OBJECTS:.o=.d)
TARGET := $(BUILD_DIR)/bscript

TEST_SOURCES := $(wildcard $(TEST_DIR)/unit/*.c)
TEST_OBJECTS := $(patsubst $(TEST_DIR)/%.c,$(BUILD_DIR)/tests/%.o,$(TEST_SOURCES) $(TEST_DIR)/support/test_framework.c)
TEST_DEPS := $(TEST_OBJECTS:.o=.d)
TEST_TARGETS := $(patsubst $(TEST_DIR)/unit/%.c,$(BUILD_DIR)/tests/%,$(TEST_SOURCES))
TEST_LIBS := $(BUILD_DIR)/obj/lexer.o $(BUILD_DIR)/obj/parser.o $(BUILD_DIR)/obj/ast.o $(BUILD_DIR)/obj/memory.o $(BUILD_DIR)/obj/vector.o $(BUILD_DIR)/obj/text.o $(BUILD_DIR)/obj/log.o

FORMAT_SOURCES := $(SOURCES) $(wildcard include/bscript/*.h) $(TEST_SOURCES) $(wildcard $(TEST_DIR)/support/*.c) $(wildcard $(TEST_DIR)/include/*.h)

.PHONY: all test clean fmt check

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/obj/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

test: $(TEST_TARGETS)
	@set -e; for test in $(TEST_TARGETS); do ./$$test; done

$(TEST_TARGETS): $(BUILD_DIR)/tests/%: $(BUILD_DIR)/tests/unit/%.o $(BUILD_DIR)/tests/support/test_framework.o $(TEST_LIBS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/tests/%.o: $(TEST_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) -I$(TEST_DIR)/include $(CFLAGS) -MMD -MP -c $< -o $@

fmt:
	clang-format -i $(FORMAT_SOURCES)

check:
	clang-format --dry-run --Werror $(FORMAT_SOURCES)
	cppcheck --enable=all --error-exitcode=1 --suppress=missingIncludeSystem -Iinclude/bscript -I$(TEST_DIR)/include $(SRC_DIR) $(TEST_DIR)

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS) $(TEST_DEPS)
