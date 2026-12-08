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

TEST_SOURCES := $(wildcard $(TEST_DIR)/unit/*.c) $(wildcard $(TEST_DIR)/support/*.c)
TEST_OBJECTS := $(patsubst $(TEST_DIR)/%.c,$(BUILD_DIR)/tests/%.o,$(TEST_SOURCES))
TEST_DEPS := $(TEST_OBJECTS:.o=.d)
TEST_TARGET := $(BUILD_DIR)/tests/run_tests

FORMAT_SOURCES := $(SOURCES) $(wildcard include/bscript/*.h) $(TEST_SOURCES) $(wildcard $(TEST_DIR)/include/*.h)

.PHONY: all test clean fmt check

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/obj/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(TEST_TARGET): $(TEST_OBJECTS) $(BUILD_DIR)/obj/lexer.o $(BUILD_DIR)/obj/ut.o
	@mkdir -p $(dir $@)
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
