CC ?= cc
CPPFLAGS ?=
CFLAGS ?= -Wall -Wextra -g -O2
LDFLAGS ?=
LDLIBS ?= -lbpf

CPPFLAGS += -Iinclude/bscript

CPPCHECK ?= cppcheck
# Correctness checks block `make check`; style suggestions are only reported,
# because they include deliberate dead code kept for later features.
CPPCHECK_CHECK_FLAGS := --enable=warning,performance,portability
CPPCHECK_STYLE_FLAGS := --enable=style
CPPCHECK_FLAGS = --inline-suppr --suppress=missingIncludeSystem \
	-Iinclude/bscript -I$(TEST_DIR)/include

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
TEST_LIBS := $(BUILD_DIR)/obj/arch.o $(BUILD_DIR)/obj/lexer.o $(BUILD_DIR)/obj/parser.o $(BUILD_DIR)/obj/ast.o $(BUILD_DIR)/obj/memory.o $(BUILD_DIR)/obj/vector.o $(BUILD_DIR)/obj/text.o $(BUILD_DIR)/obj/log.o $(BUILD_DIR)/obj/sema.o $(BUILD_DIR)/obj/sema_check.o $(BUILD_DIR)/obj/kernel_types.o $(BUILD_DIR)/obj/ir.o $(BUILD_DIR)/obj/ir_lower.o $(BUILD_DIR)/obj/ir_alloc.o $(BUILD_DIR)/obj/ir_dump.o $(BUILD_DIR)/obj/ir_emit.o $(BUILD_DIR)/obj/bpf_program.o $(BUILD_DIR)/obj/record_print.o $(BUILD_DIR)/obj/map_print.o $(BUILD_DIR)/obj/bpf_sys.o $(BUILD_DIR)/obj/tracefs.o


FORMAT_SOURCES := $(SOURCES) $(wildcard include/bscript/*.h) $(TEST_SOURCES) $(wildcard $(TEST_DIR)/support/*.c) $(wildcard $(TEST_DIR)/include/*.h)
PUBLIC_HEADERS := $(wildcard include/bscript/*.h) $(wildcard $(TEST_DIR)/include/*.h)
HEADER_STAMPS := $(patsubst %.h,$(BUILD_DIR)/headers/%.stamp,$(PUBLIC_HEADERS))

.PHONY: all test test-runtime clean fmt check check-headers

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/obj/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

test: $(TEST_TARGETS)
	@set -e; for test in $(TEST_TARGETS); do ./$$test; done

# Loads a real eBPF program and checks the for-loop output. Needs a privileged
# container (default) or root/CAP_BPF on the host; see tests/run-for-loop.sh.
test-runtime:
	tests/run-for-loop.sh

$(TEST_TARGETS): $(BUILD_DIR)/tests/%: $(BUILD_DIR)/tests/unit/%.o $(BUILD_DIR)/tests/support/test_framework.o $(TEST_LIBS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/tests/%.o: $(TEST_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) -I$(TEST_DIR)/include $(CFLAGS) -MMD -MP -c $< -o $@

fmt:
	clang-format -i $(FORMAT_SOURCES)

check: check-headers
	clang-format --dry-run --Werror $(FORMAT_SOURCES)
	$(CPPCHECK) $(CPPCHECK_CHECK_FLAGS) --error-exitcode=1 $(CPPCHECK_FLAGS) $(SRC_DIR) $(TEST_DIR)
	-$(CPPCHECK) $(CPPCHECK_STYLE_FLAGS) $(CPPCHECK_FLAGS) $(SRC_DIR) $(TEST_DIR)

check-headers: $(HEADER_STAMPS)

$(BUILD_DIR)/headers/%.stamp: %.h
	@mkdir -p $(dir $@)
	printf '#include "%s"\n' "$(notdir $<)" | $(CC) $(CPPFLAGS) -I$(TEST_DIR)/include -std=gnu11 -Wall -Wextra -Werror -x c -fsyntax-only -
	@touch $@

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS) $(TEST_DEPS)
