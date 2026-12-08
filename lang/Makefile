CFLAGS = -Wall -g

HEADERS = include/*.h

FRONT = lexer.c ast.c parser.c ut.c
SEMA  = annot.c func.c symtable.c
BACK  = bpflib.c buffer.c probe.c ir.c gen.c
DSL   = dsl.c
SRCS  = $(FRONT) $(SEMA) $(BACK) $(DSL)

OBJS = $(SRCS:.c=.o)

TSRCS = $(FRONT) test.c
TOBJS = $(TSRCS:.c=.o)
TBINS = test.exe

%.o: %.c
	$(CC) $(CFLAGS) -Iinclude -c $< -o $@

all: $(OBJS)
	$(CC) -o bscript $(OBJS) $(LDFLAGS)

test: $(TOBJS)
	$(CC) -o $(TBINS) $(TOBJS) $(LDFLAGS)
	./$(TBINS)

ct:
	rm -f $(TOBJS) $(TBINS)

clean:
	rm -f $(OBJS) bscript

fmt:
	clang-format -i $(SRCS) $(HEADERS)

.PHONY: all clean test ct fmt