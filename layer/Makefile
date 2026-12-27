# Linux only; on a Mac use run-mac.sh.
CC ?= cc
OUT ?= build
CFLAGS ?= -O2 -g
ARCH := $(shell uname -m)
SRC := $(wildcard src/*.c)
TESTS := ports messages descriptors notices processes threads events signals
ifeq ($(ARCH),aarch64)
TESTS += cpu raw
BENCH := rtt futex rtt-raw raw-cost
FIXED := -ffixed-x18
# Where programs for arm64 Macs start, and below the layer: see raw.c.
AT := -no-pie -fno-pie -Wl,-Ttext-segment=0x100000000
else
BENCH := rtt futex
AT := -fPIE -pie
endif

LAYER = $(CC) $(CFLAGS) -std=gnu17 -Wall -Wextra -Wno-missing-field-initializers -Werror=implicit -U_FORTIFY_SOURCE \
	-fPIC -fvisibility=hidden -ftls-model=initial-exec $(FIXED) -idirafter include
# Programs see our headers and the compiler's own, never the ones of Linux.
PROGRAM = $(CC) -O1 -g -std=gnu17 -Wall -Wno-unused-value -Wno-unused-result -Wno-stringop-overflow -Wno-array-bounds \
	-U_FORTIFY_SOURCE -ffreestanding -fno-stack-protector -fno-builtin -nostdinc \
	-isystem include -isystem $(shell $(CC) -print-file-name=include)
all: $(OUT)/liblayer.so $(TESTS:%=$(OUT)/%) $(BENCH:%=$(OUT)/%)

$(OUT)/%.o: src/%.c src/layer.h $(wildcard include/*.h include/*/*.h)
	@mkdir -p $(OUT)
	$(LAYER) -c -o $@ $<
$(OUT)/liblayer.so: $(SRC:src/%.c=$(OUT)/%.o)
	$(CC) -shared -o $@ $^ -lpthread -Wl,-z,defs
LINK = $(AT) -L$(OUT) -llayer -Wl,-rpath,'$$ORIGIN'
$(OUT)/%: tests/%.c $(wildcard tests/*.h) $(OUT)/liblayer.so
	$(PROGRAM) -o $@ $< $(LINK)
$(OUT)/rtt: bench/rtt.c tests/t.h $(OUT)/liblayer.so
	$(PROGRAM) -O2 -o $@ $< $(LINK)
$(OUT)/futex: bench/futex.c
	@mkdir -p $(OUT)
	$(CC) -O2 -Wall -o $@ $<
$(OUT)/rtt-raw: bench/rtt.c $(wildcard tests/*.h) $(OUT)/liblayer.so
	$(PROGRAM) -O2 -DRAW -o $@ $< $(LINK)
$(OUT)/raw-cost: bench/raw.c $(wildcard tests/*.h) $(OUT)/liblayer.so
	$(PROGRAM) -O2 -o $@ $< $(LINK)

check: all
	./run-linux.sh $(OUT) $(TESTS)
clean:
	rm -rf $(OUT)
.PHONY: all check clean
