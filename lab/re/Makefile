# Builds the six lab/re binaries into $(OUT), the same bytes on every run (milestone M7).
# lab/re/build.sh runs it inside the toolchain image with no network; see lab/re/README.md.

OUT ?= out
SRC = src/heapbox.c

SOURCE_DATE_EPOCH = 1764547200
export SOURCE_DATE_EPOCH

CFLAGS = -O2 -g0 -fno-ident -ffile-prefix-map=/src=.
ELF_LDFLAGS = -Wl,--build-id=sha1
PE_LDFLAGS = -Wl,--no-insert-timestamp

# lab/re builds on arm64 alone (build.sh passes --platform linux/arm64), the one kind of machine the six hashes were
# shown on: the native gcc is the aarch64 compiler, and the cross compiler makes the x86-64 files.
ifneq ($(shell dpkg --print-architecture),arm64)
$(error lab/re builds on arm64 alone; run lab/re/build.sh, which passes --platform linux/arm64)
endif
AARCH64_CC = gcc
AARCH64_STRIP = strip
X86_64_CC = x86_64-linux-gnu-gcc
MINGW_CC = x86_64-w64-mingw32-gcc

BINARIES = \
	$(OUT)/heapbox-aarch64-linux-gnu \
	$(OUT)/heapbox-aarch64-linux-gnu-stripped \
	$(OUT)/heapbox-fixed-aarch64-linux-gnu \
	$(OUT)/heapbox-x86_64-linux-gnu \
	$(OUT)/heapbox-fixed-x86_64-linux-gnu \
	$(OUT)/heapbox-x86_64-w64-mingw32.exe

all: $(BINARIES)

$(OUT):
	mkdir -p $(OUT)

$(OUT)/heapbox-aarch64-linux-gnu: $(SRC) | $(OUT)
	$(AARCH64_CC) $(CFLAGS) $(ELF_LDFLAGS) -o $@ $(SRC)

$(OUT)/heapbox-aarch64-linux-gnu-stripped: $(OUT)/heapbox-aarch64-linux-gnu
	$(AARCH64_STRIP) -o $@ $<

$(OUT)/heapbox-fixed-aarch64-linux-gnu: $(SRC) | $(OUT)
	$(AARCH64_CC) $(CFLAGS) -DKNIGHT_FIXED $(ELF_LDFLAGS) -o $@ $(SRC)

$(OUT)/heapbox-x86_64-linux-gnu: $(SRC) | $(OUT)
	$(X86_64_CC) $(CFLAGS) $(ELF_LDFLAGS) -o $@ $(SRC)

$(OUT)/heapbox-fixed-x86_64-linux-gnu: $(SRC) | $(OUT)
	$(X86_64_CC) $(CFLAGS) -DKNIGHT_FIXED $(ELF_LDFLAGS) -o $@ $(SRC)

$(OUT)/heapbox-x86_64-w64-mingw32.exe: $(SRC) | $(OUT)
	$(MINGW_CC) $(CFLAGS) $(PE_LDFLAGS) -o $@ $(SRC)

.PHONY: all
