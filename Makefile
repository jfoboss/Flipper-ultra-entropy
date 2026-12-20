CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer

CORE_SRC = core/sha256.c core/hmac_drbg.c core/health.c core/pool.c core/generator.c core/selftest.c core/esp_proto.c core/oracle_core.c core/picks.c core/kpim.c
CORE_HDR = $(CORE_SRC:.c=.h)
# Firmware-free parts of sources/: bookkeeping, raw tap, TIM2 scheduler,
# Geiger timestamps and board detection, Wi-Fi board link
PORT_SRC = $(CORE_SRC) sources/sources.c sources/geiger.c sources/esp_link.c
PORT_HDR = $(CORE_HDR) sources/sources.h sources/geiger.h sources/esp_link.h

.PHONY: test fap clean screens

test: build/test_core build/test_oracle_core
	./build/test_core
	./build/test_oracle_core

# Atomic Oracle's own tests for oracle_core, unchanged
build/test_oracle_core: tests/test_oracle_core.c core/oracle_core.c core/oracle_core.h
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_oracle_core.c core/oracle_core.c -lm

build/test_core: tests/test_core.c tests/drbg_vectors.h $(PORT_SRC) $(PORT_HDR)
	mkdir -p build
	$(CC) $(CFLAGS) -o $@ tests/test_core.c $(PORT_SRC)

fap:
	ufbt

clean:
	rm -rf build dist

# Screen emulator: renders every screen with the firmware's own u8g2 and fonts
FW_TAG ?= 1.5.1
U8G2 = build/fw/lib/u8g2

$(U8G2)/u8g2.h:
	rm -rf build/fw
	git clone -q --depth 1 --branch $(FW_TAG) --filter=blob:none --sparse \
		https://github.com/flipperdevices/flipperzero-firmware build/fw
	git -C build/fw sparse-checkout set lib/u8g2

screens: $(U8G2)/u8g2.h
	mkdir -p build/screens
	$(CC) -std=gnu11 -O1 -Wall -Wextra -Werror -Itests/emu/include -isystem $(U8G2) \
		-o build/emu_screens tests/emu/emu_main.c tests/emu/emu_canvas.c app/ui.c $(PORT_SRC) \
		$(filter-out %glue.c,$(wildcard $(U8G2)/*.c)) -lm -no-pie -Wl,--unresolved-symbols=ignore-all
	./build/emu_screens build/screens
	python3 tests/emu/render.py build/screens 4
