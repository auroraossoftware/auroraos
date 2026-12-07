PYTHON ?= /usr/bin/python3
CC ?= gcc

ifeq ($(wildcard $(PYTHON)),)
$(error Python interpreter '$(PYTHON)' does not exist)
endif

PY_INCLUDEDIR := $(shell $(PYTHON) -c "import sysconfig; print(sysconfig.get_path('include'))")
ifeq ($(strip $(PY_INCLUDEDIR)),)
$(error Failed to determine Python include directory from $(PYTHON))
endif

CFLAGS := -std=c11 -pthread -D_GNU_SOURCE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -O2 -fPIC \
          -Wall -Wextra -Werror -fstack-protector-strong -I$(PY_INCLUDEDIR)
LDFLAGS := -shared -pthread -Wl,-z,relro,-z,now,-z,noexecstack

TARGET := aurora_seal.so
SRC := aurora_seal.c

.PHONY: all clean verify-abi test

all: $(TARGET)

$(TARGET): $(SRC) Makefile
	$(CC) $(CFLAGS) $< $(LDFLAGS) -o $@

verify-abi: $(TARGET)
	$(PYTHON) -I -S -B -c "import importlib.util; s = importlib.util.spec_from_file_location('aurora_seal', './$(TARGET)'); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); assert sorted(n for n in dir(m) if not n.startswith('__')) == ['apply_stage2_seal', 'get_dumpable', 'set_nondumpable']"

test: verify-abi
	$(PYTHON) -m unittest discover -s . -t .. -p 'test_*.py' -v

clean:
	rm -f $(TARGET)
