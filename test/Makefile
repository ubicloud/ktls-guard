# Static probes for run.sh. The 32-bit probe exercises the compat
# syscall path, and is built only on x86_64, with gcc-multilib.
PROBES := ulptest uringtest
ifeq ($(shell uname -m),x86_64)
PROBES += ulptest32
endif

all: $(PROBES)

ulptest: ulptest.c
	gcc -O2 -Wall -static -o $@ $<

ulptest32: ulptest.c
	gcc -m32 -O2 -Wall -static -o $@ $<

uringtest: uringtest.c
	gcc -O2 -Wall -static -o $@ $<

clean:
	rm -f ulptest ulptest32 uringtest

.PHONY: all clean
