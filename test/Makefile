# Static probes for run.sh. Only on x86_64:
# - ulptest32 takes the 32-bit compat syscall path, and needs gcc-multilib.
# - sockcalltest takes socketcall(2), and needs no libc.
PROBES := ulptest uringtest
ifeq ($(shell uname -m),x86_64)
PROBES += ulptest32 sockcalltest
endif

all: $(PROBES)

ulptest: ulptest.c
	gcc -O2 -Wall -static -o $@ $<

ulptest32: ulptest.c
	gcc -m32 -O2 -Wall -static -o $@ $<

uringtest: uringtest.c
	gcc -O2 -Wall -static -o $@ $<

sockcalltest: sockcalltest.c
	gcc -m32 -O2 -Wall -ffreestanding -fno-builtin -fno-stack-protector \
		-fno-pie -no-pie -nostdlib -static -o $@ $<

clean:
	rm -f ulptest ulptest32 uringtest sockcalltest

.PHONY: all clean
