/* The BPF target is 64-bit and generic, so it takes the generic
 * definitions, not those of the build host. This keeps the object the
 * same whichever machine builds it. */
#include <asm-generic/bitsperlong.h>
