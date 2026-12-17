/* Tries to set up kTLS as ulptest does, but makes every socket call
 * through socketcall(2), the i386 multiplexer that glibc no longer
 * uses. Built freestanding for i386 (no libc), so that no wrapper
 * picks the direct syscall instead.
 *
 *   sockcalltest [uid]   drop to uid first (default: stay)
 * Output: "ulp=<result> tx=<result>", each "ok" or "E<errno number>".
 */
#define NR_exit 1
#define NR_write 4
#define NR_socketcall 102
#define NR_setuid32 213

#define SYS_SOCKET 1
#define SYS_BIND 2
#define SYS_CONNECT 3
#define SYS_LISTEN 4
#define SYS_ACCEPT 5
#define SYS_GETSOCKNAME 6
#define SYS_SETSOCKOPT 14

#define AF_INET 2
#define SOCK_STREAM 1
#define SOL_TCP 6
#define TCP_ULP 31
#define SOL_TLS 282
#define TLS_TX 1
#define TLS_1_2_VERSION 0x0303
#define TLS_CIPHER_AES_GCM_128 51

static long sys3(long nr, long a, long b, long c)
{
	long r;
	__asm__ volatile("int $0x80" : "=a"(r) : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory");
	return r;
}

static long sc(long call, long *args)
{
	return sys3(NR_socketcall, call, (long)args, 0);
}

struct sin {
	unsigned short family, port;
	unsigned int addr;
	unsigned char zero[8];
};

static char out[64];
static int n;

static void put(const char *s)
{
	while (*s)
		out[n++] = *s++;
}

static void res(long rc)
{
	if (rc == 0) {
		put("ok");
		return;
	}
	if (rc == -1) {
		put("EPERM");
		return;
	}
	char d[8];
	int i = 0;
	unsigned long e = -rc;
	do
		d[i++] = '0' + e % 10;
	while (e /= 10);
	out[n++] = 'E';
	while (i)
		out[n++] = d[--i];
}

static long num(const char *s)
{
	long v = 0;
	while (*s >= '0' && *s <= '9')
		v = v * 10 + *s++ - '0';
	return v;
}

static int run(int argc, char **argv)
{
	struct sin a = { AF_INET, 0, 0x0100007f };
	int alen = sizeof(a);
	long l, c, s;

	l = sc(SYS_SOCKET, (long[]){ AF_INET, SOCK_STREAM, 0 });
	if (l < 0 || sc(SYS_BIND, (long[]){ l, (long)&a, sizeof(a) }) ||
	    sc(SYS_LISTEN, (long[]){ l, 1 }) ||
	    sc(SYS_GETSOCKNAME, (long[]){ l, (long)&a, (long)&alen }))
		return 2;
	if (argc > 1 && sys3(NR_setuid32, num(argv[1]), 0, 0))
		return 2;
	c = sc(SYS_SOCKET, (long[]){ AF_INET, SOCK_STREAM, 0 });
	if (c < 0 || sc(SYS_CONNECT, (long[]){ c, (long)&a, sizeof(a) }))
		return 2;
	s = sc(SYS_ACCEPT, (long[]){ l, 0, 0 });
	(void)s;

	put("ulp=");
	res(sc(SYS_SETSOCKOPT, (long[]){ c, SOL_TCP, TCP_ULP, (long)"tls", 4 }));

	/* struct tls12_crypto_info_aes_gcm_128: version, cipher_type, then
	 * iv[8], key[16], salt[4], rec_seq[8], all zero. */
	unsigned short ci[20] = { TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128 };
	put(" tx=");
	res(sc(SYS_SETSOCKOPT, (long[]){ c, SOL_TLS, TLS_TX, (long)ci, sizeof(ci) }));
	put("\n");
	sys3(NR_write, 1, (long)out, n);
	return 0;
}

/* The kernel starts the process with argc at the stack pointer, then
 * argv. */
__attribute__((used)) static void start_c(long *sp)
{
	sys3(NR_exit, run(sp[0], (char **)(sp + 1)), 0, 0);
}

__asm__(".globl _start\n_start:\n\tmov %esp, %eax\n\tand $-16, %esp\n\tsub $12, %esp\n\tpush %eax\n\tcall start_c\n");
