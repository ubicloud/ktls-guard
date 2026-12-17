/* Tries to set up kTLS on a connected loopback TCP socket, the first
 * step of every kTLS exploit, and prints what each call returned.
 * Built 64-bit and 32-bit, as the 32-bit compat syscall path differs.
 *
 *   ulptest [uid]   drop to uid first (default: stay)
 * Output: "ulp=<result> tx=<result>", each "ok" or an errno name.
 */
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/tls.h>

#ifndef TCP_ULP
#define TCP_ULP 31
#endif
#ifndef SOL_TLS
#define SOL_TLS 282
#endif

static const char *res(int rc)
{
	if (rc == 0)
		return "ok";
	switch (errno) {
	case EPERM: return "EPERM";
	case ENOENT: return "ENOENT";
	case ENOTCONN: return "ENOTCONN";
	case ENOPROTOOPT: return "ENOPROTOOPT";
	case EEXIST: return "EEXIST";
	case EBUSY: return "EBUSY";
	default: return strerror(errno);
	}
}

int main(int argc, char **argv)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t alen = sizeof(a);
	int l, c, s;

	l = socket(AF_INET, SOCK_STREAM, 0);
	if (l < 0 || bind(l, (void *)&a, sizeof(a)) || listen(l, 1) ||
	    getsockname(l, (void *)&a, &alen)) {
		perror("listen");
		return 2;
	}
	if (argc > 1 && setuid(atoi(argv[1]))) {
		perror("setuid");
		return 2;
	}
	c = socket(AF_INET, SOCK_STREAM, 0);
	if (c < 0 || connect(c, (void *)&a, sizeof(a))) {
		perror("connect");
		return 2;
	}
	s = accept(l, NULL, NULL);

	int ulp = setsockopt(c, SOL_TCP, TCP_ULP, "tls", sizeof("tls"));
	const char *ulps = res(ulp);

	struct tls12_crypto_info_aes_gcm_128 ci;
	memset(&ci, 0, sizeof(ci));
	ci.info.version = TLS_1_2_VERSION;
	ci.info.cipher_type = TLS_CIPHER_AES_GCM_128;
	int tx = setsockopt(c, SOL_TLS, TLS_TX, &ci, sizeof(ci));

	printf("ulp=%s tx=%s\n", ulps, res(tx));
	close(s);
	close(c);
	close(l);
	return 0;
}
