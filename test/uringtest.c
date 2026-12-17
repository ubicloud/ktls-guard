/* Sets TCP_ULP "tls" through io_uring (SOCKET_URING_OP_SETSOCKOPT,
 * kernel 6.7+), which does not go through the setsockopt syscall.
 *
 *   uringtest [uid]
 * Output: "ulp=<result>", "ok" or an errno name; "ulp=unsupported" if
 * the kernel has no io_uring setsockopt.
 *
 * Headers older than 6.7 lack the socket command, so the probe fills the
 * 64-byte SQE itself, at the offsets of the 6.7+ uapi layout.
 */
#include <errno.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SQE_OP_URING_CMD 46     /* IORING_OP_URING_CMD */
#define SOCKET_OP_SETSOCKOPT 3  /* SOCKET_URING_OP_SETSOCKOPT */

int main(int argc, char **argv)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	socklen_t alen = sizeof(a);
	struct io_uring_params p;
	int l, c, ring;

	l = socket(AF_INET, SOCK_STREAM, 0);
	if (l < 0 || bind(l, (void *)&a, sizeof(a)) || listen(l, 1) ||
	    getsockname(l, (void *)&a, &alen))
		return perror("listen"), 2;
	if (argc > 1 && setuid(atoi(argv[1])))
		return perror("setuid"), 2;
	c = socket(AF_INET, SOCK_STREAM, 0);
	if (c < 0 || connect(c, (void *)&a, sizeof(a)))
		return perror("connect"), 2;

	memset(&p, 0, sizeof(p));
	ring = syscall(__NR_io_uring_setup, 1, &p);
	if (ring < 0)
		return perror("io_uring_setup"), 2;
	size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
	size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	char *sq = mmap(0, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_SQ_RING);
	char *cq = mmap(0, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED, ring, IORING_OFF_CQ_RING);
	struct io_uring_sqe *sqes = mmap(0, p.sq_entries * sizeof(*sqes), PROT_READ | PROT_WRITE,
					 MAP_SHARED, ring, IORING_OFF_SQES);
	if (sq == MAP_FAILED || cq == MAP_FAILED || sqes == MAP_FAILED)
		return perror("mmap"), 2;

	static char ulp[] = "tls";
	unsigned char *e = (unsigned char *)&sqes[0];
	unsigned int u32;
	unsigned long long u64;

	memset(e, 0, 64);
	e[0] = SQE_OP_URING_CMD;
	memcpy(e + 4, &c, 4);                            /* fd */
	u32 = SOCKET_OP_SETSOCKOPT; memcpy(e + 8, &u32, 4);  /* cmd_op */
	u32 = 6; memcpy(e + 16, &u32, 4);                /* level: SOL_TCP */
	u32 = 31; memcpy(e + 20, &u32, 4);               /* optname: TCP_ULP */
	u32 = sizeof(ulp); memcpy(e + 44, &u32, 4);      /* optlen */
	u64 = (unsigned long)ulp; memcpy(e + 48, &u64, 8); /* optval */
	((unsigned *)(sq + p.sq_off.array))[0] = 0;
	__atomic_store_n((unsigned *)(sq + p.sq_off.tail), 1, __ATOMIC_RELEASE);
	if (syscall(__NR_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0)
		return perror("io_uring_enter"), 2;
	struct io_uring_cqe *cqe = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
	int res = cqe->res;

	if (res == 0)
		printf("ulp=ok\n");
	else if (res == -EPERM)
		printf("ulp=EPERM\n");
	else if (res == -EINVAL || res == -EOPNOTSUPP)
		printf("ulp=unsupported\n");
	else
		printf("ulp=%s\n", strerror(-res));
	return 0;
}
