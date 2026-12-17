/* kTLS guard: refuse to set up kernel TLS on any socket.
 *
 * kTLS starts with setsockopt(fd, SOL_TCP, TCP_ULP, "tls"), and every
 * later step (SOL_TLS options, kTLS send and receive) needs a socket
 * that has the "tls" upper layer protocol. Hosts do not use kTLS, so
 * refusing TCP_ULP removes the whole subsystem from reach of local
 * processes, which is the mitigation for page-cache-write bugs in kTLS
 * on kernels that are not patched yet.
 *
 * The program is fmod_ret on security_socket_setsockopt(). Every
 * setsockopt path calls that hook before it reaches the protocol: the
 * native syscall, the 32-bit compat syscall, socketcall(), and io_uring.
 * The verifier lets fmod_ret attach to any security_* function, so this
 * works whether or not "bpf" is in the boot-time LSM list. A cgroup
 * setsockopt program would be simpler to attach, but the kernel skips
 * those for compat syscalls, so a 32-bit binary would get past it.
 *
 * The hook gets level and optname but not optval, so it refuses every
 * upper layer protocol, not only "tls". The others ("espintcp", "smc")
 * are not in use on hosts either. SOL_TLS options are refused too; with
 * no TLS socket they could only fail, and refusing them also covers a
 * socket that got kTLS before the guard was attached.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define SOL_TCP 6
#define TCP_ULP 31
#define SOL_TLS 282
/* The option the loader's self-test sets, mirrored in guard.go. */
#define SELF_TEST_OPTNAME 0x6b746c73

/* Index order is mirrored by CounterNames in guard.go. */
enum ktls_counter {
	COUNTER_DENIED_ULP,
	COUNTER_DENIED_SOL_TLS,
	COUNTER_SELF_TEST,
	COUNTER_MAX,
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, COUNTER_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

/* Set by the loader through .rodata to log each refusal to trace_pipe. */
volatile const __u32 log_denials = 0;

struct socket;

static __always_inline void count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &idx);

	if (v)
		*v += 1;
}

SEC("fmod_ret/security_socket_setsockopt")
int BPF_PROG(ktls_guard, struct socket *sock, int level, int optname, int ret)
{
	/* Another LSM or fmod_ret program already refused. */
	if (ret)
		return ret;

	if (level == SOL_TCP && optname == TCP_ULP) {
		count(COUNTER_DENIED_ULP);
	} else if (level == SOL_TLS && optname == SELF_TEST_OPTNAME) {
		count(COUNTER_SELF_TEST);
		return -EPERM;
	} else if (level == SOL_TLS) {
		count(COUNTER_DENIED_SOL_TLS);
	} else {
		return 0;
	}

	/* trace_pipe prefixes each line with comm and pid. At most three
	 * arguments, so 5.15 kernels, which lack bpf_trace_vprintk, load it.
	 */
	if (log_denials)
		bpf_printk("ktls_guard: refused level=%d optname=%d", level, optname);
	return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
