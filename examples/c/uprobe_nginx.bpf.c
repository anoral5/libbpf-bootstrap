// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2020 Facebook */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "uprobe_nginx.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/***********************************************************
 * Internal structs and definitions
 ***********************************************************/

#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef EINPROGRESS
#define EINPROGRESS -115
#endif


union sockaddr_t {
    struct sockaddr sa;
    struct sockaddr_in in4;
    struct sockaddr_in6 in6;
};

struct conn_info_t {
    // IP address of the local endpoint.
    union sockaddr_t laddr;
    // IP address of the remote endpoint.
    union sockaddr_t raddr;
};

struct connect_args_t {
	int fd;
    struct sockaddr *addr;
    int addrlen;
	struct sock *sk;
};

struct sys_enter_connect_ctx {
	u16 common_type;
	u8 common_flags;
	u8 common_preempt_count;
	int common_pid;
	int __syscall_nr;
	int padding;		// FIXME: do not know why this struct need a 4 bytes padding to work correctly
	int fd;
	struct sockaddr *uservaddr;
	int addrlen;
};

struct sys_exit_connect_ctx {
	u16 common_type;
	u8 common_flags;
	u8 common_preempt_count;
	int common_pid;
	int __syscall_nr;
	long ret;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, pid_t);
	__type(value, u64);
} ngx_socket_fd_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} ngx_socket_fd_rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} kernel_connect_rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} kernel_bind_rb SEC(".maps");

// Map from thread to its ongoing connect() syscall's input argument.
// Tracks connect() call from entry -> exit.
// Key is {tgid, pid}.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, struct connect_args_t);
    __uint(max_entries, 1024);
} active_connect_args_map SEC(".maps");

// Key is {tgid, fd}.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u64);
    __type(value, struct conn_info_t);
    __uint(max_entries, 131072);
} conn_info_map SEC(".maps");


/***********************************************************
 * General helper functions
 ***********************************************************/

static inline u64 gen_tgid_fd(u32 tgid, int fd) {
  return ((u64)tgid << 32) | (u32)fd;
}

#define BPF_PROBE_READ_KERNEL_VAR(value, ptr) bpf_probe_read_kernel(&value, sizeof(value), ptr)

static __inline void read_sockaddr_kernel(union sockaddr_t* laddr,
                                          struct sock* sk) {
	if (!laddr || !sk) {
		return;
	}

	struct sock_common* sk_common = &sk->__sk_common;
	uint16_t family = -1;
	uint16_t lport = -1;
	BPF_PROBE_READ_KERNEL_VAR(family, &sk_common->skc_family);
	BPF_PROBE_READ_KERNEL_VAR(lport, &sk_common->skc_num);
	laddr->in4.sin_family = family;
	laddr->in4.sin_port = lport;
	BPF_PROBE_READ_KERNEL_VAR(laddr->in4.sin_addr.s_addr, &sk_common->skc_rcv_saddr);

	bpf_printk("FAMILY: %u, LPORT: %u, LADDR: %u", family, lport, laddr->in4.sin_addr.s_addr);
}

static __inline void process_syscall_connect(int fd, u64 current_pid_tgid, 
											struct ngx_http_send_header_event *e,
                                            const struct connect_args_t* args) {
    u32 pid = current_pid_tgid >> 32;
    u64 current_uid_gid = bpf_get_current_uid_gid();
    u32 uid = current_uid_gid;

    if (fd != args->fd) {
        return;
    }

	union sockaddr_t laddr = {};
	read_sockaddr_kernel(&laddr, args->sk);
	e->peer_addr = laddr.in4;
	bpf_probe_read_user(&e->serv_addr, sizeof(e->serv_addr), args->addr);

	return;
}


// ngx_int_t ngx_http_send_header(ngx_http_request_t *r);
SEC("uprobe/ngx_http_send_header")
int BPF_KPROBE(ngx_http_send_header, void* r)
{
	u64 *r_conn_ptr, *r_ups_ptr, *conn_addr_ptr, *ups_peer_ptr,
		*peer_addr_ptr, *peer_conn_ptr, *conn_fd_addr;
	u64	 address;
	u64 current_pid_tgid = bpf_get_current_pid_tgid();
	pid_t pid = current_pid_tgid >> 32;
	struct ngx_http_send_header_event *e;
    int ret;

	
	/* reserve sample from BPF ringbuf */
	e = bpf_ringbuf_reserve(&ngx_socket_fd_rb, sizeof(*e), 0);
	if (!e)
		return 0;

	e->pid = pid;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));

	/* get connection socketaddr */
	r_conn_ptr = (u64 *)(r + R_CONN);
	ret = bpf_probe_read_user(&address, sizeof(address),
							  r_conn_ptr);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read r_conn_ptr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }
	conn_addr_ptr = (u64 *)(address + CONN_ADDR);
	ret = bpf_probe_read_user(&address, sizeof(address),
							  conn_addr_ptr);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read conn_addr_ptr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }

	ret = bpf_probe_read_user(&e->conn_addr, sizeof(e->conn_addr),
							  (u64*)address);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read conn_addr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }
	
	// get peer socketaddr
	r_ups_ptr = (u64 *)(r + R_UPS);
	ret = bpf_probe_read_user(&address, sizeof(address),
							  r_ups_ptr);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read r_ups_ptr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }
	ups_peer_ptr = (u64 *)(address + UPS_PEER);
	peer_addr_ptr = (u64 *)(address + UPS_PEER + PEER_ADDR);
	peer_conn_ptr = (u64 *)(address + UPS_PEER + PEER_CONN);	// used for getting fd later
	ret = bpf_probe_read_user(&address, sizeof(address),
							  peer_addr_ptr);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read peer_addr_ptr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }
	ret = bpf_probe_read_user(&e->peer_addr, sizeof(e->peer_addr),
							  (u64*)address);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read peer_addr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }

	/* get peer conncetion fd */
	ret = bpf_probe_read_user(&address, sizeof(address),	// peer_conn_ptr used here
							  peer_conn_ptr);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read peer_conn_ptr failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }
	conn_fd_addr = (u64 *)(address + CONN_FD);
	int fd;
	ret = bpf_probe_read_user(&fd, sizeof(fd),
							  conn_fd_addr);
    if (ret) {
        bpf_printk(
            "(nginx) bpf_probe_read fd failed, ret :%d\n",
            ret);
		bpf_ringbuf_discard(e,0);
        return 0;
    }
    e->fd = fd;
	/* TODO: use fd as key for kprobe/connect function to lookup */
	// bpf_map_update_elem(&ngx_socket_fd_map, pid, fd, BPF_ANY);

	/* send data to user-space for post-processing */
	bpf_printk("PID: %d, COMM: %s", e->pid, e->comm);
	bpf_printk("SOCKET ADDR FM:%d", e->conn_addr.sa_family);

	if (e->conn_addr.sa_family != AF_INET) {
		bpf_ringbuf_discard(e,0);
        return 0;
	}

	// Unstash arguments
	struct connect_args_t *connect_args = bpf_map_lookup_elem(&active_connect_args_map, &current_pid_tgid);
	if (connect_args == NULL) {
		bpf_printk("connect_args NULL");
		bpf_ringbuf_discard(e,0);
        return 0;
    }
	if (connect_args->sk == NULL) {
		bpf_printk("connect_args->sk NULL");
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	process_syscall_connect(fd, current_pid_tgid, e, connect_args);
	/* send data to user-space for post-processing */
	bpf_ringbuf_submit(e, 0);
	return 0;
}

// https://github.com/torvalds/linux/blob/v5.15/net/socket.c
// int __sys_connect(int fd, struct sockaddr __user *uservaddr, int addrlen)
SEC("tracepoint/syscalls/sys_enter_connect")
int trace_enter_connect(struct pt_regs* ctx)
{
    u64 current_pid_tgid = bpf_get_current_pid_tgid();
	pid_t pid = current_pid_tgid >> 32;
	struct sys_enter_connect_ctx *enter_conn_ctx = (struct sys_enter_connect_ctx *)ctx;
	char comm[TASK_COMM_LEN];
	bpf_get_current_comm(comm, sizeof(comm));

	// Stash arguments.
	struct connect_args_t connect_args = {};
	connect_args.fd = enter_conn_ctx->fd;
	connect_args.addr = enter_conn_ctx->uservaddr;
	connect_args.addrlen = enter_conn_ctx->addrlen;

	bpf_printk("CONNET ENTER PID: %u, COMM: %s", pid, comm);
    bpf_map_update_elem(&active_connect_args_map, &current_pid_tgid, &connect_args, BPF_ANY);

	return 0;
}

// https://github.com/torvalds/linux/blob/v5.15/net/socket.c
// int __sys_connect(int fd, struct sockaddr __user *uservaddr, int addrlen)
SEC("tracepoint/syscalls/sys_exit_connect")
int trace_exit_connect(struct pt_regs* ctx)
{
    u64 current_pid_tgid = bpf_get_current_pid_tgid();
	pid_t pid = current_pid_tgid >> 32;
	struct sys_exit_connect_ctx *exit_conn_ctx = (struct sys_exit_connect_ctx *)ctx;
	long ret = exit_conn_ctx->ret;
	char comm[TASK_COMM_LEN];
	bpf_get_current_comm(comm, sizeof(comm));


 	// We allow EINPROGRESS to go through, which indicates that a NON_BLOCK socket is undergoing
  	// handshake.
	// FIXME: Need to find a way to delete connect_args_map after successfully established a connection.
	// Either update connections only belong to nginx by PID, or find a tracepoint where connection being closed.
	if (ret != 0 && ret != EINPROGRESS) {
		struct connect_args_t *connect_args = bpf_map_lookup_elem(&active_connect_args_map, &current_pid_tgid);
		if (connect_args != NULL) {
			bpf_map_delete_elem(&active_connect_args_map, &current_pid_tgid);
			bpf_printk("CONNECT RET ERR: %ld", ret);
		}
    }

	bpf_printk("CONNET EXIT RET: %ld", ret);

	return 0;
}

// https://github.com/torvalds/linux/blob/v5.15/net/ipv4/tcp_output.c
// int tcp_connect(struct sock *sk)
SEC("kprobe/tcp_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
	u64 current_pid_tgid = bpf_get_current_pid_tgid();
	pid_t pid = current_pid_tgid >> 32;
    char comm[TASK_COMM_LEN];
	bpf_get_current_comm(comm, sizeof(comm));

	struct connect_args_t *connect_args = bpf_map_lookup_elem(&active_connect_args_map, &current_pid_tgid);
	if (connect_args == NULL) {
		bpf_printk("tcp_connect lookup NULL");
        return 0;
    }
	// Stash tcp_connet sock
	if (connect_args->sk == NULL) {
		connect_args->sk = (struct sock *)sk;
	}


	return 0;
}