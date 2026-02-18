// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <string.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include "uprobe_nginx.h"
#include "uprobe_nginx.skel.h"

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	return vfprintf(stderr, format, args);
}

static volatile bool exiting = false;

static void sig_handler(int sig)
{
	exiting = true;
}

void print_hex(const char *label, const char *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) {
        printf("%02x ", (unsigned char)data[i]);
    }
    printf("\n");
}

static void print_sockaddr_info(const char *sa_data, int *conn_port, char *conn_addr) {
	if (!sa_data)
	{
		printf("Null variable!");
		return;
	}
	
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(struct sockaddr_in));

    // Copy the first 2 bytes for the port (network byte order)
    memcpy(&sa.sin_port, sa_data, 2);

    // Copy the next 4 bytes for the IP address (network byte order)
    memcpy(&sa.sin_addr, sa_data + 2, 4);

    // Convert port and IP address to host byte order
    *conn_port = ntohs(sa.sin_port);

    // Print the port
    // printf("Port: %d\n", sa.sin_port);

    // Convert the IP address to a string and print
    if (inet_ntop(AF_INET, &sa.sin_addr, conn_addr, INET_ADDRSTRLEN) != NULL) {
        // printf("IP Address: %s\n", ip_str);
    } else {
        printf("IP Address: (conversion error)\n");
    }
}

static void print_sockaddr_in_info(const struct sockaddr_in *sockaddr,
								   uint16_t *port, char *addr) {
	// Convert network byte order to dotted decimal notation
	if (inet_ntop(AF_INET, &sockaddr->sin_addr, addr, INET_ADDRSTRLEN) == NULL) {
		fprintf(stderr, "Error converting IP address\n");
	}
	*port = ntohs(sockaddr->sin_port);
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
	const struct ngx_http_send_header_event *e = data;
	struct tm *tm;
	char ts[32];
	char real_client_addr[INET_ADDRSTRLEN];
	char nginx_client_addr[INET_ADDRSTRLEN];
	char real_server_addr[INET_ADDRSTRLEN];
	time_t t;
	int real_client_port, real_server_port;
	real_client_port = real_server_port = 0;
	uint16_t nginx_client_port = 0;

	time(&t);
	tm = localtime(&t);
	strftime(ts, sizeof(ts), "%H:%M:%S", tm);

	print_sockaddr_info(e->conn_addr.sa_data, &real_client_port, real_client_addr);
	print_sockaddr_in_info(&e->peer_addr, &nginx_client_port, nginx_client_addr);
	print_sockaddr_info(e->serv_addr.sa_data, &real_server_port, real_server_addr);
	printf("%-9s %-12s %-7d %-14s %-6d %-16s\n",
		  ts, e->comm, e->pid, "real_client", real_client_port, real_client_addr);
	printf("%-9s %-12s %-7d %-14s %-6d %-16s %d\n",
	 	  ts, e->comm, e->pid, "nginx_client", nginx_client_port, nginx_client_addr, e->fd);
	printf("%-9s %-12s %-7d %-14s %-6d %-16s\n",
	 	  ts, e->comm, e->pid, "real_server", real_server_port, real_server_addr);
	printf("----------------------------------------------------------------------------\n");
	return 0;
}

int main(int argc, char **argv)
{
	struct ring_buffer *ngx_socket_fd_rb, *kernel_connect_rb, *kernel_bind_rb;
	ngx_socket_fd_rb = kernel_connect_rb = kernel_bind_rb = NULL;
	struct uprobe_nginx_bpf *skel;
	int err;
	LIBBPF_OPTS(bpf_uprobe_opts, uprobe_opts);

	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	/* Cleaner handling of Ctrl-C */
	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	/* Load and verify BPF application */
	skel = uprobe_nginx_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		goto cleanup;
	}

	/* Attach tracepoint handler */
	uprobe_opts.func_name = "ngx_http_send_header";
	uprobe_opts.retprobe = false;
	/* uprobe/uretprobe expects relative offset of the function to attach
	 * to. libbpf will automatically find the offset for us if we provide the
	 * function name. If the function name is not specified, libbpf will try
	 * to use the function offset instead.
	 */
	/* FIXME: ELF file of nginx may not be at '/usr/sbin/nginx', need to detect file path automatically. */
	skel->links.ngx_http_send_header = bpf_program__attach_uprobe_opts(skel->progs.ngx_http_send_header,
								 -1 /* self pid */, "/usr/sbin/nginx",
								 0 /* offset for function */,
								 &uprobe_opts /* opts */);
	if (!skel->links.ngx_http_send_header) {
		err = -errno;
		fprintf(stderr, "Failed to attach uprobe: %d\n", err);
		goto cleanup;
	}
	
	/* Attach tracepoint handler */
	skel->links.tcp_v4_connect = bpf_program__attach_kprobe(skel->progs.tcp_v4_connect,
								 false /* tp_category */,
								 "tcp_connect" /* tp_name */);
	if (!skel->links.tcp_v4_connect) {
		err = -errno;
		fprintf(stderr, "Failed to attach tracepoint: %d\n", err);
		goto cleanup;
	}

	skel->links.trace_enter_connect = bpf_program__attach_tracepoint(skel->progs.trace_enter_connect,
								 "syscalls" /* tp_category */,
								 "sys_enter_connect" /* tp_name */);
	if (!skel->links.trace_enter_connect) {
		err = -errno;
		fprintf(stderr, "Failed to attach tracepoint: %d\n", err);
		goto cleanup;
	}

	skel->links.trace_exit_connect = bpf_program__attach_tracepoint(skel->progs.trace_exit_connect,
								 "syscalls" /* tp_category */,
								 "sys_exit_connect" /* tp_name */);
	if (!skel->links.trace_exit_connect) {
		err = -errno;
		fprintf(stderr, "Failed to attach tracepoint: %d\n", err);
		goto cleanup;
	}

	/* Let libbpf perform auto-attach for uprobe_sub/uretprobe_sub
	 * NOTICE: we provide path and symbol info in SEC for BPF programs
	 */
	err = uprobe_nginx_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to auto-attach BPF skeleton: %d\n", err);
		goto cleanup;
	}

	/* Set up ring buffer polling */
	ngx_socket_fd_rb = ring_buffer__new(bpf_map__fd(skel->maps.ngx_socket_fd_rb), handle_event, NULL, NULL);
	if (!ngx_socket_fd_rb) {
		err = -1;
		fprintf(stderr, "Failed to create ring buffer\n");
		goto cleanup;
	}

	/* Process events */
	printf("%-9s %-12s %-7s %-14s %-6s %-16s %-4s\n", "TIME", "COMM", "PID", "OBJ", "PORT", "ADDR", "FD");
	while (!exiting) {
		err = ring_buffer__poll(ngx_socket_fd_rb, 100 /* timeout, ms */);
		/* Ctrl-C will cause -EINTR */
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			printf("Error polling perf buffer: %d\n", err);
			break;
		}
	}

cleanup:
	/* Clean up */
	ring_buffer__free(ngx_socket_fd_rb);
	uprobe_nginx_bpf__destroy(skel);

	return err < 0 ? -err : 0;
}
