/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2020 Facebook */
#ifndef __UPROBE_NGINX_H
#define __UPROBE_NGINX_H

// FIXME: find a way to get the value of NGX_HTTP_CACHE
#define NGX_HTTP_CACHE 1

// r->connection
#define R_CONN 0x8

// connection->sockaddr
#define CONN_ADDR 0x68

// r->upstream
#if (NGX_HTTP_CACHE)
#define R_UPS 0x48
#else
#define R_UPS 0x40
#endif

// upstream->peer
#define UPS_PEER 0x10

// peer->sockaddr
#define PEER_ADDR 0x8

// peer->connection
#define PEER_CONN 0x0

// connection->fd
#define CONN_FD 0x18

#define TASK_COMM_LEN	 16
#define MAX_FILENAME_LEN 127
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#define SA_DATA_LEN 14

struct sockaddr_in_t {
	unsigned short sa_family;
	char sa_data[SA_DATA_LEN];
};

struct ngx_http_send_header_event {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	uint32_t fd;
	struct sockaddr_in_t conn_addr;
	struct sockaddr_in peer_addr;
	struct sockaddr_in_t serv_addr;
};

struct kernel_connect_event {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	uint32_t fd;
  	struct sockaddr_in_t *laddr;
	char sa_data[SA_DATA_LEN];
};

struct kernel_bind_event {
	pid_t pid;
	char comm[TASK_COMM_LEN];
	uint32_t fd;
  	struct sockaddr_in_t *laddr;
	char sa_data[SA_DATA_LEN];
};
#endif /* __UPROBE_NGINX_H */
