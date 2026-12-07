// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — TCP transport on Windows: not supported yet
 *
 * On Linux uvpn owns its TCP sockets and hands them to libdco
 * (transport.c).  ovpn-dco-win cannot take a socket from userspace: the
 * driver opens its own, and its multi-peer mode does UDP only.  Until it
 * does TCP, config.c refuses "proto tcp" on Windows, so none of this is
 * reached; it exists so main.c links unchanged.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "transport.h"

void conn_init_udp(struct conn *c, int fd, const struct sockaddr *peer,
		   socklen_t peerlen)
{
	memset(c, 0, sizeof(*c));
	c->state = CONN_OPEN;
	c->fd = fd;
	c->owner_slot = -1;
	if (peer && peerlen <= sizeof(c->peer)) {
		memcpy(&c->peer, peer, peerlen);
		c->peerlen = peerlen;
	}
}

int conn_tcp_listen(int port, int *family)
{
	(void)port, (void)family;
	errno = EOPNOTSUPP;
	return -1;
}

int conn_tcp_connect(struct conn *c, const struct sockaddr *addr,
		     socklen_t addrlen)
{
	(void)c, (void)addr, (void)addrlen;
	errno = EOPNOTSUPP;
	return -1;
}

int conn_tcp_accept(struct conn *c, int listen_fd)
{
	(void)c, (void)listen_fd;
	errno = EOPNOTSUPP;
	return -1;
}

int conn_tcp_connected(struct conn *c)
{
	(void)c;
	return -1;
}

int conn_send(struct conn *c, const uint8_t *pkt, size_t len)
{
	(void)c, (void)pkt, (void)len;
	return -1;
}

int conn_flush(struct conn *c)
{
	(void)c;
	return -1;
}

int conn_tcp_recv(struct conn *c, conn_recv_cb cb, void *arg)
{
	(void)c, (void)cb, (void)arg;
	return -1;
}

bool conn_tcp_supported(void)
{
	return false;
}

bool conn_want_write(const struct conn *c)
{
	(void)c;
	return false;
}

void conn_free(struct conn *c)
{
	if (!c)
		return;
	free(c->txbuf);
	c->txbuf = NULL;
}
