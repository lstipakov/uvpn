/* SPDX-License-Identifier: MPL-2.0 */
/*
 * uvpn — the default platform ops that touch the system, on Windows
 *
 * platform.c's default table uses these in place of its ip(8) calls.
 */
#ifndef UVPN_PLATFORM_WIN_H
#define UVPN_PLATFORM_WIN_H

int win_link_up(const char *ifname);
int win_addr_add(const char *ifname, const char *addr, int prefix);
int win_addr_del(const char *ifname, const char *addr, int prefix);
int win_route_add(const char *ifname, const char *dst, int prefix,
		  const char *gateway, const char *src);
int win_route_del(const char *ifname, const char *dst, int prefix);

struct server_config;
void win_server_up(const struct server_config *c);
void win_server_down(const char *name);

#endif /* UVPN_PLATFORM_WIN_H */
