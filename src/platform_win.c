// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — platform operations on Windows: the IP Helper API
 *
 * What platform.c does with ip(8) on Linux, done here on the ovpn-dco
 * adapter libdco opened, which is named by its friendly name
 * (ldco_get_ifname()): addresses with CreateUnicastIpAddressEntry(),
 * routes with CreateIpForwardEntry2().  DNS and redirect-gateway are left
 * to a service, which uvpn tells what each server pushed (see the end of
 * this file).
 *
 * The adapter has no link layer, and ovpn-dco-win picks the peer for a
 * packet itself, by the peer's VPN address or an iroute (ldco_route_add()).
 * A route's gateway still matters, for the source address: Windows has no
 * per-route source, but prefers the address on the next hop's subnet.  A
 * client of two servers holds an address from each on the adapter, and a
 * server drops a packet whose source is the other server's address.  So a
 * route with a gateway (a pushed route, via the server's VPN address) goes
 * through it; one without is on-link.
 */

#include "compat.h"

#include <iphlpapi.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "log.h"
#include "platform.h"
#include "platform_win.h"

static void adapter_first_use(const NET_LUID *luid);

/* The adapter named @ifname.  The first time, clear it (adapter_flush()) */
static int adapter_luid(const char *ifname, NET_LUID *luid)
{
	WCHAR name[NDIS_IF_MAX_STRING_SIZE + 1];

	if (!MultiByteToWideChar(CP_UTF8, 0, ifname, -1, name,
				 ARRAYSIZE(name)) ||
	    ConvertInterfaceAliasToLuid(name, luid) != NO_ERROR) {
		logmsg("uvpn: no adapter \"%s\"\n", ifname);
		return -1;
	}
	adapter_first_use(luid);
	return 0;
}

/* "10.8.0.2" or "fd00::2" */
static int parse_addr(const char *s, SOCKADDR_INET *a)
{
	memset(a, 0, sizeof(*a));
	if (inet_pton(AF_INET, s, &a->Ipv4.sin_addr) == 1) {
		a->si_family = AF_INET;
		return 0;
	}
	if (inet_pton(AF_INET6, s, &a->Ipv6.sin6_addr) == 1) {
		a->si_family = AF_INET6;
		return 0;
	}
	logmsg("uvpn: bad address %s\n", s);
	return -1;
}

static int failed(const char *what, const char *addr, int prefix,
		  const char *ifname, DWORD err)
{
	logmsg("uvpn: failed: %s %s/%d on \"%s\" (error %lu)\n", what, addr,
	       prefix, ifname, (unsigned long)err);
	return -1;
}

/* ------------------------------------------------------------------ */
/* Link and addresses                                                   */
/* ------------------------------------------------------------------ */

/* The adapter in use, which adapter_first_use() has cleared */
static NET_LUID used_luid;
static bool used_luid_set;

/*
 * On Linux the ovpn interface dies with the process, and its addresses
 * and routes with it.  A Windows adapter stays, keeping what a previous
 * run that did not exit cleanly configured.  Only one process at a time
 * can hold the adapter, so whatever was configured by hand on it is stale:
 * remove it.
 */
static void adapter_flush(const NET_LUID *luid)
{
	MIB_UNICASTIPADDRESS_TABLE *addrs;
	MIB_IPFORWARD_TABLE2 *routes;

	if (GetIpForwardTable2(AF_UNSPEC, &routes) == NO_ERROR) {
		for (ULONG i = 0; i < routes->NumEntries; i++) {
			MIB_IPFORWARD_ROW2 *r = &routes->Table[i];

			if (r->InterfaceLuid.Value == luid->Value &&
			    r->Protocol == MIB_IPPROTO_NETMGMT)
				DeleteIpForwardEntry2(r);
		}
		FreeMibTable(routes);
	}
	if (GetUnicastIpAddressTable(AF_UNSPEC, &addrs) == NO_ERROR) {
		for (ULONG i = 0; i < addrs->NumEntries; i++) {
			MIB_UNICASTIPADDRESS_ROW *a = &addrs->Table[i];

			if (a->InterfaceLuid.Value == luid->Value &&
			    a->PrefixOrigin == IpPrefixOriginManual)
				DeleteUnicastIpAddressEntry(a);
		}
		FreeMibTable(addrs);
	}
}

static void adapter_first_use(const NET_LUID *luid)
{
	if (used_luid_set && used_luid.Value == luid->Value)
		return;
	used_luid = *luid;
	used_luid_set = true;
	adapter_flush(luid);
}

int win_link_up(const char *ifname)
{
	NET_LUID luid;

	/* up from the moment libdco opened it: only check that it exists */
	return adapter_luid(ifname, &luid);
}

int win_addr_add(const char *ifname, const char *addr, int prefix)
{
	MIB_UNICASTIPADDRESS_ROW row;
	DWORD err;

	InitializeUnicastIpAddressEntry(&row);
	if (adapter_luid(ifname, &row.InterfaceLuid) < 0 ||
	    parse_addr(addr, &row.Address) < 0)
		return -1;
	row.OnLinkPrefixLength = (UINT8)prefix;
	err = CreateUnicastIpAddressEntry(&row);
	return err == NO_ERROR ? 0 : failed("address add", addr, prefix,
					    ifname, err);
}

int win_addr_del(const char *ifname, const char *addr, int prefix)
{
	MIB_UNICASTIPADDRESS_ROW row;
	DWORD err;

	InitializeUnicastIpAddressEntry(&row);
	if (adapter_luid(ifname, &row.InterfaceLuid) < 0 ||
	    parse_addr(addr, &row.Address) < 0)
		return -1;
	err = DeleteUnicastIpAddressEntry(&row);
	return err == NO_ERROR ? 0 : failed("address del", addr, prefix,
					    ifname, err);
}

/* ------------------------------------------------------------------ */
/* Routes                                                               */
/* ------------------------------------------------------------------ */

int win_route_add(const char *ifname, const char *dst, int prefix,
		  const char *gateway, const char *src)
{
	MIB_IPFORWARD_ROW2 row;
	DWORD err;

	(void)src; /* no per-route source on Windows: see the top of this file */
	InitializeIpForwardEntry(&row);
	if (adapter_luid(ifname, &row.InterfaceLuid) < 0 ||
	    parse_addr(dst, &row.DestinationPrefix.Prefix) < 0)
		return -1;
	row.DestinationPrefix.PrefixLength = (UINT8)prefix;
	if (gateway) {
		if (parse_addr(gateway, &row.NextHop) < 0)
			return -1;
	} else {
		row.NextHop.si_family = row.DestinationPrefix.Prefix.si_family;
	}
	row.Protocol = MIB_IPPROTO_NETMGMT;
	row.Metric = 0; /* on top of the interface metric */
	err = CreateIpForwardEntry2(&row);
	return err == NO_ERROR ? 0 : failed("route add", dst, prefix, ifname,
					    err);
}

/* The routes uvpn added to @dst/@prefix on the adapter, whatever their
 * next hop: route_del() is not told the gateway route_add() got.
 */
int win_route_del(const char *ifname, const char *dst, int prefix)
{
	MIB_IPFORWARD_TABLE2 *routes;
	SOCKADDR_INET a;
	NET_LUID luid;
	DWORD err = ERROR_NOT_FOUND;

	if (adapter_luid(ifname, &luid) < 0 || parse_addr(dst, &a) < 0)
		return -1;
	err = GetIpForwardTable2(a.si_family, &routes);
	if (err != NO_ERROR)
		return failed("route del", dst, prefix, ifname, err);
	err = ERROR_NOT_FOUND;
	for (ULONG i = 0; i < routes->NumEntries; i++) {
		MIB_IPFORWARD_ROW2 *r = &routes->Table[i];
		const IP_ADDRESS_PREFIX *p = &r->DestinationPrefix;
		bool same = a.si_family == AF_INET ?
				    p->Prefix.Ipv4.sin_addr.s_addr ==
					    a.Ipv4.sin_addr.s_addr :
				    !memcmp(&p->Prefix.Ipv6.sin6_addr,
					    &a.Ipv6.sin6_addr,
					    sizeof(a.Ipv6.sin6_addr));

		if (r->InterfaceLuid.Value == luid.Value &&
		    r->Protocol == MIB_IPPROTO_NETMGMT &&
		    p->PrefixLength == prefix && same)
			err = DeleteIpForwardEntry2(r);
	}
	FreeMibTable(routes);
	return err == NO_ERROR ? 0 : failed("route del", dst, prefix, ifname,
					    err);
}

/* ------------------------------------------------------------------ */
/* Server settings, for the service                                     */
/* ------------------------------------------------------------------ */

/*
 * DNS and redirect-gateway change the whole system, so a service applies
 * them (NRPT rules, half routes, a route keeping the server outside the
 * tunnel) and takes them away again, also when uvpn dies.  uvpn reports a
 * pulled server's settings as one line on its output:
 *
 *   uvpn-event: server-up name=NAME remote=ADDR gw4=ADDR gw6=ADDR
 *               redirect=4,6 dns=ADDR,ADDR domains=DOMAIN,DOMAIN
 *   uvpn-event: server-down name=NAME
 *
 * (server-up is one line).  A field without a value is empty: "gw6=".
 * Values hold no spaces: addresses, domain names, and the server's name.
 */

static void list(char *buf, size_t len, const char *const *items)
{
	buf[0] = '\0';
	for (int i = 0; items[i]; i++)
		snprintf(buf + strlen(buf), len - strlen(buf), "%s%s",
			 i ? "," : "", items[i]);
}

void win_server_up(const struct server_config *c)
{
	char remote[INET6_ADDRSTRLEN] = "";
	char dns[512], domains[2048];
	const struct sockaddr *sa = c->remote;

	if (sa->sa_family == AF_INET) {
		inet_ntop(AF_INET, &((const struct sockaddr_in *)sa)->sin_addr,
			  remote, sizeof(remote));
	} else if (sa->sa_family == AF_INET6) {
		const struct in6_addr *a =
			&((const struct sockaddr_in6 *)sa)->sin6_addr;

		if (IN6_IS_ADDR_V4MAPPED(a))
			inet_ntop(AF_INET, &a->s6_addr[12], remote,
				  sizeof(remote));
		else
			inet_ntop(AF_INET6, a, remote, sizeof(remote));
	}
	list(dns, sizeof(dns), c->dns);
	list(domains, sizeof(domains), c->domains);
	logmsg("uvpn-event: server-up name=%s remote=%s gw4=%s gw6=%s redirect=%s%s%s dns=%s domains=%s\n",
	       c->name, remote, c->gw4 ? c->gw4 : "", c->gw6 ? c->gw6 : "",
	       c->redirect4 ? "4" : "",
	       c->redirect4 && c->redirect6 ? "," : "",
	       c->redirect6 ? "6" : "", dns, domains);
}

void win_server_down(const char *name)
{
	logmsg("uvpn-event: server-down name=%s\n", name);
}
