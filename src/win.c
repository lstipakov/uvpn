// SPDX-License-Identifier: MPL-2.0
/*
 * uvpn — Windows-only helpers for the event loop (see win.h)
 */

#include "win.h"

#include <process.h>
#include <stdio.h>
#include <string.h>

int win_sockets_init(void)
{
	WSADATA wsa;
	int err = WSAStartup(MAKEWORD(2, 2), &wsa);

	if (err) {
		fprintf(stderr, "uvpn: WSAStartup failed: %d\n", err);
		return -1;
	}
	return 0;
}

HANDLE win_handle_arg(const char *s)
{
	unsigned long long v = 0;

	if (!*s || strlen(s) > 20)
		return NULL;
	for (; *s; s++) {
		if (*s < '0' || *s > '9')
			return NULL;
		v = v * 10 + (unsigned)(*s - '0');
	}
	/* handle values are multiples of 4; 0 and -1 are never handles */
	if (!v || v % 4 || v > (uintptr_t)-2)
		return NULL;
	return (HANDLE)(uintptr_t)v;
}

ssize_t win_pipe_read(int fd, void *buf, size_t len)
{
	HANDLE h = (HANDLE)_get_osfhandle(fd);
	DWORD avail = 0;

	if (h == INVALID_HANDLE_VALUE ||
	    !PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL))
		return -1;
	if (!avail)
		return 0;
	if (avail < len)
		len = avail;
	return _read(fd, buf, (unsigned int)len);
}

static void (*stdin_deliver)(const char *line);

static unsigned __stdcall stdin_thread(void *arg)
{
	char line[512];

	(void)arg;
	while (fgets(line, sizeof(line), stdin)) {
		line[strcspn(line, "\r\n")] = '\0';
		if (line[0])
			stdin_deliver(line);
	}
	return 0;
}

void win_stdin_lines(void (*deliver)(const char *line))
{
	static volatile LONG started;
	uintptr_t t;

	if (InterlockedCompareExchange(&started, 1, 0))
		return;
	stdin_deliver = deliver;
	/* never joined: it ends with the process, or at end of input */
	t = _beginthreadex(NULL, 0, stdin_thread, NULL, 0, NULL);
	if (t)
		CloseHandle((HANDLE)t);
}
