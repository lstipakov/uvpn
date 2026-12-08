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

int win_service_open(const char *name, HANDLE ev[2])
{
	char reload[MAX_PATH];

	snprintf(reload, sizeof(reload), "%s-reload", name);
	ev[0] = OpenEventA(SYNCHRONIZE, FALSE, name);
	ev[1] = OpenEventA(SYNCHRONIZE, FALSE, reload);
	if (!ev[0] || !ev[1]) {
		fprintf(stderr, "uvpn: cannot open service event %s: error %lu\n",
			ev[0] ? reload : name, (unsigned long)GetLastError());
		if (ev[0])
			CloseHandle(ev[0]);
		return -1;
	}
	return 0;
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
