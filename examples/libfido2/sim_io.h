// The simulator as a libfido2 transport: the socket carries the 64-byte
// HID reports a USB key would. Shared by the examples.
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

struct conn { int fd; };

static void *sim_open(const char *path) {
	const char *p = strncmp(path, "sim:", 4) == 0 ? path + 4 : path;
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	if (strlen(p) >= sizeof a.sun_path) return NULL;
	strcpy(a.sun_path, p);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return NULL;
	if (connect(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return NULL; }
	struct conn *c = malloc(sizeof *c);
	c->fd = fd;
	return c;
}
static void sim_close(void *h) { struct conn *c = h; close(c->fd); free(c); }

// libfido2 hands over reports with a leading report id byte (0); the socket
// carries the 64 bytes after it.
static int sim_write(void *h, const unsigned char *buf, size_t len) {
	struct conn *c = h;
	if (len != 65) return -1;
	return write(c->fd, buf + 1, 64) == 64 ? (int)len : -1;
}
static int sim_read(void *h, unsigned char *buf, size_t len, int ms) {
	struct conn *c = h;
	struct pollfd p = { .fd = c->fd, .events = POLLIN };
	if (poll(&p, 1, ms) <= 0) return 0; // timeout
	size_t got = 0;
	while (got < len) {
		ssize_t n = read(c->fd, buf + got, len - got);
		if (n <= 0) return -1;
		got += n;
	}
	return (int)got;
}

static const fido_dev_io_t sim_io = { sim_open, sim_close, sim_read, sim_write };
