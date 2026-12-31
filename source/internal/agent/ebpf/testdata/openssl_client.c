// Standalone, statically linked client for an isolated Go TLS loopback server.
// The parent harness supplies the port after setting the PID allowlist.
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
	unsigned short port;
	if (scanf("%hu", &port) != 1 || !port)
		return 1;
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx)
		return 2;
	const char req[] = "GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
	char response[4096];
	for (int i = 0; i < 2; i++) {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		SSL *ssl = SSL_new(ctx);
		if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) ||
		    !ssl || SSL_set_fd(ssl, fd) != 1 || SSL_connect(ssl) != 1)
			return 3;
		if (i == 0) {
			if (SSL_write(ssl, req, sizeof(req)-1) != sizeof(req)-1 ||
			    SSL_read(ssl, response, sizeof(response)) <= 0)
				return 4;
		} else {
			size_t n = 0;
			if (SSL_write_ex(ssl, req, sizeof(req)-1, &n) != 1 || n != sizeof(req)-1 ||
			    SSL_read_ex(ssl, response, sizeof(response), &n) != 1 || !n)
				return 5;
			// The server closes the connection. A failed read must not
			// reuse the previous count or emit the previous response.
			if (SSL_read_ex(ssl, response, sizeof(response), &n) != 0)
				return 6;
		}
		SSL_free(ssl);
		close(fd);
	}
	SSL_CTX_free(ctx);
	return 0;
}
