// Synthetic ABI fixture, not a TLS implementation. Use only with the isolated
// live test. All symbols are separate probe targets; build without inlining.
int SSL_set_fd(void *ssl, int fd) { return 1; }
void SSL_set0_rbio(void *ssl,void *bio) {}
void SSL_set0_wbio(void *ssl,void *bio) {}
void SSL_free(void *ssl) {}
int SSL_write(void *ssl, const char *buf, int size) { return size; }
int SSL_read(void *ssl, char *buf, int size) { return size; }

int main(void) {
	char obj, req[] = "GET /one HTTP/1.1\r\n\r\n", resp[] = "HTTP/1.1 204 No Content\r\n\r\n";
	SSL_set_fd(&obj, 9);
	SSL_write(&obj, req, sizeof(req)-1);
	SSL_free(&obj);
	SSL_set_fd(&obj, 9);
	SSL_read(&obj, resp, sizeof(resp)-1);
	SSL_set_fd(&obj, 9);
	SSL_write(&obj, req, 5);
	SSL_write(&obj, req+5, sizeof(req)-6);
	SSL_read(&obj, resp, sizeof(resp)-1);
	SSL_free(&obj);
	return 0;
}
