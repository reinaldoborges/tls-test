/* Throwaway feasibility probe; not production TLS code. */
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

static int version(const char *s) {
    if (!strcmp(s, "TLSv1.1")) return TLS1_1_VERSION;
    if (!strcmp(s, "TLSv1.2")) return TLS1_2_VERSION;
    if (!strcmp(s, "TLSv1.3")) return TLS1_3_VERSION;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 8) return 2;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 2;
    int ok = 1;
#define SET(name, expression) do { \
    int result = (expression); \
    fprintf(stderr, "%s=%d\n", (name), result); \
    ok &= result == 1; \
} while (0)
    SET("min_version", SSL_CTX_set_min_proto_version(ctx, version(argv[1])));
    SET("max_version", SSL_CTX_set_max_proto_version(ctx, version(argv[2])));
    if (!strcmp(argv[3], "disable12")) SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_2);
    if (strcmp(argv[4], "-")) SET("cipher_list", SSL_CTX_set_cipher_list(ctx, argv[4]));
    if (strcmp(argv[5], "-")) SET("ciphersuites", SSL_CTX_set_ciphersuites(ctx, argv[5]));
    if (strcmp(argv[6], "-")) SET("groups", SSL_CTX_set1_groups_list(ctx, argv[6]));
    if (strcmp(argv[7], "-")) SET("sigalgs", SSL_CTX_set1_sigalgs_list(ctx, argv[7]));
    if (!ok) {
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ctx);
        return 2;
    }
    SSL *ssl = SSL_new(ctx);
    BIO *in = BIO_new(BIO_s_mem());
    BIO *out = BIO_new(BIO_s_mem());
    if (!ssl || !in || !out) return 2;
    BIO_set_mem_eof_return(in, -1);
    SSL_set_bio(ssl, in, out);
    int result = SSL_connect(ssl);
    int error = SSL_get_error(ssl, result);
    fprintf(stderr, "connect_result=%d ssl_error=%d\n", result, error);
    char *data = NULL;
    long length = BIO_get_mem_data(out, &data);
    if (length > 0) fwrite(data, 1, (size_t)length, stdout);
    int hello_ready = error == SSL_ERROR_WANT_READ && length >= 9 &&
        (unsigned char)data[0] == 22 && (unsigned char)data[5] == 1;
    if (!hello_ready) ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return hello_ready ? 0 : 1;
}
