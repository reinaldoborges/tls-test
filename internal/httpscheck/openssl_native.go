//go:build linux && cgo && openssl

package httpscheck

/*
#cgo LDFLAGS: -lssl -lcrypto -ldl
#define _GNU_SOURCE
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/conf.h>
#include <openssl/provider.h>
#include <openssl/x509v3.h>
#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

#if OPENSSL_VERSION_MAJOR != 3 || OPENSSL_VERSION_MINOR != 5
#error "The experimental OpenSSL backend requires OpenSSL 3.5 headers"
#endif

typedef struct {
	SSL_CTX *ctx;
	SSL *ssl;
	X509 *leaf;
	int local_error;
	int unverified;
} test_ssl;

typedef struct {
	OSSL_LIB_CTX *libctx;
	CONF *config;
	const char *command_names[2];
	const char *command_values[2];
	int command_count;
	OSSL_PROVIDER *providers[2];
	int provider_count;
} validated_config;

static int remember_leaf(int ok, X509_STORE_CTX *store) {
	SSL *ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
	test_ssl *s = ssl ? SSL_get_app_data(ssl) : NULL;
	X509 *leaf = X509_STORE_CTX_get0_cert(store);
	if (s && !s->leaf && leaf && X509_up_ref(leaf))
		s->leaf = leaf;
	return ok;
}

static void ssl_error(char *out, size_t size, const char *prefix) {
	unsigned long error = ERR_get_error();
	if (error) {
		char detail[256];
		ERR_error_string_n(error, detail, sizeof(detail));
		snprintf(out, size, "%s: %s", prefix, detail);
	} else {
		snprintf(out, size, "%s", prefix);
	}
}

static int apply_policy(SSL_CTX *ctx, validated_config *config, char *error, size_t size) {
	if (!config->command_count)
		return 1;
	SSL_CONF_CTX *cctx = SSL_CONF_CTX_new();
	if (!cctx) {
		snprintf(error, size, "cannot inspect OpenSSL system policy");
		return 0;
	}
	SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CLIENT);
	SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);
	for (int i = 0; i < config->command_count; i++) {
		if (SSL_CONF_cmd(cctx, config->command_names[i], config->command_values[i]) <= 0) {
			snprintf(error, size, "invalid OpenSSL system policy command: %s", config->command_names[i]);
			SSL_CONF_CTX_free(cctx);
			return 0;
		}
	}
	int ok = SSL_CONF_CTX_finish(cctx);
	SSL_CONF_CTX_free(cctx);
	if (!ok)
		ssl_error(error, size, "cannot apply OpenSSL system policy");
	return ok;
}

static int supported_providers(validated_config *out, const char *section, char *error, size_t size) {
	STACK_OF(CONF_VALUE) *providers = NCONF_get_section(out->config, section);
	if (!providers) {
		snprintf(error, size, "cannot inspect OpenSSL provider section");
		return 0;
	}
	for (int i = 0; i < sk_CONF_VALUE_num(providers); i++) {
		CONF_VALUE *provider = sk_CONF_VALUE_value(providers, i);
		if (strcmp(provider->name, "default") && strcmp(provider->name, "legacy")) {
			snprintf(error, size, "OpenSSL provider configuration is unverifiable: %s", provider->name);
			return 0;
		}
		STACK_OF(CONF_VALUE) *settings = NCONF_get_section(out->config, provider->value);
		if (!settings) {
			snprintf(error, size, "cannot inspect OpenSSL provider configuration: %s", provider->name);
			return 0;
		}
		int activate = 0;
		for (int j = 0; j < sk_CONF_VALUE_num(settings); j++) {
			CONF_VALUE *setting = sk_CONF_VALUE_value(settings, j);
			if (strcmp(setting->name, "activate") ||
			    (strcasecmp(setting->value, "1") && strcasecmp(setting->value, "yes") &&
			     strcasecmp(setting->value, "on") && strcasecmp(setting->value, "true"))) {
				snprintf(error, size, "OpenSSL provider setting is unverifiable: %s", setting->name);
				return 0;
			}
			activate = 1;
		}
		if (activate) {
			OSSL_PROVIDER *loaded = OSSL_PROVIDER_load(out->libctx, provider->name);
			if (!loaded) {
				snprintf(error, size, "cannot load configured OpenSSL provider: %s", provider->name);
				return 0;
			}
			out->providers[out->provider_count++] = loaded;
		}
	}
	return 1;
}

static int reject_preexisting_policy(SSL_CTX *ctx, char *error, size_t size) {
	ERR_clear_error();
	int existing = SSL_CTX_config(ctx, "system_default");
	unsigned long code = ERR_peek_last_error();
	if (existing || ERR_GET_LIB(code) != ERR_LIB_SSL || ERR_GET_REASON(code) != SSL_R_INVALID_CONFIGURATION_NAME) {
		snprintf(error, size, "pre-existing OpenSSL system policy cannot be verified");
		return 0;
	}
	ERR_clear_error();
	return 1;
}

static validated_config *load_policy(const void *data, int length, char *error, size_t size) {
	validated_config *out = calloc(1, sizeof(*out));
	BIO *bio = NULL;
	SSL_CTX *probe = NULL;
	if (!out || !(out->libctx = OSSL_LIB_CTX_new()) ||
	    !(out->config = NCONF_new_ex(out->libctx, NULL)) ||
	    !(bio = BIO_new_mem_buf(data, length))) {
		snprintf(error, size, "cannot allocate OpenSSL configuration");
		goto fail;
	}
	long line = 0;
	ERR_clear_error();
	if (!NCONF_load_bio(out->config, bio, &line)) {
		snprintf(error, size, "invalid OpenSSL configuration at line %ld", line);
		goto fail;
	}
	ERR_clear_error();
	const char *diagnostics = NCONF_get_string(out->config, NULL, "config_diagnostics");
	if (diagnostics && strcmp(diagnostics, "0") && strcmp(diagnostics, "1")) {
		snprintf(error, size, "invalid or unsupported OpenSSL config_diagnostics");
		goto fail;
	}
	ERR_clear_error();
	const char *init = NCONF_get_string(out->config, NULL, "openssl_conf");
	ERR_clear_error();
	if (init) {
		STACK_OF(CONF_VALUE) *modules = NCONF_get_section(out->config, init);
		if (!modules) {
			snprintf(error, size, "OpenSSL configuration initialization section is missing");
			goto fail;
		}
		for (int i = 0; i < sk_CONF_VALUE_num(modules); i++) {
			CONF_VALUE *module = sk_CONF_VALUE_value(modules, i);
			if (!strcmp(module->name, "providers")) {
				if (!supported_providers(out, module->value, error, size))
					goto fail;
			} else if (!strcmp(module->name, "ssl_conf")) {
				STACK_OF(CONF_VALUE) *sections = NCONF_get_section(out->config, module->value);
				if (!sections || sk_CONF_VALUE_num(sections) == 0) {
					snprintf(error, size, "cannot inspect OpenSSL TLS configuration");
					goto fail;
				}
				for (int j = 0; j < sk_CONF_VALUE_num(sections); j++) {
					CONF_VALUE *section = sk_CONF_VALUE_value(sections, j);
					STACK_OF(CONF_VALUE) *commands = NCONF_get_section(out->config, section->value);
					if (strcmp(section->name, "system_default") || !commands ||
					    sk_CONF_VALUE_num(commands) == 0) {
						snprintf(error, size, "OpenSSL TLS configuration is unverifiable: %s", section->name);
						goto fail;
					}
					for (int k = 0; k < sk_CONF_VALUE_num(commands); k++) {
						CONF_VALUE *command = sk_CONF_VALUE_value(commands, k);
						if ((strcasecmp(command->name, "MinProtocol") && strcasecmp(command->name, "MaxProtocol")) ||
						    out->command_count == 2) {
							snprintf(error, size, "unsupported OpenSSL system policy command: %s", command->name);
							goto fail;
						}
						for (int n = 0; n < out->command_count; n++) {
							if (!strcasecmp(command->name, out->command_names[n])) {
								snprintf(error, size, "duplicate OpenSSL system policy command: %s", command->name);
								goto fail;
							}
						}
						out->command_names[out->command_count] = command->name;
						out->command_values[out->command_count++] = command->value;
					}
				}
			} else {
				snprintf(error, size, "OpenSSL configuration module is unverifiable: %s", module->name);
				goto fail;
			}
		}
	}
	probe = SSL_CTX_new_ex(out->libctx, NULL, TLS_client_method());
	if (!probe) {
		ssl_error(error, size, "cannot create OpenSSL policy context");
		goto fail;
	}
	if (!OSSL_PROVIDER_available(out->libctx, "default")) {
		snprintf(error, size, "OpenSSL default provider is unavailable");
		goto fail;
	}
	if (!reject_preexisting_policy(probe, error, size) ||
	    !apply_policy(probe, out, error, size))
		goto fail;
	SSL_CTX_free(probe);
	BIO_free(bio);
	return out;
fail:
	SSL_CTX_free(probe);
	BIO_free(bio);
	if (out) {
		NCONF_free(out->config);
		for (int i = 0; i < out->provider_count; i++)
			OSSL_PROVIDER_unload(out->providers[i]);
		if (out->libctx)
			OPENSSL_thread_stop_ex(out->libctx);
		OSSL_LIB_CTX_free(out->libctx);
		free(out);
	}
	return NULL;
}

typedef struct {
	void *base;
	char id[129];
} build_id_lookup;

static int find_build_id(struct dl_phdr_info *info, size_t size, void *arg) {
	(void)size;
	build_id_lookup *lookup = arg;
	if ((void *)info->dlpi_addr != lookup->base)
		return 0;
	for (int i = 0; i < info->dlpi_phnum; i++) {
		const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
		if (ph->p_type != PT_NOTE)
			continue;
		int mapped = 0;
		for (int j = 0; j < info->dlpi_phnum; j++) {
			const ElfW(Phdr) *load = &info->dlpi_phdr[j];
			if (load->p_type == PT_LOAD && (load->p_flags & PF_R) &&
			    ph->p_vaddr >= load->p_vaddr &&
			    ph->p_vaddr - load->p_vaddr <= load->p_memsz &&
			    ph->p_memsz <= load->p_memsz - (ph->p_vaddr - load->p_vaddr)) {
				mapped = 1;
				break;
			}
		}
		if (!mapped)
			continue;
		const unsigned char *p = (const unsigned char *)(info->dlpi_addr + ph->p_vaddr);
		size_t remaining = ph->p_memsz;
		while (remaining >= sizeof(ElfW(Nhdr))) {
			ElfW(Nhdr) note;
			memcpy(&note, p, sizeof(note));
			p += sizeof(note);
			remaining -= sizeof(note);
			size_t name = ((size_t)note.n_namesz + 3) & ~(size_t)3;
			size_t desc = ((size_t)note.n_descsz + 3) & ~(size_t)3;
			if (name > remaining || desc > remaining - name)
				break;
			if (note.n_type == NT_GNU_BUILD_ID && note.n_namesz == 4 &&
			    !memcmp(p, "GNU", 4) && note.n_descsz > 0 && note.n_descsz <= 64) {
				static const char hex[] = "0123456789abcdef";
				const unsigned char *id = p + name;
				for (size_t j = 0; j < note.n_descsz; j++) {
					lookup->id[2*j] = hex[id[j] >> 4];
					lookup->id[2*j+1] = hex[id[j] & 15];
				}
				return 1;
			}
			p += name + desc;
			remaining -= name + desc;
		}
	}
	return 1;
}

static int runtime_identity(const char *expected_dir, char *out, size_t size) {
	Dl_info ssl_info, crypto_info;
	if (OpenSSL_version_num() != OPENSSL_VERSION_NUMBER) {
		snprintf(out, size, "OpenSSL header/runtime version mismatch (headers %s; runtime %s)",
			OPENSSL_VERSION_TEXT, OpenSSL_version(OPENSSL_VERSION));
		return 0;
	}
	if (!dladdr((void *)SSL_new, &ssl_info) || !ssl_info.dli_fname ||
	    !dladdr((void *)OpenSSL_version, &crypto_info) || !crypto_info.dli_fname) {
		snprintf(out, size, "cannot identify the loaded OpenSSL libraries");
		return 0;
	}
	char ssl_path[PATH_MAX], crypto_path[PATH_MAX];
	if (!realpath(ssl_info.dli_fname, ssl_path) || !realpath(crypto_info.dli_fname, crypto_path)) {
		snprintf(out, size, "cannot resolve the loaded OpenSSL library paths");
		return 0;
	}
	char *ssl_slash = strrchr(ssl_path, '/'), *crypto_slash = strrchr(crypto_path, '/');
	if (!ssl_slash || !crypto_slash) {
		snprintf(out, size, "cannot resolve the loaded OpenSSL library directories");
		return 0;
	}
	*ssl_slash = '\0';
	*crypto_slash = '\0';
	if (strcmp(ssl_path, crypto_path)) {
		snprintf(out, size, "loaded libssl and libcrypto are in different directories");
		return 0;
	}
	if (expected_dir && expected_dir[0]) {
		char expected_path[PATH_MAX];
		if (!realpath(expected_dir, expected_path)) {
			snprintf(out, size, "cannot resolve application-private OpenSSL directory");
			return 0;
		}
		if (strcmp(ssl_path, expected_path)) {
			snprintf(out, size, "loaded OpenSSL libraries do not match application-private directory");
			return 0;
		}
	}
	build_id_lookup ssl_id = {.base = ssl_info.dli_fbase}, crypto_id = {.base = crypto_info.dli_fbase};
	dl_iterate_phdr(find_build_id, &ssl_id);
	dl_iterate_phdr(find_build_id, &crypto_id);
	if (!ssl_id.id[0] || !crypto_id.id[0]) {
		snprintf(out, size, "cannot identify the loaded OpenSSL library build IDs");
		return 0;
	}
	int written = snprintf(out, size, "%s; libssl: %s (build ID %s); libcrypto: %s (build ID %s)",
		OpenSSL_version(OPENSSL_VERSION), ssl_info.dli_fname, ssl_id.id, crypto_info.dli_fname, crypto_id.id);
	if (written < 0 || (size_t)written >= size) {
		snprintf(out, size, "loaded OpenSSL library identity exceeds the reporting limit");
		return 0;
	}
	return 1;
}

static int default_provider_available(validated_config *config) {
	return OSSL_PROVIDER_available(config->libctx, "default");
}

static int legacy_provider_loadable(char *error, size_t size) {
	ERR_clear_error();
	OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
	if (!ctx) {
		snprintf(error, size, "cannot create provider inspection context");
		return 0;
	}
	OSSL_PROVIDER *provider = OSSL_PROVIDER_load(ctx, "legacy");
	if (!provider) {
		ssl_error(error, size, "cannot load OpenSSL legacy provider");
		OPENSSL_thread_stop_ex(ctx);
		OSSL_LIB_CTX_free(ctx);
		return 0;
	}
	if (!OSSL_PROVIDER_unload(provider)) {
		ssl_error(error, size, "cannot release OpenSSL legacy provider");
		OPENSSL_thread_stop_ex(ctx);
		OSSL_LIB_CTX_free(ctx);
		return 0;
	}
	OPENSSL_thread_stop_ex(ctx);
	OSSL_LIB_CTX_free(ctx);
	return 1;
}

static int store_certificate_count(X509_STORE *store) {
	STACK_OF(X509_OBJECT) *objects = X509_STORE_get0_objects(store);
	int count = 0;
	for (int i = 0; objects && i < sk_X509_OBJECT_num(objects); i++) {
		if (X509_OBJECT_get_type(sk_X509_OBJECT_value(objects, i)) == X509_LU_X509)
			count++;
	}
	return count;
}

static int configured_tls_bounds(validated_config *config, int *minimum, int *maximum, char *error, size_t size) {
	ERR_clear_error();
	SSL_CTX *ctx = SSL_CTX_new_ex(config->libctx, NULL, TLS_client_method());
	if (!ctx) {
		ssl_error(error, size, "cannot inspect OpenSSL TLS policy");
		return 0;
	}
	if (!reject_preexisting_policy(ctx, error, size) || !apply_policy(ctx, config, error, size)) {
		SSL_CTX_free(ctx);
		return 0;
	}
	*minimum = SSL_CTX_get_min_proto_version(ctx);
	*maximum = SSL_CTX_get_max_proto_version(ctx);
	SSL_CTX_free(ctx);
	return 1;
}

static int configured_trust_count(validated_config *config, int *count, char *error, size_t size) {
	ERR_clear_error();
	SSL_CTX *ctx = SSL_CTX_new_ex(config->libctx, NULL, TLS_client_method());
	if (!ctx) {
		ssl_error(error, size, "cannot inspect OpenSSL trust configuration");
		return 0;
	}
	if (!reject_preexisting_policy(ctx, error, size) || !apply_policy(ctx, config, error, size)) {
		SSL_CTX_free(ctx);
		return 0;
	}
	if (!SSL_CTX_set_default_verify_paths(ctx)) {
		SSL_CTX_free(ctx);
		ssl_error(error, size, "cannot configure OpenSSL system trust");
		return 0;
	}
	*count = store_certificate_count(SSL_CTX_get_cert_store(ctx));
	SSL_CTX_free(ctx);
	return 1;
}

static test_ssl *new_test_ssl(validated_config *config, const char *hostname, int is_ip, const unsigned char *roots,
	int roots_len, int expected_roots, int custom_only, int unverified, char *error, size_t size) {
	test_ssl *s = calloc(1, sizeof(*s));
	if (!s) {
		snprintf(error, size, "out of memory");
		return NULL;
	}
	ERR_clear_error();
	s->ctx = SSL_CTX_new_ex(config->libctx, NULL, TLS_client_method());
	if (!s->ctx) {
		ssl_error(error, size, "cannot create OpenSSL TLS context");
		goto fail;
	}
	if (!reject_preexisting_policy(s->ctx, error, size) ||
	    !apply_policy(s->ctx, config, error, size))
		goto fail;
	int minimum = SSL_CTX_get_min_proto_version(s->ctx);
	int maximum = SSL_CTX_get_max_proto_version(s->ctx);
	if ((minimum && minimum > TLS1_3_VERSION) || (maximum && maximum < TLS1_2_VERSION) ||
	    (minimum && maximum && minimum > maximum)) {
		snprintf(error, size, "OpenSSL local protocol policy excludes TLS 1.2 and 1.3");
		goto fail;
	}
	if ((!minimum || minimum < TLS1_2_VERSION) && !SSL_CTX_set_min_proto_version(s->ctx, TLS1_2_VERSION)) {
		ssl_error(error, size, "cannot constrain OpenSSL minimum TLS version");
		goto fail;
	}
	if ((!maximum || maximum > TLS1_3_VERSION) && !SSL_CTX_set_max_proto_version(s->ctx, TLS1_3_VERSION)) {
		ssl_error(error, size, "cannot constrain OpenSSL maximum TLS version");
		goto fail;
	}
	if (!unverified && !custom_only) {
		if (!SSL_CTX_set_default_verify_paths(s->ctx)) {
			ssl_error(error, size, "cannot configure OpenSSL system trust");
			goto fail;
		}
		if (store_certificate_count(SSL_CTX_get_cert_store(s->ctx)) == 0) {
			snprintf(error, size, "OpenSSL system trust contains no eagerly loaded certificates");
			goto fail;
		}
	}
	if (roots_len) {
		BIO *bio = BIO_new_mem_buf(roots, roots_len);
		if (!bio) {
			ssl_error(error, size, "cannot read OpenSSL custom roots");
			goto fail;
		}
		int count = 0;
		X509 *root;
		while ((root = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
			int added = X509_STORE_add_cert(SSL_CTX_get_cert_store(s->ctx), root);
			X509_free(root);
			if (!added) {
				BIO_free(bio);
				ssl_error(error, size, "cannot configure OpenSSL custom roots");
				goto fail;
			}
			count++;
		}
		BIO_free(bio);
		ERR_clear_error();
		if (count != expected_roots) {
			snprintf(error, size, "OpenSSL could not read every custom root");
			goto fail;
		}
	}
	s->unverified = unverified;
	SSL_CTX_set_verify(s->ctx, unverified ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, remember_leaf);
	s->ssl = SSL_new(s->ctx);
	if (!s->ssl) {
		ssl_error(error, size, "cannot create OpenSSL TLS session");
		goto fail;
	}
	SSL_set_app_data(s->ssl, s);
	if (is_ip && !unverified) {
		if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s->ssl), hostname)) {
			ssl_error(error, size, "cannot configure IP verification");
			goto fail;
		}
	} else if (!is_ip) {
		SSL_set_hostflags(s->ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
		if (!SSL_set_tlsext_host_name(s->ssl, hostname) ||
		    (!unverified && !SSL_set1_host(s->ssl, hostname))) {
			ssl_error(error, size, "cannot configure hostname verification");
			goto fail;
		}
	}
	BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
	if (!in || !out) {
		BIO_free(in);
		BIO_free(out);
		ssl_error(error, size, "cannot allocate OpenSSL transport buffers");
		goto fail;
	}
	SSL_set_bio(s->ssl, in, out);
	SSL_set_connect_state(s->ssl);
	return s;
fail:
	SSL_free(s->ssl);
	SSL_CTX_free(s->ctx);
	X509_free(s->leaf);
	free(s);
	return NULL;
}

static void free_test_ssl(test_ssl *s) {
	SSL_free(s->ssl);
	SSL_CTX_free(s->ctx);
	X509_free(s->leaf);
	free(s);
}

static int handshake_step(test_ssl *s, char *error, size_t size) {
	ERR_clear_error();
	int result = SSL_do_handshake(s->ssl);
	if (result == 1) return 1;
	int kind = SSL_get_error(s->ssl, result);
	if (kind == SSL_ERROR_WANT_READ) return 2;
	if (kind == SSL_ERROR_WANT_WRITE) return 3;
	unsigned long code = ERR_peek_last_error();
	if (ERR_GET_LIB(code) == ERR_LIB_SSL &&
	    (ERR_GET_REASON(code) == SSL_R_NO_CIPHERS_AVAILABLE ||
	     ERR_GET_REASON(code) == SSL_R_NO_PROTOCOLS_AVAILABLE))
		s->local_error = 1;
	ssl_error(error, size, "OpenSSL handshake failed");
	return 0;
}

static int pending_output(test_ssl *s, void *buf, int size) {
	return BIO_read(SSL_get_wbio(s->ssl), buf, size);
}
static int provide_input(test_ssl *s, const void *buf, int size) {
	return BIO_write(SSL_get_rbio(s->ssl), buf, size);
}
static int set_http_alpn(test_ssl *s) {
	static const unsigned char protocols[] = {2, 'h','2', 8, 'h','t','t','p','/','1','.','1'};
	return SSL_set_alpn_protos(s->ssl, protocols, sizeof(protocols)) == 0;
}
static int application_step(test_ssl *s, void *buf, size_t size, int writing, size_t *n, char *error, size_t error_size) {
	ERR_clear_error();
	int result = writing ? SSL_write_ex(s->ssl, buf, size, n) : SSL_read_ex(s->ssl, buf, size, n);
	if (result == 1) return 1;
	int kind = SSL_get_error(s->ssl, result);
	if (kind == SSL_ERROR_WANT_READ) return 2;
	if (kind == SSL_ERROR_WANT_WRITE) return 3;
	if (kind == SSL_ERROR_ZERO_RETURN) return 4;
	ssl_error(error, error_size, writing ? "OpenSSL write failed" : "OpenSSL read failed");
	return 0;
}
static long verify_result(test_ssl *s) { return SSL_get_verify_result(s->ssl); }
static int tls_version(test_ssl *s) { return SSL_version(s->ssl); }
static unsigned int cipher_id(test_ssl *s) {
	const SSL_CIPHER *c = SSL_get_current_cipher(s->ssl);
	return c ? SSL_CIPHER_get_protocol_id(c) : 0;
}
static const char *group_name(test_ssl *s) {
	int group = SSL_get_negotiated_group(s->ssl);
	return group ? SSL_group_to_name(s->ssl, group) : NULL;
}
static const char *signature_name(test_ssl *s) {
	const char *name = NULL;
	return SSL_get0_peer_signature_name(s->ssl, &name) ? name : NULL;
}
static int session_reused(test_ssl *s) { return SSL_session_reused(s->ssl); }
static const char *alpn_name(test_ssl *s, unsigned int *len) {
	const unsigned char *data = NULL;
	SSL_get0_alpn_selected(s->ssl, &data, len);
	return (const char *)data;
}
static int peer_count(test_ssl *s) {
	STACK_OF(X509) *chain = SSL_get_peer_cert_chain(s->ssl);
	return chain ? sk_X509_num(chain) : (s->leaf ? 1 : 0);
}
static int verified_count(test_ssl *s) {
	STACK_OF(X509) *chain = SSL_get0_verified_chain(s->ssl);
	return chain ? sk_X509_num(chain) : 0;
}
static int cert_der(test_ssl *s, int verified, int index, unsigned char **der) {
	STACK_OF(X509) *chain = verified ? SSL_get0_verified_chain(s->ssl) : SSL_get_peer_cert_chain(s->ssl);
	X509 *cert = chain ? sk_X509_value(chain, index) : (!verified && index == 0 ? s->leaf : NULL);
	*der = NULL;
	return cert ? i2d_X509(cert, der) : 0;
}
static void free_der(void *p) { OPENSSL_free(p); }
*/
import "C"

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

func openSSLIdentity() (string, error) {
	var buf [2048]C.char
	expectedDir := C.CString(os.Getenv("TLS_TEST_PRIVATE_OPENSSL_DIR"))
	defer C.free(unsafe.Pointer(expectedDir))
	if C.runtime_identity(expectedDir, &buf[0], C.size_t(len(buf))) != 1 {
		return "", fmt.Errorf("OpenSSL runtime unavailable: %s; no fallback to Go", C.GoString(&buf[0]))
	}
	return C.GoString(&buf[0]), nil
}

// The validated context stays alive for the process because cgo calls may run
// on different OS threads with OpenSSL thread-local state.
var openSSLConfigState struct {
	sync.Mutex
	path       string
	data       []byte
	modules    string
	modulesSet bool
	config     *C.validated_config
}

// OpenSSLRuntimeDiagnostics verifies the loaded OpenSSL pair, provider
// configuration and the 3.5 peer-signature-name API without contacting a
// network endpoint.
func OpenSSLRuntimeDiagnostics() (string, error) {
	config, err := validatedOpenSSLConfig()
	if err != nil {
		return "", err
	}
	identity, err := openSSLIdentity()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := openSSLSignatureSelfTest(ctx); err != nil {
		return "", fmt.Errorf("OpenSSL 3.5 peer-signature-name self-test failed: %w; no fallback to Go", err)
	}
	if C.default_provider_available(config) != 1 {
		return "", fmt.Errorf("OpenSSL default provider is unavailable; no fallback to Go")
	}
	var minimum, maximum C.int
	var errorBuffer [512]C.char
	if C.legacy_provider_loadable(&errorBuffer[0], C.size_t(len(errorBuffer))) != 1 {
		return "", fmt.Errorf("OpenSSL legacy provider unavailable: %s; no fallback to Go", C.GoString(&errorBuffer[0]))
	}
	if C.configured_tls_bounds(config, &minimum, &maximum, &errorBuffer[0], C.size_t(len(errorBuffer))) != 1 {
		return "", fmt.Errorf("OpenSSL TLS policy unavailable: %s; no fallback to Go", C.GoString(&errorBuffer[0]))
	}
	var trustCount C.int
	if C.configured_trust_count(config, &trustCount, &errorBuffer[0], C.size_t(len(errorBuffer))) != 1 {
		return "", fmt.Errorf("OpenSSL trust configuration unavailable: %s; no fallback to Go", C.GoString(&errorBuffer[0]))
	}
	if trustCount == 0 {
		return "", fmt.Errorf("OpenSSL trust configuration contains no certificates; no fallback to Go")
	}
	if _, err := validatedOpenSSLConfig(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s; default provider available; legacy provider load self-test passed; configured TLS bounds: min=%s max=%s; trusted certificates loaded: %d; OpenSSL 3.5 peer-signature-name self-test passed",
		identity, openSSLVersionName(int(minimum)), openSSLVersionName(int(maximum)), int(trustCount)), nil
}

func openSSLVersionName(version int) string {
	switch version {
	case 0:
		return "default"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%x", version)
	}
}

func validateOpenSSLBackend() error {
	_, err := validatedOpenSSLConfig()
	return err
}

func validatedOpenSSLConfig() (*C.validated_config, error) {
	if fips140.Enabled() {
		return nil, fmt.Errorf("OpenSSL backend cannot honor Go FIPS-only policy; no fallback to Go")
	}
	openSSLConfigState.Lock()
	defer openSSLConfigState.Unlock()
	if C.OPENSSL_init_crypto(C.OPENSSL_INIT_NO_LOAD_CONFIG, nil) != 1 {
		return nil, fmt.Errorf("cannot control OpenSSL configuration initialization; no fallback to Go")
	}
	path, data, err := readOpenSSLConfig()
	if err != nil {
		return nil, err
	}
	if _, err := openSSLIdentity(); err != nil {
		return nil, err
	}
	modules, modulesSet := os.LookupEnv("OPENSSL_MODULES")
	if openSSLConfigState.config != nil {
		if path != openSSLConfigState.path || !bytes.Equal(data, openSSLConfigState.data) ||
			modules != openSSLConfigState.modules || modulesSet != openSSLConfigState.modulesSet {
			return nil, fmt.Errorf("OpenSSL configuration changed; restart to revalidate it; no fallback to Go")
		}
		return openSSLConfigState.config, nil
	}
	ptr := C.CBytes(data)
	defer C.free(ptr)
	var errorText [512]C.char
	config := C.load_policy(ptr, C.int(len(data)), &errorText[0], C.size_t(len(errorText)))
	if config == nil {
		return nil, fmt.Errorf("OpenSSL configuration refused: %s; no fallback to Go", C.GoString(&errorText[0]))
	}
	openSSLConfigState.path = path
	openSSLConfigState.data = data
	openSSLConfigState.modules = modules
	openSSLConfigState.modulesSet = modulesSet
	openSSLConfigState.config = config
	currentPath, currentData, err := readOpenSSLConfig()
	if err != nil {
		return nil, err
	}
	if currentPath != path || !bytes.Equal(currentData, data) {
		return nil, fmt.Errorf("OpenSSL configuration changed during initialization; restart to revalidate it; no fallback to Go")
	}
	if current, set := os.LookupEnv("OPENSSL_MODULES"); current != modules || set != modulesSet {
		return nil, fmt.Errorf("OpenSSL provider path changed during initialization; restart to revalidate it; no fallback to Go")
	}
	return config, nil
}

func readOpenSSLConfig() (string, []byte, error) {
	pathPtr := C.CONF_get1_default_config_file()
	if pathPtr == nil {
		return "", nil, fmt.Errorf("cannot identify OpenSSL configuration; no fallback to Go")
	}
	path := C.GoString(pathPtr)
	C.free_der(unsafe.Pointer(pathPtr))
	if path == "" {
		return "", nil, fmt.Errorf("OpenSSL configuration path is empty; no fallback to Go")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", nil, fmt.Errorf("cannot read OpenSSL configuration: %w; no fallback to Go", err)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("cannot verify OpenSSL configuration %q; no fallback to Go", path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", nil, fmt.Errorf("cannot read OpenSSL configuration: %w; no fallback to Go", err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	start, err := f.Stat()
	if err != nil || !start.Mode().IsRegular() || !os.SameFile(info, start) {
		return "", nil, fmt.Errorf("cannot verify OpenSSL configuration %q; no fallback to Go", path)
	}
	const maxConfigSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxConfigSize+1))
	if err != nil || len(data) > maxConfigSize || int64(len(data)) != start.Size() || bytes.IndexByte(data, 0) >= 0 {
		return "", nil, fmt.Errorf("cannot read bounded OpenSSL configuration %q; no fallback to Go", path)
	}
	end, err := f.Stat()
	if err != nil || !os.SameFile(start, end) || start.Size() != end.Size() ||
		!start.ModTime().Equal(end.ModTime()) {
		return "", nil, fmt.Errorf("OpenSSL configuration changed while reading; no fallback to Go")
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(end, current) || end.Size() != current.Size() ||
		!end.ModTime().Equal(current.ModTime()) {
		return "", nil, fmt.Errorf("OpenSSL configuration changed while reading; no fallback to Go")
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] == '.' || bytes.ContainsRune(line, '\\') || bytes.Contains(line, []byte("ENV::")) {
			return "", nil, fmt.Errorf("OpenSSL configuration directives, escapes or environment expansions are unverifiable; no fallback to Go")
		}
	}
	return path, data, nil
}

func (s *Service) runOpenSSL(ctx context.Context, config Config, result Result) Result {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := ValidateOpenSSLDiscoveryConfig(DiscoveryConfig{Config: config, DefaultVersions: true}); err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	target, err := validateURL(config.URL)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	maxResponseBytes := config.MaxResponseBytes
	if maxResponseBytes == 0 {
		maxResponseBytes = DefaultMaxResponseBytes
	}
	if maxResponseBytes < 0 || maxResponseBytes > MaxAllowedResponseBytes {
		result.Failure = &Failure{Stage: StageInput, Message: fmt.Sprintf("response limit must be between 1 and %d bytes", MaxAllowedResponseBytes)}
		return result
	}
	if err := validateOpenSSLTrust(config); err != nil {
		result.Verification = VerificationResult{Status: StatusFailed, Reason: err.Error()}
		result.Failure = &Failure{Stage: StageVerification, Message: err.Error()}
		return result
	}
	identity, err := openSSLIdentity()
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	result.Warnings = append(result.Warnings, "OpenSSL runtime: "+identity)
	if config.SkipVerification {
		result.Warnings = append(result.Warnings, "WARNING: certificate and hostname verification are disabled; observations are unverified.")
		result.Verification = VerificationResult{Status: StatusUnverified, Reason: "certificate and hostname verification disabled by configuration; verification was not attempted"}
	}
	if err := openSSLSignatureSelfTest(ctx); err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: "OpenSSL runtime peer-signature-name self-test failed: " + err.Error() + "; no fallback to Go"}
		return result
	}
	host, port := target.Hostname(), target.Port()
	if port == "" {
		port = "443"
	}
	session, err := newOpenSSLSession(host, config)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error() + "; no fallback to Go"}
		return result
	}
	defer C.free_test_ssl(session)
	if C.set_http_alpn(session) != 1 {
		result.Failure = &Failure{Stage: StageInput, Message: "cannot configure OpenSSL HTTP ALPN; no fallback to Go"}
		return result
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		result.Failure = &Failure{Stage: StageConnection, Message: err.Error()}
		return result
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	observation := openSSLHandshakeConn(ctx, conn, session)
	result.TLS, result.Verification = observation.Actual, observation.Verification
	if observation.FailureStage != "" {
		result.Failure = &Failure{Stage: observation.FailureStage, Message: observation.Detail}
		return result
	}
	stream := &openSSLStream{Conn: conn, session: session, ctx: ctx}
	defer stream.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	var response *http.Response
	switch result.TLS.ALPN {
	case "h2":
		if !openSSLHTTP2CipherSupported(uint16(C.tls_version(session)), uint16(C.cipher_id(session))) {
			result.Failure = &Failure{Stage: StageHTTP, Message: fmt.Sprintf("unsupported TLS version or cipher %s for OpenSSL HTTP/2; no fallback to Go", result.TLS.CipherSuite)}
			return result
		}
		transport := &http2.Transport{MaxHeaderListSize: 10 << 20}
		clientConn, connErr := transport.NewClientConn(stream)
		if connErr != nil {
			result.Failure = &Failure{Stage: StageHTTP, Message: connErr.Error()}
			return result
		}
		defer clientConn.Close()
		response, err = clientConn.RoundTrip(request)
	case "", "http/1.1":
		request.Close = true
		if err = request.Write(stream); err != nil {
			result.Failure = &Failure{Stage: StageHTTP, Message: err.Error()}
			return result
		}
		// Match net/http's default response-header limit without limiting the body.
		limited := &io.LimitedReader{R: stream, N: 10 << 20}
		reader := bufio.NewReader(limited)
		for {
			response, err = http.ReadResponse(reader, request)
			if err != nil || response.StatusCode < 100 || response.StatusCode >= 200 || response.StatusCode == http.StatusSwitchingProtocols {
				break
			}
		}
		limited.N = 1 << 62
	default:
		result.Failure = &Failure{Stage: StageHTTP, Message: fmt.Sprintf("unsupported negotiated ALPN %q; no fallback to Go", result.TLS.ALPN)}
		return result
	}
	if err != nil {
		result.Failure = &Failure{Stage: StageHTTP, Message: err.Error()}
		return result
	}
	defer func() {
		_ = conn.Close()
		_ = response.Body.Close()
	}()
	result.HTTP.StatusCode, result.HTTP.Headers = response.StatusCode, response.Header.Clone()
	switch {
	case response.StatusCode >= http.StatusBadRequest:
		result.HTTP.Status = StatusHTTPError
	case response.StatusCode >= http.StatusMultipleChoices && response.StatusCode < http.StatusBadRequest && response.Header.Get("Location") != "":
		result.HTTP.Status = StatusRedirect
	default:
		result.HTTP.Status = StatusSucceeded
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if int64(len(body)) > maxResponseBytes {
		result.HTTP.Body, result.HTTP.BodyTruncated = body[:maxResponseBytes], true
	} else {
		result.HTTP.Body = body
	}
	if readErr != nil {
		result.Failure = &Failure{Stage: StageResponse, Message: readErr.Error()}
	}
	return result
}

func openSSLHTTP2CipherSupported(version, suite uint16) bool {
	if version == tls.VersionTLS13 {
		return true
	}
	if version != tls.VersionTLS12 {
		return false
	}
	switch suite {
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		return true
	default:
		return false
	}
}

type openSSLStream struct {
	net.Conn
	session *C.test_ssl
	ctx     context.Context
	// HTTP/2 reads and writes concurrently; SSL and its memory BIOs must
	// be serialized, including closure before the session is freed.
	mu             sync.Mutex
	closed         bool
	pendingReadErr error
}

func (s *openSSLStream) Read(p []byte) (int, error)  { return s.exchange(p, false) }
func (s *openSSLStream) Write(p []byte) (int, error) { return s.exchange(p, true) }

func (s *openSSLStream) Close() error {
	err := s.Conn.Close()
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return err
}

func (s *openSSLStream) exchange(p []byte, writing bool) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var buf [16384]byte
	var errorText [512]C.char
	for {
		var n C.size_t
		write := C.int(0)
		if writing {
			write = 1
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		step := C.application_step(s.session, unsafe.Pointer(&p[0]), C.size_t(len(p)), write, &n, &errorText[0], C.size_t(len(errorText)))
		for {
			count := int(C.pending_output(s.session, unsafe.Pointer(&buf[0]), C.int(len(buf))))
			if count <= 0 {
				break
			}
			if _, err := writeAll(s.Conn, buf[:count]); err != nil {
				s.mu.Unlock()
				return int(n), s.contextError(err)
			}
		}
		s.mu.Unlock()
		switch step {
		case 1:
			return int(n), nil
		case 2:
			if writing {
				return 0, fmt.Errorf("OpenSSL write requires additional TLS input; unsupported during HTTP; no fallback to Go")
			}
			s.mu.Lock()
			pendingReadErr := s.pendingReadErr
			s.mu.Unlock()
			if pendingReadErr != nil {
				return 0, s.contextError(pendingReadErr)
			}
			count, err := s.Conn.Read(buf[:])
			if count > 0 {
				s.mu.Lock()
				if s.closed {
					s.mu.Unlock()
					return 0, net.ErrClosed
				}
				if int(C.provide_input(s.session, unsafe.Pointer(&buf[0]), C.int(count))) != count {
					s.mu.Unlock()
					return 0, fmt.Errorf("cannot supply OpenSSL input")
				}
				s.pendingReadErr = err
				s.mu.Unlock()
			} else if err != nil {
				return 0, s.contextError(err)
			}
		case 3:
			continue
		case 4:
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("%s", C.GoString(&errorText[0]))
		}
	}
}

func (s *openSSLStream) contextError(err error) error {
	if ctxErr := openSSLContextError(s.ctx); ctxErr != nil {
		return ctxErr
	}
	return err
}

func openSSLContextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (s *Service) discoverOpenSSL(ctx context.Context, config DiscoveryConfig) (result DiscoveryResult) {
	started := time.Now()
	defer func() {
		if result.PlannedKnown && len(result.Observations) == 0 {
			result.UnattemptedCombinations = []DiscoveryObservation{{
				Outcome: DiscoveryUnattempted,
				Actual:  initialTLSResult(BackendOpenSSL),
			}}
		}
	}()
	result.Backend = BackendOpenSSL
	result.MaxAttempts, result.MaxDuration = config.MaxAttempts, config.MaxDuration
	if result.MaxAttempts == 0 {
		result.MaxAttempts = DiscoveryMaxAttempts
	}
	if result.MaxDuration == 0 {
		result.MaxDuration = DiscoveryMaxDuration
	}
	if result.MaxAttempts < 1 || result.MaxAttempts > DiscoveryMaxAttempts ||
		result.MaxDuration <= 0 || result.MaxDuration > DiscoveryMaxDuration {
		result.Stopped = "invalid discovery limits"
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, result.MaxDuration)
	defer cancel()
	if err := ValidateOpenSSLDiscoveryConfig(config); err != nil {
		result.Stopped = err.Error()
		return result
	}
	target, err := validateURL(config.Config.URL)
	if err != nil {
		result.Stopped = err.Error()
		return result
	}
	if err := validateOpenSSLTrust(config.Config); err != nil {
		result.Stopped = "local trust error: " + err.Error()
		return result
	}
	identity, err := openSSLIdentity()
	if err != nil {
		result.Stopped = err.Error()
		return result
	}
	result.Warnings = append(result.Warnings, "OpenSSL runtime: "+identity)
	if config.Config.SkipVerification {
		result.Warnings = append(result.Warnings, "WARNING: certificate and hostname verification are disabled; observations are unverified.")
	}
	result.Planned, result.PlannedKnown = 1, true
	if err := openSSLSignatureSelfTest(ctx); err != nil {
		result.Stopped = "OpenSSL runtime peer-signature-name self-test failed: " + err.Error() + "; no fallback to Go"
		return result
	}
	result.Warnings = append(result.Warnings, "OpenSSL 3.5 peer-signature-name API passed an in-process controlled TLS 1.3 self-test")
	ctx, attemptCancel := context.WithTimeout(ctx, DiscoveryAttemptTimeout)
	defer attemptCancel()
	if err := ctx.Err(); err != nil {
		result.Stopped = err.Error()
		return result
	}
	host := target.Hostname()
	port := target.Port()
	if port == "" {
		port = "443"
	}
	observation, attempted := openSSLHandshake(ctx, net.JoinHostPort(host, port), host, config.Config)
	if attempted {
		result.Attempted = 1
	}
	result.Observations = append(result.Observations, observation)
	if config.Progress != nil {
		config.Progress(DiscoveryProgress{Attempted: result.Attempted, Completed: 1, Planned: 1, Elapsed: time.Since(started)})
	}
	if err := openSSLContextError(ctx); err != nil {
		result.Stopped = err.Error()
	} else if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		result.Stopped = context.DeadlineExceeded.Error()
	}
	return result
}

func openSSLHandshake(ctx context.Context, address, host string, config Config) (DiscoveryObservation, bool) {
	observation := DiscoveryObservation{
		Actual: initialTLSResult(BackendOpenSSL), Verification: VerificationResult{Status: StatusNotAttempted},
	}
	session, err := newOpenSSLSession(host, config)
	if err != nil {
		observation.Outcome, observation.FailureStage = DiscoveryLocalLimit, StageInput
		observation.Detail = err.Error()
		return observation, false
	}
	defer C.free_test_ssl(session)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		observation.Outcome, observation.FailureStage, observation.Detail = DiscoveryInconclusive, StageConnection, err.Error()
		return observation, false
	}
	defer conn.Close()
	return openSSLHandshakeConn(ctx, conn, session), true
}

func validateOpenSSLTrust(config Config) error {
	if config.CustomCARequested && len(bytes.TrimSpace(config.AdditionalCAPEM)) == 0 {
		return fmt.Errorf("custom trust requires CA certificates")
	}
	if config.SkipVerification && (config.CustomCARequested || config.TrustOnlyCustomRoots || len(config.AdditionalCAPEM) != 0) {
		return fmt.Errorf("unverified mode cannot be combined with custom trust")
	}
	_, err := makeRootPool(config)
	return err
}

func newOpenSSLSession(host string, trust Config) (*C.test_ssl, error) {
	config, err := validatedOpenSSLConfig()
	if err != nil {
		return nil, err
	}
	hostname := C.CString(host)
	defer C.free(unsafe.Pointer(hostname))
	var errorText [512]C.char
	isIP := 0
	if net.ParseIP(host) != nil {
		isIP = 1
	}
	var rootPtr *C.uchar
	var rootCount C.int
	if len(trust.AdditionalCAPEM) > 0 {
		rootPtr = (*C.uchar)(unsafe.Pointer(&trust.AdditionalCAPEM[0]))
		for remaining := trust.AdditionalCAPEM; len(bytes.TrimSpace(remaining)) > 0; {
			block, rest := pem.Decode(remaining)
			if block == nil {
				return nil, fmt.Errorf("invalid custom CA PEM")
			}
			rootCount++
			remaining = rest
		}
	}
	var customOnly, unverified C.int
	if trust.TrustOnlyCustomRoots {
		customOnly = 1
	}
	if trust.SkipVerification {
		unverified = 1
	}
	session := C.new_test_ssl(config, hostname, C.int(isIP), rootPtr, C.int(len(trust.AdditionalCAPEM)), rootCount, customOnly, unverified, &errorText[0], C.size_t(len(errorText)))
	if session == nil {
		return nil, fmt.Errorf("%s", C.GoString(&errorText[0]))
	}
	return session, nil
}

func openSSLHandshakeConn(ctx context.Context, conn net.Conn, session *C.test_ssl) DiscoveryObservation {
	observation := DiscoveryObservation{
		Actual: initialTLSResult(BackendOpenSSL), Verification: VerificationResult{Status: StatusNotAttempted},
	}
	var errorText [512]C.char
	var err error
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var buf [16384]byte
	var completed bool
	var pendingReadErr error
	const handshakeByteLimit = 1024 * 1024
	var readBytes, writtenBytes int
	for {
		step := C.handshake_step(session, &errorText[0], C.size_t(len(errorText)))
		for {
			n := int(C.pending_output(session, unsafe.Pointer(&buf[0]), C.int(len(buf))))
			if n <= 0 {
				break
			}
			writtenBytes += n
			if writtenBytes > handshakeByteLimit {
				err = fmt.Errorf("OpenSSL handshake output exceeded the local limit")
				break
			}
			if _, err = writeAll(conn, buf[:n]); err != nil {
				break
			}
		}
		if err != nil || step == 0 {
			break
		}
		if step == 1 {
			completed = true
			break
		}
		if step == 2 {
			if pendingReadErr != nil {
				err = pendingReadErr
				break
			}
			var n int
			n, err = conn.Read(buf[:])
			readBytes += n
			if readBytes > handshakeByteLimit {
				err = fmt.Errorf("OpenSSL handshake input exceeded the local limit")
				break
			}
			if n > 0 && int(C.provide_input(session, unsafe.Pointer(&buf[0]), C.int(n))) != n {
				err = fmt.Errorf("cannot supply OpenSSL handshake input")
			} else if n > 0 && err != nil {
				pendingReadErr, err = err, nil
			}
			if err != nil {
				break
			}
		}
	}
	if ctxErr := openSSLContextError(ctx); ctxErr != nil {
		err = ctxErr
	}
	state := tls.ConnectionState{HandshakeComplete: completed, CipherSuite: uint16(C.cipher_id(session))}
	if state.CipherSuite != 0 {
		state.Version = uint16(C.tls_version(session))
	}
	if completed {
		state.DidResume = C.session_reused(session) == 1
		var alpnLen C.uint
		alpn := C.alpn_name(session, &alpnLen)
		if alpn != nil {
			state.NegotiatedProtocol = C.GoStringN(alpn, C.int(alpnLen))
		}
	}
	state.PeerCertificates = openSSLCertificates(session, false)
	if completed && session.unverified == 0 {
		if verified := openSSLCertificates(session, true); len(verified) > 0 {
			state.VerifiedChains = [][]*x509.Certificate{verified}
		}
	}
	group := C.GoString(C.group_name(session))
	switch strings.ToLower(group) {
	case "x25519":
		state.CurveID = tls.X25519
	case "secp256r1", "prime256v1":
		state.CurveID = tls.CurveP256
	case "secp384r1":
		state.CurveID = tls.CurveP384
	case "secp521r1":
		state.CurveID = tls.CurveP521
	case "x25519mlkem768":
		state.CurveID = tls.X25519MLKEM768
	case "secp256r1mlkem768":
		state.CurveID = tls.SecP256r1MLKEM768
	case "secp384r1mlkem1024":
		state.CurveID = tls.SecP384r1MLKEM1024
	}
	populateTLSResult(&observation.Actual, state)
	if group != "" && state.CurveID == 0 {
		observation.Actual.NegotiatedGroup = tlsObservation(group, completed)
		observation.Actual.GroupDetails = unavailableValue("details are not known for this OpenSSL group")
	} else if completed && state.CurveID == 0 && !isRSASuite(state.CipherSuite) {
		observation.Actual.NegotiatedGroup = unavailableValue("OpenSSL did not expose a negotiated group")
		observation.Actual.GroupDetails = observation.Actual.NegotiatedGroup
	}
	verify := C.verify_result(session)
	if session.unverified != 0 {
		observation.Verification = VerificationResult{Status: StatusUnverified, Reason: "certificate and hostname verification disabled by configuration; verification was not attempted"}
	} else if verify != C.X509_V_OK {
		observation.Verification = VerificationResult{Status: StatusFailed, Reason: C.GoString(C.X509_verify_cert_error_string(verify))}
	} else if completed {
		observation.Verification.Status = StatusSucceeded
	}
	signature := C.GoString(C.signature_name(session))
	if signature != "" {
		observation.Actual.HandshakeSignature = tlsObservation(signature, completed)
	} else {
		observation.Actual.HandshakeSignature = unavailableValue("OpenSSL did not expose a peer handshake signature")
	}
	if !completed {
		observation.Actual.Status = StatusFailed
		observation.Outcome, observation.FailureStage = DiscoveryInconclusive, StageTLS
		if observation.Verification.Status == StatusFailed {
			observation.FailureStage = StageVerification
			observation.Detail = observation.Verification.Reason
		} else if err != nil {
			observation.Detail = err.Error()
		} else {
			observation.Detail = C.GoString(&errorText[0])
			if session.local_error != 0 {
				observation.Outcome = DiscoveryLocalLimit
			} else if strings.Contains(observation.Detail, "alert handshake failure") ||
				strings.Contains(observation.Detail, "alert protocol version") {
				observation.Outcome = DiscoveryRejected
			}
		}
	} else {
		observation.Actual.Status = StatusSucceeded
		if signature != "" {
			observation.Outcome = DiscoveryAccepted
			observation.Detail = "default OpenSSL offer; not an exhaustive capability test"
		} else if state.Version == tls.VersionTLS12 && isRSASuite(state.CipherSuite) {
			observation.Actual.HandshakeSignature = ObservedValue{State: ObservationInapplicable, Reason: "RSA key exchange has no signed server key-exchange message"}
			observation.Outcome = DiscoveryAccepted
			observation.Detail = "default OpenSSL offer; not an exhaustive capability test"
		} else {
			observation.Outcome = DiscoveryLocalLimit
			observation.Detail = "OpenSSL peer-signature-name API did not expose the expected handshake signature"
		}
	}
	populateCertificateObservations(&observation.Actual, observation.Verification)
	if int(C.peer_count(session)) > len(state.PeerCertificates) {
		observation.Actual.PeerCertificatesObservation = partialCertificateObservation(len(state.PeerCertificates))
	}
	if completed && session.unverified == 0 && int(C.verified_count(session)) > len(openSSLVerifiedChain(state)) {
		observation.Actual.VerifiedChainsObservation = partialCertificateObservation(len(openSSLVerifiedChain(state)))
	}
	return observation
}

func partialCertificateObservation(parsed int) ObservedValue {
	if parsed == 0 {
		return unavailableValue("OpenSSL exposed certificates that could not be decoded for reporting")
	}
	return ObservedValue{State: ObservationPresent, Available: true, Reason: "some OpenSSL certificates could not be decoded for reporting"}
}

func openSSLVerifiedChain(state tls.ConnectionState) []*x509.Certificate {
	if len(state.VerifiedChains) == 0 {
		return nil
	}
	return state.VerifiedChains[0]
}

func openSSLSignatureSelfTest(ctx context.Context) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tls-test runtime self-test"},
		DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	session, err := newOpenSSLSession("localhost", Config{
		AdditionalCAPEM:      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		TrustOnlyCustomRoots: true,
	})
	if err != nil {
		return err
	}
	defer C.free_test_ssl(session)
	if name := C.GoString(C.signature_name(session)); name != "" {
		return fmt.Errorf("signature reported before handshake: %q", name)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	serverResult := make(chan error, 1)
	go func() {
		tlsServer := tls.Server(server, &tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		})
		serverResult <- tlsServer.HandshakeContext(ctx)
	}()
	observation := openSSLHandshakeConn(ctx, client, session)
	_ = client.Close()
	serverErr := <-serverResult
	if observation.Actual.Status != StatusSucceeded || observation.Verification.Status != StatusSucceeded ||
		observation.Actual.HandshakeSignature.Value != "ecdsa_secp256r1_sha256" || serverErr != nil {
		return fmt.Errorf("unexpected controlled handshake result: signature=%q verification=%s detail=%s peer=%v",
			observation.Actual.HandshakeSignature.Value, observation.Verification.Status, observation.Detail, serverErr)
	}
	return nil
}

func openSSLCertificates(session *C.test_ssl, verified bool) []*x509.Certificate {
	flag, count := C.int(0), C.peer_count(session)
	if verified {
		flag, count = 1, C.verified_count(session)
	}
	var certificates []*x509.Certificate
	for i := C.int(0); i < count; i++ {
		var der *C.uchar
		n := C.cert_der(session, flag, i, &der)
		if n <= 0 {
			continue
		}
		bytes := C.GoBytes(unsafe.Pointer(der), n)
		C.free_der(unsafe.Pointer(der))
		if certificate, err := x509.ParseCertificate(bytes); err == nil {
			certificates = append(certificates, certificate)
		}
	}
	return certificates
}

func writeAll(w io.Writer, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := w.Write(p)
		total += n
		p = p[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
