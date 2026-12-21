// libfido2 against the simulator, over its socket, with no USB.
//
// libfido2 lets a program supply its own transport (fido_dev_set_io_functions).
// The simulator's socket carries exactly the 64-byte HID reports a USB key
// would, so the transport is a few lines of read/write on the socket.
//
//   demo <socket-path> [pin]
//
// It registers a credential with hmac-secret, then asks for the secret twice
// with the same salt and checks both answers are equal (and that another salt
// gives another secret).
#include <fido.h>
#include <fido/credman.h>
#include <stdio.h>

#include "sim_io.h"

#define CHECK(what, r) do { int _r = (r); if (_r != FIDO_OK) { fprintf(stderr, "%s: %s (%d)\n", what, fido_strerr(_r), _r); return 1; } } while (0)

static int secret(fido_dev_t *dev, const unsigned char *cred, size_t credlen, const unsigned char *salt, const char *pin, unsigned char out[32]) {
	unsigned char cdh[32] = {0};
	fido_assert_t *a = fido_assert_new();
	int r;
	if ((r = fido_assert_set_rp(a, "demo.example")) != FIDO_OK) return r;
	if ((r = fido_assert_set_clientdata_hash(a, cdh, sizeof cdh)) != FIDO_OK) return r;
	if ((r = fido_assert_allow_cred(a, cred, credlen)) != FIDO_OK) return r;
	if ((r = fido_assert_set_extensions(a, FIDO_EXT_HMAC_SECRET)) != FIDO_OK) return r;
	if ((r = fido_assert_set_hmac_salt(a, salt, 32)) != FIDO_OK) return r;
	if (pin && (r = fido_assert_set_uv(a, FIDO_OPT_TRUE)) != FIDO_OK) return r;
	if ((r = fido_dev_get_assert(dev, a, pin)) != FIDO_OK) return r;
	const unsigned char *s = fido_assert_hmac_secret_ptr(a, 0);
	if (!s || fido_assert_hmac_secret_len(a, 0) != 32) return FIDO_ERR_INTERNAL;
	memcpy(out, s, 32);
	fido_assert_free(&a);
	return FIDO_OK;
}

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "usage: demo <socket-path> [pin]\n"); return 2; }
	const char *pin = argc > 2 ? argv[2] : NULL;
	fido_init(0);
	fido_dev_t *dev = fido_dev_new();
	CHECK("set io", fido_dev_set_io_functions(dev, &sim_io));
	CHECK("open", fido_dev_open(dev, argv[1]));
	printf("opened: clientPin=%d\n", fido_dev_has_pin(dev));

	unsigned char cdh[32] = {0}, user[1] = {1};
	fido_cred_t *c = fido_cred_new();
	CHECK("type", fido_cred_set_type(c, COSE_ES256));
	CHECK("cdh", fido_cred_set_clientdata_hash(c, cdh, sizeof cdh));
	CHECK("rp", fido_cred_set_rp(c, "demo.example", "Demo"));
	CHECK("user", fido_cred_set_user(c, user, 1, "u", "u", NULL));
	CHECK("ext", fido_cred_set_extensions(c, FIDO_EXT_HMAC_SECRET));
	if (pin) CHECK("uv", fido_cred_set_uv(c, FIDO_OPT_TRUE));
	CHECK("make credential", fido_dev_make_cred(dev, c, pin));
	size_t idlen = fido_cred_id_len(c);
	unsigned char *id = malloc(idlen);
	memcpy(id, fido_cred_id_ptr(c), idlen);
	printf("registered a credential (%zu-byte id)\n", idlen);

	unsigned char salt1[32], salt2[32], s1[32], s2[32], s3[32];
	memset(salt1, 0x11, 32); memset(salt2, 0x22, 32);
	CHECK("secret 1", secret(dev, id, idlen, salt1, pin, s1));
	CHECK("secret 2", secret(dev, id, idlen, salt1, pin, s2));
	CHECK("secret 3", secret(dev, id, idlen, salt2, pin, s3));
	if (memcmp(s1, s2, 32) != 0) { fprintf(stderr, "FAIL: the same salt gave two secrets\n"); return 1; }
	if (memcmp(s1, s3, 32) == 0) { fprintf(stderr, "FAIL: two salts gave one secret\n"); return 1; }
	printf("hmac-secret: stable for one salt, different for another\n");
	fido_dev_close(dev);
	fido_dev_free(&dev);
	printf("PASS\n");
	return 0;
}
