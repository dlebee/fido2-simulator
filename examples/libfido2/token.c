// A held PIN/UV auth token with libfido2 (1.17 or later): the PIN is entered
// once, then makeCredential and getAssertion (with hmac-secret) run on the
// token, with no PIN, as an app that unlocks several things in a row would.
//
//   token <socket-path> <pin>
//
// fido_dev_get_puat asks the key for a token with the makeCredential and
// getAssertion permissions and keeps it on the device handle; while it is
// there, calls with pin == NULL use it. fido_dev_puat_ptr / fido_dev_set_puat
// carry it to another handle. The key decides how long it stays valid; an
// expired token fails with FIDO_ERR_PIN_AUTH_INVALID and is not cleared.
#include <fido.h>
#include <stdio.h>

#include "sim_io.h"

#define CHECK(what, r) do { int _r = (r); if (_r != FIDO_OK) { fprintf(stderr, "%s: %s (%d)\n", what, fido_strerr(_r), _r); return 1; } } while (0)

static const char *rp = "demo.example";

// secret runs getAssertion with hmac-secret on the held token (pin NULL).
static int secret(fido_dev_t *dev, const unsigned char *cred, size_t n, unsigned char fill, unsigned char out[32]) {
	unsigned char cdh[32] = {0}, salt[32];
	memset(salt, fill, sizeof salt);
	fido_assert_t *a = fido_assert_new();
	int r;
	if ((r = fido_assert_set_rp(a, rp)) != FIDO_OK ||
	    (r = fido_assert_set_clientdata_hash(a, cdh, sizeof cdh)) != FIDO_OK ||
	    (r = fido_assert_allow_cred(a, cred, n)) != FIDO_OK ||
	    (r = fido_assert_set_extensions(a, FIDO_EXT_HMAC_SECRET)) != FIDO_OK ||
	    (r = fido_assert_set_hmac_salt(a, salt, sizeof salt)) != FIDO_OK ||
	    (r = fido_dev_get_assert(dev, a, NULL)) != FIDO_OK)
		goto out;
	// The key saw user verification: the token stood in for the PIN.
	if (!(fido_assert_flags(a, 0) & 0x04) || fido_assert_hmac_secret_len(a, 0) != 32) {
		r = FIDO_ERR_INTERNAL;
		goto out;
	}
	memcpy(out, fido_assert_hmac_secret_ptr(a, 0), 32);
out:
	fido_assert_free(&a);
	return r;
}

int main(int argc, char **argv) {
	if (argc < 3) { fprintf(stderr, "usage: token <socket-path> <pin>\n"); return 2; }
	fido_init(0);
	fido_dev_t *dev = fido_dev_new();
	CHECK("set io", fido_dev_set_io_functions(dev, &sim_io));
	CHECK("open", fido_dev_open(dev, argv[1]));
	CHECK("get token", fido_dev_get_puat(dev, FIDO_PUAT_MAKECRED | FIDO_PUAT_GETASSERT, rp, argv[2]));
	printf("PIN entered once; holding a %zu-byte token\n", fido_dev_puat_len(dev));

	unsigned char cdh[32] = {0}, user[1] = {1};
	fido_cred_t *c = fido_cred_new();
	CHECK("type", fido_cred_set_type(c, COSE_ES256));
	CHECK("cdh", fido_cred_set_clientdata_hash(c, cdh, sizeof cdh));
	CHECK("rp", fido_cred_set_rp(c, rp, "Demo"));
	CHECK("user", fido_cred_set_user(c, user, 1, "u", "u", NULL));
	CHECK("ext", fido_cred_set_extensions(c, FIDO_EXT_HMAC_SECRET));
	CHECK("make credential (token)", fido_dev_make_cred(dev, c, NULL));
	const unsigned char *id = fido_cred_id_ptr(c);
	size_t idlen = fido_cred_id_len(c);

	unsigned char s1[32], s2[32], s3[32], s4[32];
	CHECK("assert 1 (token)", secret(dev, id, idlen, 0x11, s1));
	CHECK("assert 2 (token)", secret(dev, id, idlen, 0x11, s2));
	CHECK("assert 3 (token)", secret(dev, id, idlen, 0x22, s3));
	if (memcmp(s1, s2, 32) != 0 || memcmp(s1, s3, 32) == 0) { fprintf(stderr, "FAIL: hmac-secret\n"); return 1; }
	printf("makeCredential and three getAssertions ran on the token\n");

	// The token outlives the handle: keep it, open the key again, put it back.
	unsigned char tok[64];
	size_t toklen = fido_dev_puat_len(dev);
	if (toklen > sizeof tok) { fprintf(stderr, "FAIL: token too long\n"); return 1; }
	memcpy(tok, fido_dev_puat_ptr(dev), toklen);
	fido_dev_close(dev);
	fido_dev_free(&dev);
	dev = fido_dev_new();
	CHECK("set io", fido_dev_set_io_functions(dev, &sim_io));
	CHECK("reopen", fido_dev_open(dev, argv[1]));
	CHECK("set token", fido_dev_set_puat(dev, tok, toklen));
	CHECK("assert 4 (token, new handle)", secret(dev, id, idlen, 0x11, s4));
	if (memcmp(s1, s4, 32) != 0) { fprintf(stderr, "FAIL: hmac-secret on a new handle\n"); return 1; }
	printf("the token worked again on a new handle\n");

	fido_cred_free(&c);
	fido_dev_close(dev);
	fido_dev_free(&dev);
	printf("PASS\n");
	return 0;
}
