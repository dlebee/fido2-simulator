# Builds the demo against libfido2. FIDO2_CFLAGS / FIDO2_LIBS default to
# pkg-config; set them to link static archives instead.
FIDO2_CFLAGS ?= $(shell pkg-config --cflags libfido2 2>/dev/null)
FIDO2_LIBS   ?= $(shell pkg-config --libs libfido2 2>/dev/null)

demo: demo.c
	$(CC) -Wall -O2 $(FIDO2_CFLAGS) -o $@ demo.c $(FIDO2_LIBS)

clean:
	rm -f demo
