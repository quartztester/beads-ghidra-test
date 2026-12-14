CFLAGS := -O2 -Wall -Wextra
SRC := $(wildcard src/*.c)

vaultkey: $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC)

stripped: vaultkey
	cp vaultkey vaultkey.stripped
	strip vaultkey.stripped

test: vaultkey
	./vaultkey audit

clean:
	rm -f vaultkey vaultkey.stripped
