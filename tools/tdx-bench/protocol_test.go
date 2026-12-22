package main

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestAESUnwrapRFC3394(t *testing.T) {
	decode := func(s string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	// RFC 3394 §4.6, 256-bit key data with 256-bit KEK.
	kek := decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	wrapped := decode("28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21")
	want := decode("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")
	got, err := unwrapAES(kek, wrapped)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("AES-KW known answer failed: %v", err)
	}
	wrapped[0] ^= 1
	if _, err := unwrapAES(kek, wrapped); err == nil {
		t.Fatal("AES-KW integrity check accepted corrupted input")
	}
}
