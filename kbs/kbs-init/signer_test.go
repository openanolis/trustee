package main

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestSignerSecret(t *testing.T) {
	roots := x509.NewCertPool()
	for i := 0; i < 2; i++ {
		s, err := newSignerSecret("trustee-as-signer")
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Data) != 3 {
			t.Fatal("unexpected signer data")
		}
		pair, err := tls.X509KeyPair(s.Data["signer.crt"], s.Data["signer.pem"])
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if _, err = cert.Verify(opts); err == nil {
			t.Fatal("accepted unknown signer")
		}
		if !roots.AppendCertsFromPEM(s.Data["ca.crt"]) {
			t.Fatal("invalid root")
		}
		if _, err = cert.Verify(opts); err != nil {
			t.Fatal(err)
		}
	}
}
