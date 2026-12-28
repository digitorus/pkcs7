package pkcs7

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

const (
	benchAES128CBC = "AES128CBC"
	benchAES128GCM = "AES128GCM"
)

var benchSigAlgs = []x509.SignatureAlgorithm{
	x509.SHA256WithRSA,
	x509.ECDSAWithSHA256,
	x509.PureEd25519,
}

func benchContent(size int) []byte { return bytes.Repeat([]byte{'a'}, size) }

func benchSign(b *testing.B, pair certKeyPair, content []byte) []byte {
	sd, err := NewSignedData(content)
	if err != nil {
		b.Fatal(err)
	}
	dig, err := GetDigestOIDForSignatureAlgorithm(pair.Certificate.SignatureAlgorithm)
	if err != nil {
		b.Fatal(err)
	}
	sd.SetDigestAlgorithm(dig)
	if err := sd.AddSigner(pair.Certificate, *pair.PrivateKey, SignerInfoConfig{}); err != nil {
		b.Fatal(err)
	}
	out, err := sd.Finish()
	if err != nil {
		b.Fatal(err)
	}
	return out
}

func BenchmarkSign(b *testing.B) {
	for _, alg := range benchSigAlgs {
		pair, err := createTestCertificate(alg)
		if err != nil {
			b.Fatal(err)
		}
		for _, size := range []int{1 << 10, 1 << 20} {
			content := benchContent(size)
			b.Run(alg.String()+"/"+sizeName(size), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					benchSign(b, pair, content)
				}
			})
		}
	}
}

func BenchmarkParse(b *testing.B) {
	pair, err := createTestCertificate(x509.SHA256WithRSA)
	if err != nil {
		b.Fatal(err)
	}
	for _, size := range []int{1 << 10, 1 << 20} {
		signed := benchSign(b, pair, benchContent(size))
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(signed)))
			for b.Loop() {
				if _, err := Parse(signed); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkParseAndVerify(b *testing.B) {
	for _, alg := range benchSigAlgs {
		pair, err := createTestCertificate(alg)
		if err != nil {
			b.Fatal(err)
		}
		for _, size := range []int{1 << 10, 1 << 20} {
			signed := benchSign(b, pair, benchContent(size))
			b.Run(alg.String()+"/"+sizeName(size), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					p7, err := Parse(signed)
					if err != nil {
						b.Fatal(err)
					}
					if err := p7.Verify(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkEncryptDecrypt(b *testing.B) {
	saved := ContentEncryptionAlgorithm
	defer func() { ContentEncryptionAlgorithm = saved }()
	pair, err := createTestCertificate(x509.SHA256WithRSA)
	if err != nil {
		b.Fatal(err)
	}
	modes := map[string]int{
		benchAES128CBC: EncryptionAlgorithmAES128CBC,
		"AES256CBC":    EncryptionAlgorithmAES256CBC,
		benchAES128GCM: EncryptionAlgorithmAES128GCM,
		"AES256GCM":    EncryptionAlgorithmAES256GCM,
	}
	for _, name := range []string{benchAES128CBC, "AES256CBC", benchAES128GCM, "AES256GCM"} {
		ContentEncryptionAlgorithm = modes[name]
		for _, size := range []int{1 << 10, 1 << 20} {
			content := benchContent(size)
			b.Run("Encrypt/"+name+"/"+sizeName(size), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					if _, err := Encrypt(content, []*x509.Certificate{pair.Certificate}); err != nil {
						b.Fatal(err)
					}
				}
			})
			enc, err := Encrypt(content, []*x509.Certificate{pair.Certificate})
			if err != nil {
				b.Fatal(err)
			}
			b.Run("ParseDecrypt/"+name+"/"+sizeName(size), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					p7, err := Parse(enc)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := p7.Decrypt(pair.Certificate, *pair.PrivateKey); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkBer2Der(b *testing.B) {
	pair, err := createTestCertificate(x509.SHA256WithRSA)
	if err != nil {
		b.Fatal(err)
	}
	signed := benchSign(b, pair, benchContent(1<<20))
	b.ReportAllocs()
	b.SetBytes(int64(len(signed)))
	for b.Loop() {
		if _, err := ber2der(signed); err != nil {
			b.Fatal(err)
		}
	}
}

func sizeName(n int) string {
	if n >= 1<<20 {
		return "1MiB"
	}
	return "1KiB"
}

func BenchmarkParseDecryptFragmented(b *testing.B) {
	saved := ContentEncryptionAlgorithm
	b.Cleanup(func() { ContentEncryptionAlgorithm = saved })
	pair, err := createTestCertificate(x509.SHA256WithRSA)
	if err != nil {
		b.Fatal(err)
	}
	content := benchContent(1 << 20)
	for _, tc := range []struct {
		name string
		mode int
	}{
		{benchAES128CBC, EncryptionAlgorithmAES128CBC},
		{benchAES128GCM, EncryptionAlgorithmAES128GCM},
	} {
		ContentEncryptionAlgorithm = tc.mode
		encoded, err := Encrypt(content, []*x509.Certificate{pair.Certificate})
		if err != nil {
			b.Fatal(err)
		}
		p7, err := Parse(encoded)
		if err != nil {
			b.Fatal(err)
		}
		envelope := p7.raw.(envelopedData)
		fragmentEncryptedContent(b, &envelope.EncryptedContentInfo, 4096, nil)
		for _, encoding := range []string{"Definite", "Indefinite"} {
			input := envelope
			if encoding == "Indefinite" {
				fragments := input.EncryptedContentInfo.EncryptedContent.Bytes
				field := append([]byte{0xa0, 0x80}, fragments...)
				input.EncryptedContentInfo.EncryptedContent.FullBytes = append(field, 0, 0)
			}
			wire, err := asn1.Marshal(contentInfoOf[envelopedData]{ContentType: OIDEnvelopedData, Content: input})
			if err != nil {
				b.Fatal(err)
			}
			b.Run(tc.name+"/"+encoding, func(b *testing.B) {
				parsed, err := Parse(wire)
				if err != nil {
					b.Fatal(err)
				}
				field := parsed.raw.(envelopedData).EncryptedContentInfo.EncryptedContent
				var first asn1.RawValue
				rest, err := asn1.Unmarshal(field.Bytes, &first)
				if err != nil || len(rest) == 0 {
					b.Fatalf("benchmark requires multiple ciphertext fragments: %v", err)
				}
				b.SetBytes(int64(len(content)))
				b.ReportAllocs()
				for b.Loop() {
					parsed, err := Parse(wire)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := parsed.Decrypt(pair.Certificate, *pair.PrivateKey); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkBer2DerPrimitiveRuns(b *testing.B) {
	const payloadSize = 1 << 20
	for _, tc := range []struct {
		name string
		size int
	}{
		{"256BFragments", 256},
		{"4KiBFragments", 4096},
	} {
		fragment, err := asn1.Marshal(benchContent(tc.size))
		if err != nil {
			b.Fatal(err)
		}
		ber := append([]byte{0x24, 0x80}, bytes.Repeat(fragment, payloadSize/tc.size)...)
		ber = append(ber, 0, 0)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(payloadSize)
			for b.Loop() {
				if _, err := ber2der(ber); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
