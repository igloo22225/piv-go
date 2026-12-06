package piv

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/asn1"
	"strings"
	"testing"
)

func mldsaTestTLV(t *testing.T, class, tag int, compound bool, value []byte) []byte {
	t.Helper()
	b, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: compound, Bytes: value})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mldsaTestPublic(t *testing.T, params mldsa.Parameters) *mldsa.PublicKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(params, bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return key.PublicKey()
}

func mlkemTestKey(t *testing.T) *mlkem.DecapsulationKey768 {
	t.Helper()
	key, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPIVPublicAndMetadata(t *testing.T) {
	cases := []struct {
		alg    Algorithm
		params mldsa.Parameters
	}{
		{AlgorithmMLDSA44, mldsa.MLDSA44()},
		{AlgorithmMLDSA65, mldsa.MLDSA65()},
		{AlgorithmMLDSA87, mldsa.MLDSA87()},
	}
	for _, tc := range cases {
		t.Run(tc.params.String(), func(t *testing.T) {
			want := mldsaTestPublic(t, tc.params)
			keyTLV := mldsaTestTLV(t, 2, 7, false, want.Bytes())
			generated := mldsaTestTLV(t, 1, 0x49, true, keyTLV)
			public, err := decodePQGeneratedPublic(generated, tc.alg)
			generatedPublic, ok := public.(*mldsa.PublicKey)
			if err != nil || !ok || generatedPublic == nil || !generatedPublic.Equal(want) {
				t.Fatalf("generation response: %v", err)
			}
			badTemplates := [][]byte{
				mldsaTestTLV(t, 1, 0x49, false, keyTLV),
				append(bytes.Clone(generated), 0),
			}
			for _, bad := range badTemplates {
				if _, err := decodePQGeneratedPublic(bad, tc.alg); err == nil {
					t.Fatal("accepted malformed generation template")
				}
			}
		})
	}
	metadataCases := []struct {
		alg    Algorithm
		wire   byte
		params mldsa.Parameters
		pin    byte
		touch  byte
		pp     PINPolicy
		tp     TouchPolicy
	}{
		{AlgorithmMLDSA44, 0xe2, mldsa.MLDSA44(), 1, 1, PINPolicyNever, TouchPolicyNever},
		{AlgorithmMLDSA65, 0xe3, mldsa.MLDSA65(), 2, 2, PINPolicyOnce, TouchPolicyAlways},
		{AlgorithmMLDSA87, 0xe4, mldsa.MLDSA87(), 3, 3, PINPolicyAlways, TouchPolicyCached},
	}
	for _, tc := range metadataCases {
		pub := mldsaTestPublic(t, tc.params)
		keyTLV := mldsaTestTLV(t, 2, 7, false, pub.Bytes())
		metadata := []byte{0x01, 0x01, tc.wire, 0x02, 0x02, tc.pin, tc.touch, 0x03, 0x01, 0x01}
		metadata = append(metadata, mldsaTestTLV(t, 0, 4, false, keyTLV)...)
		var info KeyInfo
		if err := info.unmarshal(metadata); err != nil {
			t.Fatal(err)
		}
		got, ok := info.PublicKey.(*mldsa.PublicKey)
		if info.Algorithm != tc.alg || info.PINPolicy != tc.pp || info.TouchPolicy != tc.tp || info.Origin != OriginGenerated || !ok || !got.Equal(pub) {
			t.Fatal("incorrect ML-DSA metadata")
		}
	}
	pq := mlkemTestKey(t).EncapsulationKey()
	pqTLV := mldsaTestTLV(t, 2, 8, false, pq.Bytes())
	generated := mldsaTestTLV(t, 1, 0x49, true, pqTLV)
	generatedPublic, err := decodePQGeneratedPublic(generated, AlgorithmMLKEM768)
	generatedPQ, ok := generatedPublic.(*mlkem.EncapsulationKey768)
	if err != nil || !ok || generatedPQ == nil || !bytes.Equal(generatedPQ.Bytes(), pq.Bytes()) {
		t.Fatalf("ML-KEM generation response: %v", err)
	}
	for _, bad := range [][]byte{
		mldsaTestTLV(t, 2, 7, false, pq.Bytes()),
		mldsaTestTLV(t, 2, 8, false, pq.Bytes()[:mlkem.EncapsulationKeySize768-1]),
		mldsaTestTLV(t, 2, 8, false, bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize768)),
		append(bytes.Clone(pqTLV), 0),
	} {
		if _, err := decodePublic(bad, AlgorithmMLKEM768); err == nil {
			t.Fatal("accepted malformed ML-KEM public key")
		}
	}
	metadata := []byte{0x01, 0x01, 0xe6, 0x02, 0x02, 0x02, 0x02, 0x03, 0x01, 0x01}
	metadata = append(metadata, mldsaTestTLV(t, 0, 4, false, pqTLV)...)
	var info KeyInfo
	if err := info.unmarshal(metadata); err != nil {
		t.Fatal(err)
	}
	metadataPQ, ok := info.PublicKey.(*mlkem.EncapsulationKey768)
	if info.Algorithm != AlgorithmMLKEM768 || algorithmsMap[AlgorithmMLKEM768] != 0xe6 ||
		info.PINPolicy != PINPolicyOnce || info.TouchPolicy != TouchPolicyAlways ||
		info.Origin != OriginGenerated || !ok || metadataPQ == nil || !bytes.Equal(metadataPQ.Bytes(), pq.Bytes()) {
		t.Fatal("incorrect ML-KEM metadata")
	}
	private, err := (&YubiKey{}).PrivateKey(Slot{Key: 0x9d}, pq, KeyAuth{PINPolicy: PINPolicyNever})
	decapsulator, ok := private.(crypto.Decapsulator)
	if err != nil || !ok || decapsulator.Encapsulator() != pq {
		t.Fatalf("ML-KEM private key: %v", err)
	}
}

func TestMLDSAPublicKeysAndSignRequests(t *testing.T) {
	for _, tc := range []struct {
		algorithm Algorithm
		wire      byte
		params    mldsa.Parameters
	}{
		{AlgorithmMLDSA44, 0xe2, mldsa.MLDSA44()},
		{AlgorithmMLDSA65, 0xe3, mldsa.MLDSA65()},
		{AlgorithmMLDSA87, 0xe4, mldsa.MLDSA87()},
	} {
		t.Run(tc.params.String(), func(t *testing.T) {
			pub := mldsaTestPublic(t, tc.params)
			encoded := pub.Bytes()
			keyTLV := mldsaTestTLV(t, 2, 7, false, encoded)
			for _, bad := range [][]byte{
				mldsaTestTLV(t, 2, 8, false, encoded),
				mldsaTestTLV(t, 2, 7, true, encoded),
				mldsaTestTLV(t, 2, 7, false, encoded[:len(encoded)-1]),
				append(bytes.Clone(keyTLV), 0),
			} {
				if _, err := decodePublic(bad, tc.algorithm); err == nil {
					t.Fatal("accepted malformed ML-DSA public key")
				}
			}

			slot := Slot{Key: 0x9c}
			private, err := (&YubiKey{}).PrivateKey(slot, pub, KeyAuth{PINPolicy: PINPolicyNever})
			if err != nil {
				t.Fatalf("private key: %v", err)
			}
			signer, ok := private.(crypto.Signer)
			if !ok || signer.Public() != pub {
				t.Fatal("ML-DSA private key is not a signer for the supplied public key")
			}
			cmd, signatureSize, err := mldsaSignRequest(slot, pub, []byte("m"), &mldsa.Options{Context: "x"})
			want := []byte{0x7c, 8, 0x82, 0, 0x87, 1, 'x', 0x81, 1, 'm'}
			if err != nil || cmd.instruction != insAuthenticate || cmd.param1 != tc.wire ||
				cmd.param2 != byte(slot.Key) || !bytes.Equal(cmd.data, want) ||
				signatureSize != tc.params.SignatureSize() {
				t.Fatalf("ML-DSA sign request: cmd=%+v signature size=%d error=%v", cmd, signatureSize, err)
			}
		})
	}
}

func TestPQPrivateKeyRejectsEmptyPublicKeys(t *testing.T) {
	for _, public := range []crypto.PublicKey{
		(*mldsa.PublicKey)(nil),
		&mldsa.PublicKey{},
		(*mlkem.EncapsulationKey768)(nil),
		&mlkem.EncapsulationKey768{},
	} {
		if _, err := (&YubiKey{}).PrivateKey(Slot{Key: 0x9c}, public, KeyAuth{PINPolicy: PINPolicyNever}); err == nil {
			t.Fatalf("accepted empty public key %T", public)
		}
	}
	for _, public := range []*mldsa.PublicKey{nil, new(mldsa.PublicKey)} {
		signer := &keyMLDSA{pub: public, pp: PINPolicyOnce}
		if _, err := signer.Sign(nil, nil, nil); err == nil {
			t.Fatal("accepted empty ML-DSA signing key")
		}
	}
}

func TestMLDSASignRequestLengthEncoding(t *testing.T) {
	for _, tc := range []struct {
		n    uint64
		want []byte
	}{
		{0, []byte{0}},
		{127, []byte{0x7f}},
		{128, []byte{0x81, 0x80}},
		{255, []byte{0x81, 0xff}},
		{256, []byte{0x82, 0x01, 0x00}},
		{65535, []byte{0x82, 0xff, 0xff}},
	} {
		if got := marshalASN1Length(tc.n); !bytes.Equal(got, tc.want) {
			t.Fatalf("length %d: got %x, want %x", tc.n, got, tc.want)
		}
		if got := appendASN1Length([]byte{0x7c}, tc.n); !bytes.Equal(got, append([]byte{0x7c}, tc.want...)) {
			t.Fatalf("appended length %d: got %x", tc.n, got)
		}
	}
	// These lengths exercise each TLV length form for individual fields as
	// well as for the enclosing authentication template.
	messageLengths := []int{0, 127, 128, 255, 256}
	contextLengths := []int{0, 127, 128, 255}
	for _, messageLen := range messageLengths {
		for _, contextLen := range contextLengths {
			message := bytes.Repeat([]byte{'m'}, messageLen)
			context := strings.Repeat("c", contextLen)
			got, err := marshalMLDSASignRequest(message, &mldsa.Options{Context: context})
			if err != nil {
				t.Fatalf("message length %d context length %d: %v", messageLen, contextLen, err)
			}
			inner := []byte{0x82, 0}
			if contextLen != 0 {
				inner = append(inner, mldsaTestTLV(t, 2, 7, false, []byte(context))...)
			}
			inner = append(inner, mldsaTestTLV(t, 2, 1, false, message)...)
			want := mldsaTestTLV(t, 1, 0x1c, true, inner)
			if !bytes.Equal(got, want) {
				t.Fatalf("message length %d context length %d: got %x, want %x", messageLen, contextLen, got, want)
			}
		}
	}
}

func TestPIVPrivateRequestsAndPreAuthentication(t *testing.T) {
	pub := mldsaTestPublic(t, mldsa.MLDSA44())
	prompted := false
	// A nil YubiKey also makes a premature PIN-cache APDU fail immediately.
	signer := &keyMLDSA{pub: pub, pp: PINPolicyOnce, auth: KeyAuth{PINPrompt: func() (string, error) {
		prompted = true
		return "123456", nil
	}}}
	for _, tc := range []struct {
		message []byte
		opts    crypto.SignerOpts
		want    []byte
	}{
		{nil, crypto.Hash(0), []byte{0x7c, 4, 0x82, 0, 0x81, 0}},
		{nil, (*mldsa.Options)(nil), []byte{0x7c, 4, 0x82, 0, 0x81, 0}},
		{nil, &ed25519.Options{Context: "ignored"}, []byte{0x7c, 4, 0x82, 0, 0x81, 0}},
		{[]byte("m"), &mldsa.Options{Context: "x"}, []byte{0x7c, 8, 0x82, 0, 0x87, 1, 'x', 0x81, 1, 'm'}},
	} {
		got, err := marshalMLDSASignRequest(tc.message, tc.opts)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("request = %x, %v; want %x", got, err, tc.want)
		}
	}
	for _, tc := range []struct {
		contextLen int
		maxMessage int
	}{
		{0, 65529},
		{255, 65271},
	} {
		opts := &mldsa.Options{Context: strings.Repeat("c", tc.contextLen)}
		request, err := marshalMLDSASignRequest(make([]byte, tc.maxMessage), opts)
		if err != nil {
			t.Fatalf("context %d max request rejected: %v", tc.contextLen, err)
		}
		outer, err := unmarshalPIVTLV(request, 1, 0x1c, true)
		if err != nil || len(outer) != 65535 {
			t.Fatalf("context %d outer length = %d, %v", tc.contextLen, len(outer), err)
		}
		if _, err := signer.Sign(nil, make([]byte, tc.maxMessage+1), opts); err == nil {
			t.Fatalf("context %d: accepted overlong request", tc.contextLen)
		}
	}
	for _, tc := range []struct {
		message []byte
		opts    crypto.SignerOpts
	}{
		{make([]byte, 65536), nil},
		{nil, &mldsa.Options{Context: strings.Repeat("é", 128)}},
		{nil, crypto.SHA256},
		{nil, crypto.MLDSAMu},
	} {
		if _, err := signer.Sign(nil, tc.message, tc.opts); err == nil {
			t.Fatal("accepted unsupported options or length")
		}
	}
	if prompted {
		t.Fatal("rejected request reached PIN authentication")
	}

	// Ciphertext validity (including implicit rejection) is the card's job.
	ciphertext := make([]byte, mlkem.CiphertextSize768)
	slot := Slot{Key: 0x9d}
	cmd, err := mlkemDecapsulationRequest(slot, ciphertext)
	ciphertextTLV := mldsaTestTLV(t, 2, 6, false, ciphertext)
	want := mldsaTestTLV(t, 1, 0x1c, true, append([]byte{0x82, 0}, ciphertextTLV...))
	if err != nil || cmd.instruction != 0x87 || cmd.param1 != 0xe6 || cmd.param2 != 0x9d || !bytes.Equal(cmd.data, want) {
		t.Fatal("incorrect ML-KEM decapsulation command")
	}
	prompted = false
	decapsulator := &keyMLKEM768{slot: slot, pp: PINPolicyOnce, auth: KeyAuth{PINPrompt: func() (string, error) {
		prompted = true
		return "123456", nil
	}}}
	for _, size := range []int{mlkem.CiphertextSize768 - 1, mlkem.CiphertextSize768 + 1} {
		if _, err := decapsulator.Decapsulate(make([]byte, size)); err == nil {
			t.Fatalf("accepted ciphertext length %d", size)
		}
	}
	if prompted {
		t.Fatal("invalid ML-KEM ciphertext reached PIN authentication")
	}
}

func TestPIVPrivateResponses(t *testing.T) {
	for _, size := range []int{mldsa.MLDSA44SignatureSize, mldsa.MLDSA65SignatureSize, mldsa.MLDSA87SignatureSize} {
		want := bytes.Repeat([]byte{0xa5}, size)
		inner := mldsaTestTLV(t, 2, 2, false, want)
		response := mldsaTestTLV(t, 1, 0x1c, true, inner)
		got, err := decodeMLDSASignature(response, size)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("signature size %d: %v", size, err)
		}
		bad := [][]byte{
			mldsaTestTLV(t, 1, 0x1c, true, mldsaTestTLV(t, 2, 3, false, want)),
			mldsaTestTLV(t, 1, 0x1c, true, mldsaTestTLV(t, 2, 2, false, want[:size-1])),
			append(bytes.Clone(response), 0),
		}
		for _, b := range bad {
			if _, err := decodeMLDSASignature(b, size); err == nil {
				t.Fatalf("accepted malformed signature response (size %d)", size)
			}
		}
	}

	want, _ := mlkemTestKey(t).EncapsulationKey().Encapsulate()
	inner := mldsaTestTLV(t, 2, 2, false, want)
	response := mldsaTestTLV(t, 1, 0x1c, true, inner)
	got, err := decodeMLKEMSecret(response)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("ML-KEM secret response: %v", err)
	}
	for _, bad := range [][]byte{
		mldsaTestTLV(t, 1, 0x1c, true, mldsaTestTLV(t, 2, 2, false, want[:len(want)-1])),
		mldsaTestTLV(t, 1, 0x1c, true, append(bytes.Clone(inner), inner...)),
		append([]byte{0x7c, 0x81, byte(len(inner))}, inner...),
	} {
		if secret, err := decodeMLKEMSecret(bad); err == nil || secret != nil {
			t.Fatal("accepted malformed ML-KEM secret response")
		}
	}
}
