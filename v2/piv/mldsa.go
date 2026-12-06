package piv

import (
	"crypto"
	"crypto/mldsa"
	"fmt"
	"io"
)

func decodeMLDSAPublic(b []byte, alg Algorithm) (*mldsa.PublicKey, error) {
	var params mldsa.Parameters
	switch alg {
	case AlgorithmMLDSA44:
		params = mldsa.MLDSA44()
	case AlgorithmMLDSA65:
		params = mldsa.MLDSA65()
	case AlgorithmMLDSA87:
		params = mldsa.MLDSA87()
	}
	key, err := unmarshalPIVTLV(b, 2, 0x07, false) // 0x87
	if err != nil {
		return nil, fmt.Errorf("unmarshal ML-DSA public key: %w", err)
	}
	if len(key) != params.PublicKeySize() {
		return nil, fmt.Errorf("unexpected ML-DSA public key length: %d", len(key))
	}
	pub, err := mldsa.NewPublicKey(params, key)
	if err != nil {
		return nil, fmt.Errorf("decode ML-DSA public key: %w", err)
	}
	return pub, nil
}

func mldsaKeyParameters(pub *mldsa.PublicKey) (byte, int, error) {
	// Parameters panics for a zero public key, so reject it as well as nil.
	if pub == nil || *pub == (mldsa.PublicKey{}) {
		return 0, 0, fmt.Errorf("invalid ML-DSA public key")
	}
	params := pub.Parameters()
	var alg byte
	switch params {
	case mldsa.MLDSA44():
		alg = algMLDSA44
	case mldsa.MLDSA65():
		alg = algMLDSA65
	case mldsa.MLDSA87():
		alg = algMLDSA87
	default:
		return 0, 0, fmt.Errorf("unsupported ML-DSA parameters: %v", params)
	}
	return alg, params.SignatureSize(), nil
}

type keyMLDSA struct {
	yk   *YubiKey
	slot Slot
	pub  *mldsa.PublicKey
	auth KeyAuth
	pp   PINPolicy
}

var _ crypto.Signer = (*keyMLDSA)(nil)

func (k *keyMLDSA) Public() crypto.PublicKey {
	return k.pub
}

func (k *keyMLDSA) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Validate the entire request before KeyAuth.do can send authentication APDUs.
	cmd, signatureSize, err := mldsaSignRequest(k.slot, k.pub, message, opts)
	if err != nil {
		return nil, err
	}
	return k.auth.do(k.yk, k.pp, func(tx *scTx) ([]byte, error) {
		resp, err := tx.Transmit(cmd)
		if err != nil {
			return nil, fmt.Errorf("command failed: %w", err)
		}
		return decodeMLDSASignature(resp, signatureSize)
	})
}

func mldsaSignRequest(slot Slot, pub *mldsa.PublicKey, message []byte, opts crypto.SignerOpts) (apdu, int, error) {
	alg, signatureSize, err := mldsaKeyParameters(pub)
	if err != nil {
		return apdu{}, 0, err
	}
	data, err := marshalMLDSASignRequest(message, opts)
	if err != nil {
		return apdu{}, 0, err
	}
	return apdu{
		instruction: insAuthenticate,
		param1:      alg,
		param2:      byte(slot.Key),
		data:        data,
	}, signatureSize, nil
}

const maxMLDSATLVValue = 65535

func mldsaTLVSize(n int) int {
	lengthSize := 1
	if n >= 128 {
		lengthSize++
	}
	if n >= 256 {
		lengthSize++
	}
	return 1 + lengthSize + n
}

func marshalMLDSASignRequest(message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var context string
	if opts != nil {
		if hash := opts.HashFunc(); hash != 0 {
			return nil, fmt.Errorf("ML-DSA hash mode not supported: %v", hash)
		}
		if opts, ok := opts.(*mldsa.Options); ok && opts != nil {
			context = opts.Context
		}
	}
	if len(context) > 255 {
		return nil, fmt.Errorf("ML-DSA context exceeds 255 bytes")
	}
	if len(message) > maxMLDSATLVValue {
		return nil, fmt.Errorf("ML-DSA TLV value length out of range: %d", len(message))
	}
	messageSize := mldsaTLVSize(len(message))
	innerSize := 2 // Empty response field: 82 00.
	if context != "" {
		innerSize += mldsaTLVSize(len(context))
	}
	if messageSize > maxMLDSATLVValue-innerSize {
		return nil, fmt.Errorf("ML-DSA request too large")
	}
	innerSize += messageSize
	data := make([]byte, 0, mldsaTLVSize(innerSize))
	data = append(data, 0x7c)
	data = appendASN1Length(data, uint64(innerSize))
	data = append(data, 0x82, 0x00)
	if context != "" {
		data = append(data, 0x87)
		data = appendASN1Length(data, uint64(len(context)))
		data = append(data, context...)
	}
	data = append(data, 0x81)
	data = appendASN1Length(data, uint64(len(message)))
	data = append(data, message...)
	return data, nil
}

func decodeMLDSASignature(response []byte, signatureSize int) ([]byte, error) {
	template, err := unmarshalPIVTLV(response, 1, 0x1c, true) // 0x7c
	if err != nil {
		return nil, fmt.Errorf("unmarshal ML-DSA response: %w", err)
	}
	sig, err := unmarshalPIVTLV(template, 2, 0x02, false) // 0x82
	if err != nil {
		return nil, fmt.Errorf("unmarshal ML-DSA signature: %w", err)
	}
	if len(sig) != signatureSize {
		return nil, fmt.Errorf("unexpected ML-DSA signature length: %d", len(sig))
	}
	return sig, nil
}
