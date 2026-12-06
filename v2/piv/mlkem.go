package piv

import (
	"crypto"
	"crypto/mlkem"
	"fmt"
)

func decodeMLKEMPublic(b []byte) (*mlkem.EncapsulationKey768, error) {
	key, err := unmarshalPIVTLV(b, 2, 0x08, false) // 0x88
	if err != nil {
		return nil, fmt.Errorf("unmarshal ML-KEM-768 public key: %w", err)
	}
	pub, err := mlkem.NewEncapsulationKey768(key)
	if err != nil {
		return nil, fmt.Errorf("decode ML-KEM-768 public key: %w", err)
	}
	return pub, nil
}

type keyMLKEM768 struct {
	yk   *YubiKey
	slot Slot
	pub  *mlkem.EncapsulationKey768
	auth KeyAuth
	pp   PINPolicy
}

var _ crypto.Decapsulator = (*keyMLKEM768)(nil)

func (k *keyMLKEM768) Encapsulator() crypto.Encapsulator {
	return k.pub
}

func (k *keyMLKEM768) Decapsulate(ciphertext []byte) ([]byte, error) {
	// Reject invalid lengths before KeyAuth.do, which can send authentication APDUs.
	cmd, err := mlkemDecapsulationRequest(k.slot, ciphertext)
	if err != nil {
		return nil, err
	}
	return k.auth.do(k.yk, k.pp, func(tx *scTx) ([]byte, error) {
		resp, err := tx.Transmit(cmd)
		if err != nil {
			return nil, fmt.Errorf("command failed: %w", err)
		}
		return decodeMLKEMSecret(resp)
	})
}

func mlkemDecapsulationRequest(slot Slot, ciphertext []byte) (apdu, error) {
	if len(ciphertext) != mlkem.CiphertextSize768 {
		return apdu{}, fmt.Errorf("invalid ML-KEM-768 ciphertext length: %d", len(ciphertext))
	}

	// 7C contains an empty 82 response field and the 86 ciphertext field.
	const innerSize = 2 + 4 + mlkem.CiphertextSize768
	data := make([]byte, 0, 4+innerSize)
	data = append(data, 0x7c)
	data = appendASN1Length(data, innerSize)
	data = append(data, 0x82, 0x00, 0x86)
	data = appendASN1Length(data, mlkem.CiphertextSize768)
	data = append(data, ciphertext...)
	return apdu{
		instruction: insAuthenticate,
		param1:      algMLKEM768,
		param2:      byte(slot.Key),
		data:        data,
	}, nil
}

func decodeMLKEMSecret(response []byte) ([]byte, error) {
	template, err := unmarshalPIVTLV(response, 1, 0x1c, true) // 0x7c
	if err != nil {
		return nil, fmt.Errorf("unmarshal ML-KEM-768 response: %w", err)
	}
	secret, err := unmarshalPIVTLV(template, 2, 0x02, false) // 0x82
	if err != nil {
		return nil, fmt.Errorf("unmarshal ML-KEM-768 secret: %w", err)
	}
	if len(secret) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("unexpected ML-KEM-768 secret length: %d", len(secret))
	}
	return secret, nil
}
