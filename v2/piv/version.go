package piv

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

type apduTransmitter interface {
	Transmit(apdu) ([]byte, error)
}

// Development firmware reports 0.0.1 through PIV GET VERSION. Resolve its
// behavioral version from management's nested VERSION_QUALIFIER, as in:
// https://github.com/Yubico/yubikey-manager/blob/6.0.0-beta.0/crates/yubikit/src/management.rs
func ykDevelopmentVersion(tx apduTransmitter) (v *version, err error) {
	if err := ykSelectApplication(tx, aidManagement[:]); err != nil {
		return nil, fmt.Errorf("selecting management applet for development firmware: %w", err)
	}
	// No PIV operation may run with the management applet still selected,
	// including after malformed metadata or a failed READ CONFIG command.
	defer func() {
		if restoreErr := ykSelectApplication(tx, aidPIV[:]); restoreErr != nil {
			v = nil
			err = errors.Join(err, fmt.Errorf("restoring piv applet: %w", restoreErr))
		}
	}()

	remaining := byte(1)
	for page := 0; page <= 255; page++ {
		remaining--
		response, err := tx.Transmit(apdu{instruction: 0x1d, param1: byte(page)}) // READ CONFIG
		if err != nil {
			return nil, fmt.Errorf("reading development firmware metadata: %w", err)
		}
		v, next, err := parseVersionConfig(response, remaining)
		if err != nil {
			return nil, fmt.Errorf("reading development firmware metadata: %w", err)
		}
		if v != nil {
			return v, nil
		}
		remaining = next
		if remaining == 0 {
			return nil, errors.New("development firmware metadata has no version qualifier")
		}
	}
	return nil, errors.New("development firmware metadata exceeds 256 pages")
}

// READ CONFIG uses a one-byte payload length followed by BER-TLV fields.
// A page without MORE_DATA inherits the decremented remaining-page count.
func parseVersionConfig(response []byte, remaining byte) (*version, byte, error) {
	if len(response) == 0 || int(response[0]) != len(response)-1 {
		return nil, 0, errors.New("invalid config response length")
	}
	var qualifier []byte
	for data := response[1:]; len(data) > 0; {
		var field asn1.RawValue
		rest, err := asn1.Unmarshal(data, &field)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid config TLV: %w", err)
		}
		data = rest
		if field.Class != 0 || field.IsCompound {
			continue
		}
		switch field.Tag {
		case 0x19: // VERSION_QUALIFIER
			if qualifier != nil {
				return nil, 0, errors.New("duplicate version qualifier")
			}
			qualifier = field.Bytes
		case 0x10: // MORE_DATA
			if len(field.Bytes) != 1 {
				return nil, 0, errors.New("invalid config continuation")
			}
			remaining = field.Bytes[0]
		}
	}
	if qualifier == nil {
		return nil, remaining, nil
	}
	var v *version
	for len(qualifier) > 0 {
		var field asn1.RawValue
		rest, err := asn1.Unmarshal(qualifier, &field)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid version qualifier TLV: %w", err)
		}
		qualifier = rest
		if field.Class == 0 && !field.IsCompound && field.Tag == 1 {
			if v != nil || len(field.Bytes) != 3 {
				return nil, 0, errors.New("invalid qualified firmware version")
			}
			v = &version{field.Bytes[0], field.Bytes[1], field.Bytes[2]}
		}
	}
	if v == nil || *v == (version{}) || *v == (version{0, 0, 1}) {
		return nil, 0, errors.New("version qualifier does not resolve development firmware")
	}
	return v, remaining, nil
}
