package piv

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

type versionTestTx struct {
	t          *testing.T
	pivVersion []byte
	pages      [][]byte
	management bool
	reads      int
	selectErr  error
	readErr    error
	restoreErr error
}

func (tx *versionTestTx) Transmit(cmd apdu) ([]byte, error) {
	tx.t.Helper()
	switch cmd.instruction {
	case insGetVersion:
		if tx.management {
			tx.t.Fatal("PIV GET VERSION sent to management applet")
		}
		return tx.pivVersion, nil
	case insSelectApplication:
		switch {
		case bytes.Equal(cmd.data, aidManagement[:]):
			if tx.selectErr != nil {
				return nil, tx.selectErr
			}
			tx.management = true
		case bytes.Equal(cmd.data, aidPIV[:]):
			if tx.restoreErr != nil {
				return nil, tx.restoreErr
			}
			tx.management = false
		default:
			tx.t.Fatalf("unexpected applet: %x", cmd.data)
		}
		return nil, nil
	case 0x1d:
		if !tx.management || int(cmd.param1) != tx.reads || cmd.param2 != 0 || len(cmd.data) != 0 {
			tx.t.Fatal("invalid READ CONFIG command or applet")
		}
		tx.reads++
		if tx.readErr != nil {
			return nil, tx.readErr
		}
		if int(cmd.param1) >= len(tx.pages) {
			tx.t.Fatal("read past available config pages")
		}
		return tx.pages[cmd.param1], nil
	default:
		tx.t.Fatalf("unexpected instruction %02x during version discovery", cmd.instruction)
		return nil, nil
	}
}

func versionConfigPage(fields ...byte) []byte {
	return append([]byte{byte(len(fields))}, fields...)
}

func TestDevelopmentFirmwareVersion(t *testing.T) {
	beta := versionConfigPage(
		0x05, 3, 0, 0, 1, // Unqualified placeholder must not override the qualifier.
		0x19, 11, 1, 3, 6, 0, 0, 2, 1, 1, 3, 1, 0,
	)
	for _, tc := range []struct {
		name  string
		raw   []byte
		pages [][]byte
		want  version
	}{
		{"beta", []byte{0, 0, 1}, [][]byte{beta}, version{6, 0, 0}},
		{"later page", []byte{0, 0, 1}, [][]byte{versionConfigPage(0x10, 1, 1), beta}, version{6, 0, 0}},
		{"remaining page count", []byte{0, 0, 1}, [][]byte{versionConfigPage(0x10, 1, 2), versionConfigPage(), beta}, version{6, 0, 0}},
		{"older development firmware", []byte{0, 0, 1}, [][]byte{versionConfigPage(0x19, 5, 1, 3, 5, 7, 0)}, version{5, 7, 0}},
		{"production", []byte{6, 0, 0}, nil, version{6, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &versionTestTx{t: t, pivVersion: tc.raw, pages: tc.pages}
			v, err := ykVersion(tx)
			if err != nil {
				t.Fatal(err)
			}
			if *v != tc.want || tx.management || tx.reads != len(tc.pages) {
				t.Fatalf("version=%+v, management selected=%v, config reads=%d", *v, tx.management, tx.reads)
			}
			// The public version must expose the resolved value to the caller.
			device := &YubiKey{version: v}
			if got := device.Version(); got != (Version{int(tc.want.major), int(tc.want.minor), int(tc.want.patch)}) {
				t.Fatalf("public firmware version: %+v", got)
			}
		})
	}
}

func TestDevelopmentFirmwareVersionErrors(t *testing.T) {
	for _, response := range [][]byte{
		nil,
		{1},                                 // Truncated payload.
		{0, 0},                              // Extra data after the declared payload.
		versionConfigPage(0x19, 5, 1, 3, 6), // Truncated qualifier.
		versionConfigPage(0x19, 0),          // Empty qualifier.
		versionConfigPage(0x19, 3, 1, 1, 6), // Short version.
		versionConfigPage(0x19, 5, 1, 3, 0, 0, 0),
		versionConfigPage(0x19, 5, 1, 3, 0, 0, 1),
		versionConfigPage(0x19, 10, 1, 3, 6, 0, 0, 1, 3, 5, 7, 0),
		versionConfigPage(0x19, 5, 1, 3, 6, 0, 0, 0x19, 5, 1, 3, 5, 7, 0),
		versionConfigPage(0x05, 3, 6, 0, 0), // No qualified version; don't assume PQC.
		versionConfigPage(0x10, 0),          // Malformed continuation.
	} {
		t.Run(fmt.Sprintf("%x", response), func(t *testing.T) {
			tx := &versionTestTx{t: t, pivVersion: []byte{0, 0, 1}, pages: [][]byte{response}}
			if v, err := ykVersion(tx); err == nil || v != nil {
				t.Fatalf("accepted invalid development metadata: version=%v, error=%v", v, err)
			}
			if tx.management {
				t.Fatal("failed metadata read left management selected")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		count  byte
		second []byte
	}{
		{"count exhausted", 1, versionConfigPage()},
		{"explicit stop", 2, versionConfigPage(0x10, 1, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &versionTestTx{t: t, pivVersion: []byte{0, 0, 1}, pages: [][]byte{
				versionConfigPage(0x10, 1, tc.count), tc.second,
				versionConfigPage(0x19, 5, 1, 3, 6, 0, 0),
			}}
			if v, err := ykVersion(tx); err == nil || v != nil || tx.reads != 2 || tx.management {
				t.Fatalf("read beyond page count: version=%v, error=%v, reads=%d, management=%v", v, err, tx.reads, tx.management)
			}
		})
	}
	failure := errors.New("card transport failed")
	for _, tc := range []struct {
		name string
		tx   versionTestTx
	}{
		{"management selection", versionTestTx{selectErr: failure}},
		{"config read", versionTestTx{readErr: failure}},
		{"PIV restoration", versionTestTx{restoreErr: failure, pages: [][]byte{versionConfigPage(0x19, 5, 1, 3, 6, 0, 0)}}},
		{"read and restore", versionTestTx{readErr: failure, restoreErr: errors.New("restore failed")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := tc.tx
			tx.t, tx.pivVersion = t, []byte{0, 0, 1}
			v, err := ykVersion(&tx)
			if v != nil || !errors.Is(err, failure) {
				t.Fatalf("version=%v, error=%v", v, err)
			}
			if tx.restoreErr != nil && !errors.Is(err, tx.restoreErr) {
				t.Fatal("lost PIV restoration failure")
			}
			if tx.restoreErr == nil && tx.management {
				t.Fatal("failed discovery left management selected")
			}
		})
	}
}
