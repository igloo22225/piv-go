package piv

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// reply is a canned card answer: a raw response APDU or a transport error.
type reply struct {
	b   []byte
	err error
}

// ok returns a reply with the hex encoded response APDU.
func ok(s string) reply {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return reply{b: b}
}

// fakeConn is an in-memory Conn answering commands from a queue of replies and
// recording every call made against it.
type fakeConn struct {
	replies                    []reply
	calls                      []string
	cmds                       []string // hex encoded
	beginErr, endErr, closeErr error
}

func (c *fakeConn) record(call string, err error) error {
	c.calls = append(c.calls, call)
	return err
}

func (c *fakeConn) Begin() error { return c.record("begin", c.beginErr) }
func (c *fakeConn) End() error   { return c.record("end", c.endErr) }
func (c *fakeConn) Close() error { return c.record("close", c.closeErr) }

func (c *fakeConn) Transmit(cmd []byte) ([]byte, error) {
	c.calls = append(c.calls, "transmit")
	c.cmds = append(c.cmds, hex.EncodeToString(cmd))
	if len(c.replies) == 0 {
		return nil, errors.New("fake card: unexpected command")
	}
	r := c.replies[0]
	c.replies = c.replies[1:]
	return r.b, r.err
}

// fakeBackend is a Backend serving a single fakeConn.
type fakeBackend struct{ conn *fakeConn }

func (fakeBackend) Readers() ([]string, error)     { return nil, nil }
func (b fakeBackend) Connect(string) (Conn, error) { return b.conn, nil }

var errFake = errors.New("fake transport failure")

// openFake opens a YubiKey reporting the hex encoded firmware version.
func openFake(t *testing.T, version string) (*YubiKey, *fakeConn) {
	t.Helper()
	conn := &fakeConn{replies: []reply{ok("9000"), ok(version + "9000")}}
	yk, err := (&Client{Backend: fakeBackend{conn}}).Open("fake")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return yk, conn
}

func checkLog(t *testing.T, log []string, want string) {
	t.Helper()
	if got := strings.Join(log, ","); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestClientOpenClose(t *testing.T) {
	yk, conn := openFake(t, "050401")
	checkLog(t, conn.calls, "begin,transmit,transmit")
	checkLog(t, conn.cmds, "00a4040005a000000308,00fd000000") // SELECT PIV, GET VERSION
	if got, want := yk.Version(), (Version{Major: 5, Minor: 4, Patch: 1}); got != want {
		t.Errorf("Version() = %+v, want %+v", got, want)
	}

	errEnd, errClose := errors.New("end failed"), errors.New("close failed")
	for _, tc := range []struct{ endErr, closeErr, want error }{
		{nil, nil, nil},
		{errEnd, nil, errEnd},
		{errEnd, errClose, errClose},
	} {
		yk, conn := openFake(t, "050401")
		conn.calls, conn.endErr, conn.closeErr = nil, tc.endErr, tc.closeErr
		if err := yk.Close(); !errors.Is(err, tc.want) {
			t.Errorf("Close() = %v, want %v", err, tc.want)
		}
		checkLog(t, conn.calls, "end,close")
	}

	for _, tc := range []struct {
		name, calls string
		conn        *fakeConn
	}{
		{"Begin", "begin,close", &fakeConn{beginErr: errFake}},
		{"Select", "begin,transmit,end,close", &fakeConn{replies: []reply{{err: errFake}}}},
		{"GetVersion", "begin,transmit,transmit,end,close", &fakeConn{replies: []reply{ok("9000"), {err: errFake}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yk, err := (&Client{Backend: fakeBackend{tc.conn}}).Open("fake")
			if yk != nil || !errors.Is(err, errFake) {
				t.Errorf("Open() = %v, %v; want nil, %v", yk, err, errFake)
			}
			checkLog(t, tc.conn.calls, tc.calls)
		})
	}
}

func TestTransmitResponseParsing(t *testing.T) {
	t.Run("GetResponse", func(t *testing.T) {
		conn := &fakeConn{replies: []reply{ok("0102" + "6104"), ok("03040506" + "6102"), ok("0708" + "9000")}}
		got, err := (&scTx{conn: conn}).Transmit(apdu{instruction: insGetData})
		if err != nil || hex.EncodeToString(got) != "0102030405060708" {
			t.Fatalf("Transmit() = %x, %v; want 0102030405060708", got, err)
		}
		checkLog(t, conn.cmds[1:], "00c0000000,00c0000000") // GET RESPONSE
	})

	t.Run("ShortResponse", func(t *testing.T) {
		_, err := (&scTx{conn: &fakeConn{replies: []reply{ok("90")}}}).Transmit(apdu{})
		var ae *apduErr
		if err == nil || errors.As(err, &ae) {
			t.Errorf("Transmit() error = %v, want non-APDU error", err)
		}
	})

	t.Run("StatusWord", func(t *testing.T) {
		_, err := (&scTx{conn: &fakeConn{replies: []reply{ok("6a82")}}}).Transmit(apdu{})
		var ae *apduErr
		if !errors.As(err, &ae) || ae.Status() != 0x6a82 {
			t.Errorf("Transmit() error = %v, want APDU status 6a82", err)
		}
	})
}

// fakePCSCErr is a transport error carrying a PC/SC return code.
type fakePCSCErr struct{}

func (*fakePCSCErr) Error() string    { return "fake pcsc failure" }
func (*fakePCSCErr) PCSCCode() uint32 { return 0x80100069 } // SCARD_W_REMOVED_CARD

func TestTransportErrorUnwrapping(t *testing.T) {
	wantErr := &fakePCSCErr{}
	privateKey := func(yk *YubiKey) error {
		// A PIN without a PIN policy makes PrivateKey query the slot's policy.
		_, err := yk.PrivateKey(SlotAuthentication, nil, KeyAuth{PIN: DefaultPIN})
		return err
	}
	for _, tc := range []struct {
		name, version string
		run           func(yk *YubiKey) error
	}{
		{"StoreCertificate", "050401", func(yk *YubiKey) error {
			return ykStoreCertificate(yk.tx, SlotAuthentication, &x509.Certificate{Raw: []byte{0x30, 0x00}})
		}},
		{"PrivateKey/KeyInfo", "050401", privateKey},
		{"PrivateKey/Attest", "040307", privateKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yk, conn := openFake(t, tc.version)
			conn.replies = []reply{{err: wantErr}}
			var coder interface{ PCSCCode() uint32 }
			if err := tc.run(yk); !errors.Is(err, wantErr) || !errors.As(err, &coder) {
				t.Errorf("error %v does not wrap %v and its PC/SC code", err, wantErr)
			}
		})
	}
}

func TestPCSCTransmitTooLarge(t *testing.T) {
	// The size check runs before the native handle is used, so a zero
	// pcscConn never reaches PC/SC.
	if _, err := (&pcscConn{}).Transmit(make([]byte, maxPCSCCommandSize+1)); err == nil {
		t.Fatal("Transmit of oversized command succeeded")
	}
}
