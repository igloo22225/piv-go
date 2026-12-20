package piv

import "fmt"

// Backend is a smart card transport. It enumerates readers and opens
// connections to the cards inserted in them.
//
// The default implementation, returned by [PCSC], uses the platform's PC/SC
// stack. Alternative implementations may be supplied through [Client].
type Backend interface {
	// Readers lists the names of the available smart card readers.
	Readers() ([]string, error)

	// Connect opens an exclusive connection to the card in the named reader.
	Connect(reader string) (Conn, error)
}

// Conn is an open connection to a smart card.
type Conn interface {
	// Begin starts a transaction, blocking other applications from accessing
	// the card until End is called.
	Begin() error

	// End ends the transaction started by Begin.
	End() error

	// Transmit sends a command APDU to the card and returns the raw response
	// APDU, including the trailing 2-byte status word.
	Transmit(cmd []byte) ([]byte, error)

	// Close disconnects from the card, leaving it powered and unmodified.
	Close() error
}

// PCSC returns a [Backend] that uses the platform's PC/SC stack.
func PCSC() Backend {
	return pcsc{}
}

type pcsc struct{}

func (pcsc) Readers() ([]string, error) {
	ctx, err := newSCContext()
	if err != nil {
		return nil, fmt.Errorf("connecting to pcsc: %w", err)
	}
	defer ctx.Close()
	return ctx.ListReaders()
}

func (pcsc) Connect(reader string) (Conn, error) {
	ctx, err := newSCContext()
	if err != nil {
		return nil, fmt.Errorf("connecting to smart card daemon: %w", err)
	}
	h, err := ctx.Connect(reader)
	if err != nil {
		ctx.Close()
		return nil, fmt.Errorf("connecting to smart card: %w", err)
	}
	return &pcscConn{ctx: ctx, h: h}, nil
}

type pcscConn struct {
	ctx *scContext
	h   *scHandle
}

func (c *pcscConn) Begin() error {
	return c.h.Begin()
}

func (c *pcscConn) End() error {
	return c.h.End()
}

// maxPCSCCommandSize is the largest command APDU the PC/SC stack accepts,
// matching MAX_BUFFER_SIZE_EXTENDED: a 4 byte header, 3 byte Lc, up to 65536
// bytes of data, 3 byte Le and 2 bytes of slack.
const maxPCSCCommandSize = 4 + 3 + (1 << 16) + 3 + 2

func (c *pcscConn) Transmit(cmd []byte) ([]byte, error) {
	// Reject oversized commands before the length is narrowed to a 32-bit
	// DWORD for the native call.
	if len(cmd) > maxPCSCCommandSize {
		return nil, fmt.Errorf("command too large: %d bytes (max %d)", len(cmd), maxPCSCCommandSize)
	}
	return c.h.Transmit(cmd)
}

func (c *pcscConn) Close() error {
	err1 := c.h.Close()
	err2 := c.ctx.Close()
	if err1 == nil {
		return err2
	}
	return err1
}
