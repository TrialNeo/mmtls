package mmtls

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"
)

// Options controls one long-link session.
type Options struct {
	// Timeout bounds the handshake and each later Send/Read operation.
	// Zero selects 30 seconds; values above 120 seconds are rejected.
	Timeout time.Duration
	// ReceiveBudget bounds bytes received while handshaking and the largest
	// accepted long-link payload. Zero selects MaxMessageBytes.
	ReceiveBudget int
}

func (o Options) normalized() (Options, error) {
	if o.Timeout == 0 {
		o.Timeout = defaultTimeout
	}
	if o.Timeout <= 0 || o.Timeout > maxTimeout {
		return o, errors.New("mmtls: invalid timeout")
	}
	if o.ReceiveBudget == 0 {
		o.ReceiveBudget = defaultReceiveBudget
	}
	if o.ReceiveBudget < 1024 || o.ReceiveBudget > MaxMessageBytes {
		return o, errors.New("mmtls: invalid receive budget")
	}
	return o, nil
}

// Session is an authenticated MMTLS long-link connection. Send and Read may
// run concurrently; each direction is separately serialized.
type Session struct {
	conn    net.Conn
	mmtls   *MMTLS
	options Options

	recordPending []byte
	decoder       *longlinkDecoder
	readMu        sync.Mutex
	writeMu       sync.Mutex
}

// Dial connects to host:80, performs the complete pinned MMTLS handshake,
// sends Finished and NOOP, verifies the server NOOP reply, and returns the
// established session. The host must be a validated .wechat.com or
// .weixin.qq.com name; there is no insecure skip-verify option.
func Dial(ctx context.Context, host string, opts *Options) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var options Options
	if opts != nil {
		options = *opts
	}
	options, err := options.normalized()
	if err != nil {
		return nil, err
	}
	if err := ValidateHost(host); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: options.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, "80"))
	if err != nil {
		return nil, fmt.Errorf("mmtls: dial %s: %w", host, err)
	}
	handshake := NewMMTLS()
	session, err := negotiate(ctx, conn, handshake, options)
	if err != nil {
		_ = conn.Close()
		handshake.wipe()
		return nil, err
	}
	return session, nil
}

func negotiate(ctx context.Context, conn net.Conn, m *MMTLS, options Options) (*Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline, err := operationDeadline(ctx, options.Timeout)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("mmtls: handshake deadline: %w", err)
	}
	finishCancel := armCancellation(ctx, func(at time.Time) { _ = conn.SetDeadline(at) })
	defer finishCancel()

	hello, err := m.ClientHello()
	if err != nil {
		return nil, err
	}
	if err := writeFull(conn, hello); err != nil {
		return nil, handshakeError(ctx, err)
	}
	received := 0
	for i := 0; i < 4; i++ {
		rec, err := readRecord(conn, &received, options.ReceiveBudget)
		if err != nil {
			return nil, handshakeError(ctx, err)
		}
		if err := m.consumeServerHandshakeRecord(rec); err != nil {
			return nil, err
		}
	}
	finish, err := m.ClientFinish()
	if err != nil {
		return nil, err
	}
	noop, err := m.ClientNoop()
	if err != nil {
		return nil, err
	}
	if err := writeFull(conn, finish); err != nil {
		return nil, handshakeError(ctx, err)
	}
	if err := writeFull(conn, noop); err != nil {
		return nil, handshakeError(ctx, err)
	}
	reply, err := readRecord(conn, &received, options.ReceiveBudget)
	if err != nil {
		return nil, handshakeError(ctx, err)
	}
	if err := m.verifyNoopReply(reply); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("mmtls: clear handshake deadline: %w", err)
	}
	return &Session{
		conn:    conn,
		mmtls:   m,
		options: options,
		decoder: newLonglinkDecoder(options.ReceiveBudget),
	}, nil
}

func handshakeError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if isTimeoutError(err) {
		return fmt.Errorf("mmtls: handshake timeout: %w", context.DeadlineExceeded)
	}
	return fmt.Errorf("mmtls: handshake: %w", err)
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func operationDeadline(ctx context.Context, timeout time.Duration) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return deadline, nil
}

// armCancellation makes ctx cancellation interrupt a blocked net.Conn call by
// moving its deadline to now. The returned function waits for the callback if
// it has already started, so no deadline write races with the caller's next step.
func armCancellation(ctx context.Context, setDeadline func(time.Time)) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		setDeadline(time.Now())
		close(done)
	})
	return func() {
		if !stop() {
			<-done
		}
	}
}

func (s *Session) ioError(ctx context.Context, op string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if isTimeoutError(err) {
		return fmt.Errorf("mmtls: %s: %w", op, context.DeadlineExceeded)
	}
	return fmt.Errorf("mmtls: %s: %w", op, err)
}

func (s *Session) writeLocked(ctx context.Context, wire []byte) error {
	deadline, err := operationDeadline(ctx, s.options.Timeout)
	if err != nil {
		return err
	}
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("mmtls: write deadline: %w", err)
	}
	stop := armCancellation(ctx, func(at time.Time) { _ = s.conn.SetWriteDeadline(at) })
	err = writeFull(s.conn, wire)
	stop()
	if err != nil {
		return s.ioError(ctx, "write", err)
	}
	return nil
}

// SendApplication seals and sends one long-link frame in one application
// record. The server sequence is the caller's application-level value; the
// MMTLS record sequence is maintained by the session.
func (s *Session) SendApplication(ctx context.Context, command, sequence uint32, payload []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	wire, err := s.mmtls.sealApplication(command, sequence, payload)
	if err != nil {
		return err
	}
	return s.writeLocked(ctx, wire)
}

// SendFragmentedApplication seals one long-link frame across consecutive
// application records. It is intended for sticker-size payloads: payloads up
// to 144 KiB are accepted, and the record counter range is reserved atomically.
func (s *Session) SendFragmentedApplication(ctx context.Context, command, sequence uint32, payload []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	wire, err := s.mmtls.sealFragmentedApplication(command, sequence, payload)
	if err != nil {
		return err
	}
	return s.writeLocked(ctx, wire)
}

// ReadApplication waits for the next decrypted long-link frame. Partial
// encrypted records and partial application frames survive a timeout or
// cancellation; the caller may retry the read on the same session.
// The timeout is Options.Timeout or the context deadline if earlier.
func (s *Session) ReadApplication(ctx context.Context) (*Longlink, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.readMu.Lock()
	defer s.readMu.Unlock()
	deadline, err := operationDeadline(ctx, s.options.Timeout)
	if err != nil {
		return nil, err
	}
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return nil, fmt.Errorf("mmtls: read deadline: %w", err)
	}
	stop := armCancellation(ctx, func(at time.Time) { _ = s.conn.SetReadDeadline(at) })
	defer stop()

	buf := make([]byte, 65540)
	for {
		packet, err := s.decoder.nextPacket()
		if err != nil {
			return nil, fmt.Errorf("mmtls: longlink: %w", err)
		}
		if packet != nil {
			return packet, nil
		}
		progressed, err := s.consumePendingRecords()
		if err != nil {
			return nil, err
		}
		if progressed {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, readErr := s.conn.Read(buf)
		if n > 0 {
			if err := s.pushPendingBytes(buf[:n]); err != nil {
				return nil, err
			}
		}
		if readErr != nil {
			if n > 0 {
				// Consume the already-received bytes first; the error will be
				// reported by the next Read if no complete packet was formed.
				continue
			}
			return nil, s.ioError(ctx, "read application", readErr)
		}
		if n == 0 {
			return nil, fmt.Errorf("mmtls: read application: %w", io.ErrNoProgress)
		}
	}
}

func (s *Session) pushPendingBytes(chunk []byte) error {
	if len(chunk) > maxPendingRecordBytes-len(s.recordPending) {
		return errors.New("mmtls: pending record limit")
	}
	s.recordPending = append(s.recordPending, chunk...)
	return nil
}

// consumePendingRecords decrypts every complete application record currently
// buffered. It reports whether at least one record was consumed.
func (s *Session) consumePendingRecords() (bool, error) {
	progressed := false
	for len(s.recordPending) >= 5 {
		header := s.recordPending[:5]
		if header[0] < magicAlert || header[0] > magicSystem || binary.BigEndian.Uint16(header[1:3]) != MMTLSVer {
			return progressed, errors.New("mmtls: unexpected persistent MMTLS header")
		}
		if header[0] != magicRecord {
			return progressed, fmt.Errorf("mmtls: unexpected persistent MMTLS record type 0x%02x", header[0])
		}
		n := int(binary.BigEndian.Uint16(header[3:5]))
		if len(s.recordPending) < 5+n {
			break
		}
		if s.mmtls.appKey == nil {
			return progressed, errors.New("mmtls: application keys are not established")
		}
		var rec record
		rec.typ = header[0]
		copy(rec.header[:], header)
		rec.body = s.recordPending[5 : 5+n]
		plain, err := openRecord(rec, s.mmtls.appKey.serverKey, s.mmtls.appKey.serverNonce, s.mmtls.serverSeq)
		if err != nil {
			return progressed, fmt.Errorf("mmtls: application record authentication failed: %w", err)
		}
		if s.mmtls.serverSeq == math.MaxUint64 {
			return progressed, errors.New("mmtls: server sequence exhausted")
		}
		s.mmtls.serverSeq++
		remaining := copy(s.recordPending, s.recordPending[5+n:])
		s.recordPending = s.recordPending[:remaining]
		if err := s.decoder.feed(plain); err != nil {
			return progressed, fmt.Errorf("mmtls: longlink: %w", err)
		}
		progressed = true
	}
	return progressed, nil
}

// ShortSession returns a copy of the resumption material issued for this
// connection. It remains usable after the long-link session is closed.
func (s *Session) ShortSession() (ShortSession, error) {
	return s.mmtls.ShortSession()
}

// CertificateRegion returns the certificate region selected during the handshake.
func (s *Session) CertificateRegion() uint32 {
	return s.mmtls.CertificateRegion()
}

// CertificateVersion returns the certificate pin version selected during the handshake.
func (s *Session) CertificateVersion() uint32 {
	return s.mmtls.CertificateVersion()
}

// Close closes the underlying connection and wipes owned key material. It is
// not safe to call concurrently with an in-flight Send or Read.
func (s *Session) Close() error {
	err := s.conn.Close()
	s.mmtls.wipe()
	return err
}
