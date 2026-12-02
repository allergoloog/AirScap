package ssnr

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
)

// DataPort is the scanner's TCP scan channel (SCSI tunnel, persistent connection).
const DataPort = 53218

// CheckCondition is the SCSI status that asks for REQUEST SENSE.
const CheckCondition = 2

// Sense is parsed REQUEST SENSE data.
type Sense struct {
	Key, ASC, ASCQ byte
	EOM, ILI       bool
	Info           uint32 // for short reads: residual length
}

func parseSense(d []byte) Sense {
	if len(d) < 14 {
		return Sense{}
	}
	return Sense{
		Key: d[2] & 0x0f, ASC: d[12], ASCQ: d[13],
		EOM: d[2]&0x40 != 0, ILI: d[2]&0x20 != 0,
		Info: binary.BigEndian.Uint32(d[3:]),
	}
}

// NoPaper reports sense 3/80/03 (feeder empty).
func (s Sense) NoPaper() bool { return s.Key == 3 && s.ASC == 0x80 && s.ASCQ == 0x03 }

// mediumErrors maps sense 3/80/xx. Confirmed by ScanSnack: 01, 03, 33.
// The others follow the SANE fujitsu backend and are unverified.
var mediumErrors = map[byte]string{
	0x01: "paper jam", 0x02: "cover open", 0x03: "no paper", 0x04: "unusual paper",
	0x07: "double feed", 0x08: "ADF setup error", 0x09: "carrier sheet",
	0x20: "stop button pressed", 0x22: "scanning halted", 0x30: "not enough paper",
	0x31: "scanning disabled", 0x32: "scanning paused", 0x33: "Wi-Fi control error",
}

// MediumError returns a text for sense 3/80/xx, or "".
func (s Sense) MediumError() string {
	if s.Key != 3 || s.ASC != 0x80 {
		return ""
	}
	if t, ok := mediumErrors[s.ASCQ]; ok {
		return t
	}
	return fmt.Sprintf("medium error 0x%02x", s.ASCQ)
}

func (s Sense) String() string {
	return fmt.Sprintf("sense key=0x%x asc=0x%02x ascq=0x%02x eom=%v", s.Key, s.ASC, s.ASCQ, s.EOM)
}

// ScsiError is a failed SCSI command.
type ScsiError struct {
	Op     byte
	Status uint32
	Sense  *Sense
}

func (e *ScsiError) Error() string {
	if e.Sense != nil {
		if m := e.Sense.MediumError(); m != "" {
			return fmt.Sprintf("command 0x%02x failed: %s (%s)", e.Op, m, e.Sense)
		}
		return fmt.Sprintf("command 0x%02x failed: %s", e.Op, e.Sense)
	}
	return fmt.Sprintf("command 0x%02x status %d", e.Op, e.Status)
}

// Response is the result of a SCSI command.
type Response struct {
	Status uint32
	Data   []byte
}

// Channel is a connection to the scan channel. Commands are serialised; a
// background poller can send C2 every 250 ms like ScanSnap Home.
type Channel struct {
	conn    net.Conn
	mac     [6]byte
	hostIP  [4]byte
	timeout time.Duration

	mu sync.Mutex // one command at a time

	pollMu   sync.Mutex
	pollStop chan struct{}
	pollDone chan struct{}
	lastC2   []byte
}

// OpenChannel connects to the scan channel and reads the greeting.
func OpenChannel(ip string, port int, mac [6]byte) (*Channel, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("scan channel connect: %w", err)
	}
	c := &Channel{conn: conn, mac: mac, timeout: 60 * time.Second}
	if a, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		copy(c.hostIP[:], a.IP.To4())
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	g, err := readFrame(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("scan channel greeting: %w", err)
	}
	if len(g) != serverHeaderLen {
		conn.Close()
		return nil, fmt.Errorf("%w: unexpected greeting of %d bytes", ErrProtocol, len(g))
	}
	return c, nil
}

// scsiBody builds the tunnel body: u32 CDB length | u32 expected in-length |
// u32 out-length (required, or E9/D4 fail with 5/26/00) | 4 B 0 | CDB padded
// to 16 bytes | out data.
func scsiBody(cdb, out []byte, inLen int) []byte {
	b := make([]byte, 32+len(out))
	binary.BigEndian.PutUint32(b[0:], uint32(len(cdb)))
	binary.BigEndian.PutUint32(b[4:], uint32(inLen))
	binary.BigEndian.PutUint32(b[8:], uint32(len(out)))
	copy(b[16:32], cdb)
	copy(b[32:], out)
	return b
}

// Command sends one SCSI command. Status 2 (CHECK CONDITION) is not an error here.
func (c *Channel) Command(cdb, out []byte, inLen int) (Response, error) {
	if l := len(cdb); l != 6 && l != 10 && l != 12 {
		return Response{}, fmt.Errorf("CDB must be 6, 10 or 12 bytes, got %d", l)
	}
	f := clientFrame(1, c.mac, scsiBody(cdb, out, inLen), c.hostIP)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	quiet := cdb[0] == 0xc2 // status polling
	if !quiet {
		trace(fmt.Sprintf("-> scsi %x", cdb), f)
	}
	if _, err := c.conn.Write(f); err != nil {
		return Response{}, err
	}
	r, err := readFrameQuiet(c.conn, quiet)
	if err != nil {
		return Response{}, err
	}
	resp := Response{Status: u32(r, 12)}
	if len(r) > 40 {
		resp.Data = r[40:]
	}
	return resp, nil
}

// RequestSense reads sense data (18 bytes).
func (c *Channel) RequestSense() (Sense, error) {
	r, err := c.Command([]byte{0x03, 0, 0, 0, 0x12, 0}, nil, 0x12)
	if err != nil {
		return Sense{}, err
	}
	return parseSense(r.Data), nil
}

// Checked sends a command and turns a non-zero status into *ScsiError.
func (c *Channel) Checked(cdb, out []byte, inLen int) (Response, error) {
	r, err := c.Command(cdb, out, inLen)
	if err != nil {
		return r, err
	}
	if r.Status == CheckCondition {
		s, err := c.RequestSense()
		if err != nil {
			return r, err
		}
		return r, &ScsiError{Op: cdb[0], Status: r.Status, Sense: &s}
	}
	if r.Status != 0 {
		return r, &ScsiError{Op: cdb[0], Status: r.Status}
	}
	return r, nil
}

// Fixed CDBs, byte for byte as ScanSnap Home sends them (see TestCDBs).
var (
	cdbInquiry        = []byte{0x12, 0, 0, 0, 0x60, 0}
	cdbInquiryVPDf0   = []byte{0x12, 0x01, 0xf0, 0, 0x90, 0}
	cdbE7             = []byte{0xe7, 0, 0x01, 0, 0, 0, 0, 0x0c, 0, 0}
	cdbHardwareStatus = []byte{0xc2, 0, 0, 0, 0, 0, 0, 0, 0x30, 0}
)

// HardwareStatus sends C2 (0x30 bytes). Data offset 3 bit 7: feeder empty;
// offset 16: state; offsets 32–39: host ID of the user selected on the panel.
func (c *Channel) HardwareStatus() ([]byte, error) {
	r, err := c.Checked(cdbHardwareStatus, nil, 0x30)
	if err != nil {
		return nil, err
	}
	c.pollMu.Lock()
	c.lastC2 = r.Data
	c.pollMu.Unlock()
	return r.Data, nil
}

// LastStatus returns the last C2 data, or nil.
func (c *Channel) LastStatus() []byte {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	return c.lastC2
}

// OpenSession sends ScanSnap Home's first commands on a new connection:
// INQUIRY, INQUIRY VPD f0, E7, C2. Contents are not evaluated.
func (c *Channel) OpenSession() error {
	if _, err := c.Checked(cdbInquiry, nil, 0x60); err != nil {
		return fmt.Errorf("inquiry: %w", err)
	}
	if _, err := c.Checked(cdbInquiryVPDf0, nil, 0x90); err != nil {
		return fmt.Errorf("inquiry vpd f0: %w", err)
	}
	if _, err := c.Checked(cdbE7, nil, 0x0c); err != nil {
		return fmt.Errorf("e7: %w", err)
	}
	if _, err := c.HardwareStatus(); err != nil {
		return fmt.Errorf("c2: %w", err)
	}
	return nil
}

// StartPolling sends C2 every interval in the background until StopPolling
// or the first error.
func (c *Channel) StartPolling(interval time.Duration) {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	if c.pollStop != nil {
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	c.pollStop, c.pollDone = stop, done
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if _, err := c.HardwareStatus(); err != nil {
					trace("c2 polling stopped", []byte(err.Error()))
					return
				}
			}
		}
	}()
}

// Polling reports whether the poller is still running (the scanner answered last time).
func (c *Channel) Polling() bool {
	c.pollMu.Lock()
	done := c.pollDone
	c.pollMu.Unlock()
	if done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// StopPolling stops the poller. It returns false if the poller hangs in a request.
func (c *Channel) StopPolling(timeout time.Duration) bool {
	c.pollMu.Lock()
	stop, done := c.pollStop, c.pollDone
	c.pollStop, c.pollDone = nil, nil
	c.pollMu.Unlock()
	if stop == nil {
		return true
	}
	close(stop)
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// Close closes the connection (this also wakes a hanging poller).
func (c *Channel) Close() {
	c.conn.Close()
	c.StopPolling(3 * time.Second)
}
