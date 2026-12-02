package ssnr

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func errorsIs(err, target error) bool { return errors.Is(err, target) }

func serverFrame(status uint32, body []byte) []byte {
	f := make([]byte, serverHeaderLen+len(body))
	binary.BigEndian.PutUint32(f, uint32(len(f)))
	copy(f[4:], Magic)
	binary.BigEndian.PutUint32(f[12:], status)
	copy(f[16:], body)
	return f
}

// serverJSON builds a 0x41 reply carrying JSON.
func serverJSON(sub uint16, js []byte) []byte {
	rest := make([]byte, 16+len(js))
	binary.BigEndian.PutUint16(rest, sub)
	binary.LittleEndian.PutUint32(rest[12:], uint32(len(js)))
	copy(rest[16:], js)
	body := make([]byte, 4+len(rest))
	binary.BigEndian.PutUint32(body, uint32(len(rest)))
	copy(body[4:], rest)
	return serverFrame(0, body)
}

// fakeScanner serves the control and scan channels on loopback.
type fakeScanner struct {
	t          *testing.T
	ctl, data  net.Listener
	hostID     [8]byte
	regStatus  uint32
	jpeg       []byte
	mu         sync.Mutex
	commands   []string
	selectedID string
	sheets     int
	usersJSON  string // overrides the default users reply
	setPayload string // last 0x0110 payload
}

func newFake(t *testing.T, hostID [8]byte) *fakeScanner {
	f := &fakeScanner{t: t, hostID: hostID, sheets: 1}
	var err error
	if f.ctl, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	if f.data, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	img := image.NewRGBA(image.Rect(0, 0, 8, 4))
	img.Set(0, 0, color.RGBA{255, 0, 0, 255})
	var b bytes.Buffer
	jpeg.Encode(&b, img, nil)
	f.jpeg = b.Bytes()
	go f.serve(f.ctl, f.handleCtl)
	go f.serve(f.data, f.handleData)
	t.Cleanup(func() { f.ctl.Close(); f.data.Close() })
	return f
}

func (f *fakeScanner) log(s string) {
	f.mu.Lock()
	f.commands = append(f.commands, s)
	f.mu.Unlock()
}

func (f *fakeScanner) serve(l net.Listener, h func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.Write(serverFrame(0, nil))
			h(c)
		}()
	}
}

func readClient(c net.Conn) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := readFull(c, head); err != nil {
		return nil, err
	}
	f := make([]byte, binary.BigEndian.Uint32(head))
	copy(f, head)
	_, err := readFull(c, f[4:])
	return f, err
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (f *fakeScanner) handleCtl(c net.Conn) {
	req, err := readClient(c)
	if err != nil {
		return
	}
	cmd := binary.BigEndian.Uint32(req[8:])
	switch cmd {
	case CmdDeviceName:
		f.log("0x13")
		body := make([]byte, 64)
		copy(body, "iX1500-TEST")
		c.Write(serverFrame(0, body))
	case CmdState:
		f.log("0x30")
		c.Write(serverFrame(0, make([]byte, 4)))
	case CmdUnknown12:
		f.log("0x12")
		c.Write(serverFrame(0, nil))
	case CmdRegister:
		f.log(fmt.Sprintf("0x11:%d", binary.BigEndian.Uint32(req[36:])))
		r := serverFrame(0, []byte{0x01, 0, 0, 0})
		binary.BigEndian.PutUint32(r[8:], f.regStatus)
		r[12] = 0
		c.Write(r)
	case CmdJSON:
		sub := binary.BigEndian.Uint16(req[36:])
		switch sub {
		case SubGetUsers:
			f.log("users")
			js := `{"conn_user":{"select":{"id":"` + hexID(f.hostID) + `","kind":1},"users":[{"host_id":"` + hexID(f.hostID) + `","name":"PC"}]},"profiles":[{"prof_id":"P1","prof_name":"Scan","user_id":"00000000000000000000000000000001"}],"version":3}`
			if f.usersJSON != "" {
				js = f.usersJSON
			}
			c.Write(serverJSON(sub, []byte(js)))
		default:
			if sub == SubAnnounce {
				f.log("announce")
			}
			if sub == SubSetProfiles {
				f.log("set")
				f.mu.Lock()
				f.setPayload = string(req[52:])
				f.mu.Unlock()
			}
			if sub == SubSelectProfile {
				f.log("select")
				f.mu.Lock()
				f.selectedID = string(req[52:])
				f.mu.Unlock()
			}
			body := make([]byte, 20)
			binary.BigEndian.PutUint32(body, 0x10)
			binary.BigEndian.PutUint16(body[4:], sub)
			c.Write(serverFrame(0, body))
		}
	}
}

func hexID(b [8]byte) string { return Identity{HostID: b}.HostIDHex() }

func (f *fakeScanner) handleData(c net.Conn) {
	var sense []byte
	fed := 0
	for {
		req, err := readClient(c)
		if err != nil {
			return
		}
		cdb := req[48:64]
		inLen := int(binary.BigEndian.Uint32(req[36:]))
		status, data := uint32(0), make([]byte, inLen)
		switch cdb[0] {
		case 0x12, 0xe7:
		case 0xc2:
			copy(data[32:], f.hostID[:])
		case 0x03:
			copy(data, sense)
			sense = nil
		case 0xd5, 0xd8, 0xe9, 0xd4, 0xd6:
			f.log(hexByte(cdb[0]))
		case 0xe0:
			f.log("e0")
			if fed >= f.sheets {
				status, sense = CheckCondition, noPaperSense()
			}
			fed++
		case 0x28:
			if cdb[2] == 0x80 {
				data = make([]byte, 0x20)
				binary.BigEndian.PutUint32(data, 8)
				break
			}
			data = append([]byte{cdb[10], cdb[11]}, f.jpeg...)
			status, sense = CheckCondition, eomSense()
		}
		c.Write(serverFrame(status, append(make([]byte, 24), data...)))
	}
}

func hexByte(b byte) string {
	return string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&15])
}

func noPaperSense() []byte {
	s := make([]byte, 18)
	s[2], s[12], s[13] = 3, 0x80, 0x03
	return s
}

func eomSense() []byte {
	s := make([]byte, 18)
	s[2] = 0x40
	return s
}

func fakeControl(f *fakeScanner, id Identity) *Control {
	return &Control{
		IP: "127.0.0.1", Port: f.ctl.Addr().(*net.TCPAddr).Port,
		DataPort: f.data.Addr().(*net.TCPAddr).Port, Ident: id, Timeout: 2 * time.Second,
	}
}

func TestSessionAndScanAgainstFake(t *testing.T) {
	id := testIdentity(t)
	f := newFake(t, id.HostID)
	d := &Device{ctl: fakeControl(f, id)}
	if err := d.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !d.Online() {
		t.Fatal("not online after connect")
	}
	var sheets []Sheet
	err := d.Scan(Settings{Color: true, DPI: 300, Duplex: true}, func(s Sheet) error {
		sheets = append(sheets, s)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sheets) != 1 || !bytes.Equal(sheets[0].Front, f.jpeg) || !bytes.Equal(sheets[0].Back, f.jpeg) || sheets[0].Info.Width != 8 {
		t.Fatalf("sheets: %d", len(sheets))
	}
	f.mu.Lock()
	got := f.commands
	sel := f.selectedID
	f.mu.Unlock()
	want := []string{"0x13", "users", "0x13", "users", "announce", "0x11:0", "users", "select", "d5", "d8", "e9", "d4", "e0", "e0", "d6"}
	if len(got) != len(want) {
		t.Fatalf("commands %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("commands %v, want %v", got, want)
		}
	}
	if !bytes.Contains([]byte(sel), []byte(`"prof_id" : "P1"`)) {
		t.Errorf("select payload %q", sel)
	}
	if !d.Online() {
		t.Error("not online after scan (C2 polling not resumed)")
	}
}

func TestNotSelectedIsReported(t *testing.T) {
	id := testIdentity(t)
	f := newFake(t, id.HostID)
	f.regStatus = StatusNotSelected
	d := &Device{ctl: fakeControl(f, id)}
	err := d.Connect(context.Background())
	if !errors.Is(err, ErrNotSelected) {
		t.Fatalf("err = %v", err)
	}
	if d.Online() {
		t.Error("online after rejection")
	}
}

func TestEmptyFeeder(t *testing.T) {
	id := testIdentity(t)
	f := newFake(t, id.HostID)
	f.sheets = 0
	d := &Device{ctl: fakeControl(f, id)}
	if err := d.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Scan(Settings{DPI: 150}, func(Sheet) error { return nil }); !errors.Is(err, ErrNoPaper) {
		t.Fatalf("err = %v", err)
	}
}

func TestRotate180(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 8; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, color.RGBA{255, 255, 255, 255})
		}
	}
	var b bytes.Buffer
	jpeg.Encode(&b, img, &jpeg.Options{Quality: 100})
	out, err := Rotate180JPEG(b.Bytes(), 95)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := jpeg.Decode(bytes.NewReader(out))
	top, _, _, _ := r.At(8, 2).RGBA()
	bottom, _, _, _ := r.At(8, 13).RGBA()
	if top > 0x4000 || bottom < 0xc000 {
		t.Errorf("not rotated: top %x bottom %x", top, bottom)
	}
}

func TestPaperBox(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 640, 760))
	paper := image.Rect(80, 40, 560, 700)
	for y := 0; y < 760; y++ {
		for x := 0; x < 640; x++ {
			v := uint8(238)
			p := image.Pt(x, y)
			if p.In(paper) {
				v = 252
				if x < paper.Min.X+3 || y < paper.Min.Y+3 {
					v = 225 // shadow at the edge
				}
				if y%20 < 3 && x > 150 && x < 450 {
					v = 30 // text lines
				}
			}
			img.Pix[y*img.Stride+x] = v
		}
	}
	box, ok := PaperBox(img)
	if !ok {
		t.Fatal("paper not found")
	}
	if d := box.Min.Sub(paper.Min); abs(d.X) > 12 || abs(d.Y) > 12 || abs(box.Max.X-paper.Max.X) > 12 || abs(box.Max.Y-paper.Max.Y) > 12 {
		t.Errorf("box %v, paper %v", box, paper)
	}
	if box.Min.X < paper.Min.X || box.Min.Y < paper.Min.Y || box.Max.X > paper.Max.X || box.Max.Y > paper.Max.Y {
		t.Errorf("box %v reaches outside the paper %v", box, paper)
	}

	flat := image.NewGray(image.Rect(0, 0, 200, 200))
	for i := range flat.Pix {
		flat.Pix[i] = 240
	}
	if _, ok := PaperBox(flat); ok {
		t.Error("crop found on a flat image")
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func TestProcessPageNoop(t *testing.T) {
	var b bytes.Buffer
	jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, 10, 6)), nil)
	out, w, h, err := ProcessPage(b.Bytes(), PageOptions{})
	if err != nil || !bytes.Equal(out, b.Bytes()) || w != 10 || h != 6 {
		t.Errorf("noop changed the page: %v %dx%d", err, w, h)
	}
}

const otherUsers = `{"conn_user":{"select":{"id":"aaaaaaaaaaaaaaaa","kind":1},"users":[{"host_id":"aaaaaaaaaaaaaaaa","name":"PC","icon_id":3}]},"profiles":[{"prof_id":"P1","prof_name":"Scan to Paperless","user_id":"BBBB","disp_order":4}],"version":3}`

func TestNotAUserWithoutClaim(t *testing.T) {
	id := testIdentity(t)
	f := newFake(t, id.HostID)
	f.usersJSON = otherUsers
	d := &Device{ctl: fakeControl(f, id)}
	if err := d.Connect(context.Background()); !errors.Is(err, ErrNotAUser) {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if strings.HasPrefix(c, "0x11") || c == "set" {
			t.Errorf("sent %s without permission to claim", c)
		}
	}
}

// With no computer selected on the panel the reply has no "select" (seen on
// the real scanner); the claim then points the selection at itself.
func TestClaimWithoutPanelSelection(t *testing.T) {
	id := testIdentity(t)
	f := newFake(t, id.HostID)
	f.usersJSON = `{"conn_user":{"users":[{"host_id":"aaaaaaaaaaaaaaaa","name":"PC"}]},"profiles":[],"version":3}`
	d := &Device{ctl: fakeControl(f, id), AllowClaim: true}
	if err := d.Connect(context.Background()); !errors.Is(err, ErrOtherUserSelected) {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	payload := f.setPayload
	f.mu.Unlock()
	if !strings.Contains(payload, `"id" : "`+id.HostIDHex()+`"`) {
		t.Errorf("selection not pointed at this host: %s", payload)
	}
}

// A scanner with no users (seen live: profiles only) needs no claim: connect
// directly, without pairing mode and without writing.
func TestEmptyUserListConnectsWithoutClaim(t *testing.T) {
	id := testIdentity(t)
	f := newFake(t, id.HostID)
	f.usersJSON = `{"profiles":[{"prof_id":"P1","prof_name":"Scan to Paperless","user_id":"BBBB","disp_order":1}],"version":3}`
	d := &Device{ctl: fakeControl(f, id), AllowClaim: true}
	if err := d.Connect(context.Background()); err != nil {
		t.Fatalf("err = %v", err)
	}
	defer d.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		if c == "0x11:5" || c == "set" {
			t.Errorf("sent %s to a scanner without users", c)
		}
	}
	if got := d.Identity().UserID; got != "BBBB" {
		t.Errorf("user ID %q, want the profiles' owner", got)
	}
}

func TestClaimAddsUser(t *testing.T) {
	id := testIdentity(t)
	id.Name = "AirScap"
	f := newFake(t, id.HostID)
	f.usersJSON = otherUsers
	var backup []byte
	d := &Device{ctl: fakeControl(f, id), AllowClaim: true, Backup: func(b []byte) { backup = b }}
	err := d.Connect(context.Background())
	if !errors.Is(err, ErrOtherUserSelected) {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	got, payload := strings.Join(f.commands, " "), f.setPayload
	f.mu.Unlock()
	if want := "0x13 users 0x11:5 users set announce 0x30 0x12 0x11:0"; got != want {
		t.Errorf("commands %q, want %q", got, want)
	}
	if !strings.Contains(string(backup), "Scan to Paperless") {
		t.Error("no backup of the user list")
	}
	var p struct {
		ConnUser struct {
			Users  []map[string]any `json:"users"`
			Select map[string]any   `json:"select"`
		} `json:"conn_user"`
		Profiles []map[string]any `json:"profiles"`
	}
	if err := json.Unmarshal([]byte(payload), &p); err != nil {
		t.Fatalf("payload: %v\n%s", err, payload)
	}
	if len(p.ConnUser.Users) != 2 || p.ConnUser.Users[0]["name"] != "PC" || p.ConnUser.Users[0]["icon_id"] != 3.0 ||
		p.ConnUser.Users[1]["host_id"] != id.HostIDHex() || p.ConnUser.Users[1]["name"] != "AirScap" {
		t.Errorf("users %v", p.ConnUser.Users)
	}
	if p.ConnUser.Select["id"] != "aaaaaaaaaaaaaaaa" {
		t.Errorf("selection changed: %v", p.ConnUser.Select)
	}
	if len(p.Profiles) != 2 || p.Profiles[0]["prof_id"] != "P1" {
		t.Fatalf("profiles %v", p.Profiles)
	}
	own := p.Profiles[1]
	if own["user_id"] != id.UserID || own["prof_name"] != "AirScap" || own["disp_order"] != 5.0 || own["scan_info"] == nil {
		t.Errorf("own profile %v", own)
	}
	if !strings.Contains(payload, `"conn_user" : {`) {
		t.Errorf("payload not formatted like ScanSnap Home: %.80s", payload)
	}
}

func TestClaimPayloadReplacesInPlace(t *testing.T) {
	id := testIdentity(t)
	cur := `{"conn_user":{"users":[{"host_id":"` + id.HostIDHex() + `","name":"old"},{"host_id":"aaaaaaaaaaaaaaaa","name":"PC"}],"select":{"id":"aaaaaaaaaaaaaaaa","kind":1}},"version":3,"profiles":[{"prof_id":"MINE","user_id":"` + id.UserID + `"}]}`
	p, err := ClaimPayload([]byte(cur), id, "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	s := string(b)
	if strings.Index(s, id.HostIDHex()) > strings.Index(s, "aaaaaaaaaaaaaaaa") || strings.Contains(s, `"old"`) {
		t.Errorf("own user not replaced in place: %s", s)
	}
	if strings.Count(s, `"prof_id":"MINE"`) != 1 {
		t.Errorf("own profile ID not reused: %s", s)
	}
	if _, err := ClaimPayload([]byte(`{"version":3}`), id, ""); err == nil {
		t.Error("reply without conn_user accepted")
	}
}

// Off-white paper, hardly brighter than the background, with an uneven
// tint: the paper map is patchy. Whatever PaperBox decides, it must not cut
// off print (seen live: a quarter of a page kept).
func TestPaperBoxKeepsPrint(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 640, 760))
	paper := image.Rect(20, 10, 620, 760)
	text := image.Rect(60, 60, 580, 720)
	for y := 0; y < 760; y++ {
		for x := 0; x < 640; x++ {
			v := 237 + (x*7+y*13)%3 - 1 // background with a little noise
			p := image.Pt(x, y)
			if p.In(paper) {
				v = 239
				if x > 400 && y > 380 { // one part of the sheet a bit brighter
					v = 248
				}
				if p.In(text) && y%24 < 3 && (x/40)%4 != 3 {
					v = 30 // text lines
				}
			}
			img.Pix[y*img.Stride+x] = uint8(v)
		}
	}
	box, ok := PaperBox(img)
	if ok && !text.In(box) {
		t.Errorf("box %v cuts off print in %v", box, text)
	}
}

// A profile as measured live on a nearly blank side with show-through: the
// paper is split into runs by grey bands, and the last run is short. All of
// it is paper; background stays out, and a narrow dust streak does not
// count.
func TestSpanFracJoinsSplitPaper(t *testing.T) {
	f := make([]float64, 1828)
	set := func(lo, hi int, v float64) {
		for i := lo; i < hi; i++ {
			f[i] = v
		}
	}
	set(33, 800, 0.9)    // paper
	set(800, 860, 0.1)   // show-through band
	set(860, 1600, 0.9)  // paper
	set(1600, 1640, 0.1) // band
	set(1640, 1785, 0.9) // short last run
	lo, hi, ok := spanFrac(f)
	if !ok || lo != 33 || hi != 1785 {
		t.Errorf("span %d-%d %v, want 33-1785", lo, hi, ok)
	}

	g := make([]float64, 1306)
	set2 := func(lo, hi int, v float64) {
		for i := lo; i < hi; i++ {
			g[i] = v
		}
	}
	set2(35, 1272, 0.9)   // paper
	set2(1300, 1304, 0.9) // dust streak in the background
	lo, hi, ok = spanFrac(g)
	if !ok || lo != 35 || hi != 1272 {
		t.Errorf("span %d-%d %v, want 35-1272 (dust ignored)", lo, hi, ok)
	}
}

func TestMirroredBox(t *testing.T) {
	scan := image.Rect(0, 0, 5224, 7312)
	m, ok := mirroredBox(image.Rect(124, 128, 5068, 7144), scan, scan)
	if !ok || m != image.Rect(172, 144, 5084, 7128) {
		t.Errorf("mirrored %v %v", m, ok)
	}
	if _, ok := mirroredBox(image.Rect(124, 128, 5068, 7144), scan, image.Rect(0, 0, 2612, 7312)); ok {
		t.Error("different scan widths accepted")
	}
}

// Front on off-white paper (hardly brighter than the background, print up to
// the edges), back on white paper: the front borrows the back's box.
func TestCropSheetBorrowsBox(t *testing.T) {
	const w, h = 640, 760
	page := func(paper image.Rectangle, v uint8, print bool) *image.Gray {
		img := image.NewGray(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				c := uint8(238)
				if image.Pt(x, y).In(paper) {
					c = v
					if print && y%16 < 3 && x > paper.Min.X+8 && x < paper.Max.X-8 && (x/30)%3 != 2 {
						c = 30
					}
				}
				img.Pix[y*img.Stride+x] = c
			}
		}
		return img
	}
	backPaper := image.Rect(60, 20, 620, 740)
	frontPaper := image.Rect(20, 20, 580, 740) // the same sheet, mirrored
	imgs := []image.Image{page(frontPaper, 240, true), page(backPaper, 252, false)}
	cropSheet(imgs)
	got := imgs[0].Bounds()
	if !got.In(frontPaper) || got.Dx() < frontPaper.Dx()-60 || got.Dy() < frontPaper.Dy()-60 {
		t.Errorf("front cropped to %v, paper %v", got, frontPaper)
	}
}

// A sheet as the iX1500 shows it: background 237, a shadow left and right
// of the paper, a dark line below it and a bright band at its top; the
// paper itself (241) is hardly brighter than the background.
func TestEdgeBox(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testEdgeBox(t, false) })
	// A dark, patterned border just inside the paper's edge (an
	// invitation with a striped frame) and a shadow too faint to find
	// once left the scanner background in the crop.
	t.Run("border", func(t *testing.T) { testEdgeBox(t, true) })
}

func testEdgeBox(t *testing.T, border bool) {
	const w, h = 1306, 1828
	img := image.NewGray(image.Rect(0, 0, w, h))
	paper := image.Rect(140, 120, 1160, 1780)
	shadow := 2
	if border {
		shadow = 0 // and hardly any shadow, as on that scan
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := 237
			switch {
			case image.Pt(x, y).In(paper):
				v = 241
				if y < paper.Min.Y+12 {
					v = 254 // bright band at the top
				}
				if y > paper.Min.Y+20 && y%30 < 3 && x > 200 && x < 1100 && (x/40)%4 != 3 {
					v = 30 // print
				}
				if x > 1050 && x < 1100 && y > 300 && y < 1500 {
					v = 40 // a black bar near the right edge
				}
				in := min(x-paper.Min.X, paper.Max.X-1-x, y-paper.Min.Y, paper.Max.Y-1-y)
				if border && in >= 8 && in < 40 {
					v = 150 + 60*((x+y)/16%2) // striped frame
				}
			case x >= paper.Min.X-20 && x < paper.Min.X && y >= paper.Min.Y && y < paper.Max.Y:
				v = 237 - (x-(paper.Min.X-20))*shadow // shadow darkening towards the paper
			case x >= paper.Max.X && x < paper.Max.X+20 && y >= paper.Min.Y && y < paper.Max.Y:
				v = 237 - (paper.Max.X+20-x)*shadow
			case y >= paper.Max.Y && y < paper.Max.Y+5 && x >= paper.Min.X && x < paper.Max.X:
				v = 90 // dark line below the paper
			}
			img.Pix[y*img.Stride+x] = uint8(v)
		}
	}
	// The image is "reduced" by cropScale inside EdgeBox; scale it up.
	big := image.NewGray(image.Rect(0, 0, w*cropScale, h*cropScale))
	for y := 0; y < h*cropScale; y++ {
		for x := 0; x < w*cropScale; x++ {
			big.Pix[y*big.Stride+x] = img.Pix[(y/cropScale)*img.Stride+x/cropScale]
		}
	}
	box, ok := EdgeBox(big)
	want := image.Rect(paper.Min.X*cropScale, paper.Min.Y*cropScale, paper.Max.X*cropScale, paper.Max.Y*cropScale)
	if !ok || abs(box.Min.X-want.Min.X) > 12 || abs(box.Max.X-want.Max.X) > 12 ||
		abs(box.Min.Y-want.Min.Y) > 12 || abs(box.Max.Y-want.Max.Y) > 12 {
		t.Errorf("edge box %v %v, paper %v", box, ok, want)
	}
	if !box.In(want) {
		t.Errorf("edge box %v reaches outside the paper %v", box, want)
	}
}
