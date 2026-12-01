package ssnr

import (
	"bytes"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"
)

// Test vectors come from ScanSnack's anonymised captures of ScanSnap Home
// (github.com/elte0/scansnack, tests/fixtures/captures, MIT License).

func h(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testIdentity(t *testing.T) Identity {
	hid, err := ParseHostID("0f1e2d3c4b5a6978")
	if err != nil {
		t.Fatal(err)
	}
	return Identity{Name: "test", HostID: hid, UserID: "00000000000000000000000000000001",
		MAC: [6]byte{0x02, 0, 0, 0xa1, 0xb2, 0xc3}, HostPort: 55265}
}

func TestRegisterBodyMatchesCapture(t *testing.T) {
	id := testIdentity(t)
	cet := time.FixedZone("CET", 3600)
	for _, tc := range []struct {
		mode uint32
		at   time.Time
		want string
	}{
		{ModePair, time.Date(2026, 10, 29, 8, 56, 8, 0, cet),
			"01001e00 00000005 00000000 c0a8b225 0000d7e1" + strings.Repeat("00", 48) + "07ea0a1d08380800 0f1e2d3c4b5a6978 fffff1f0"},
		{ModeConnect, time.Date(2026, 10, 29, 8, 56, 16, 0, cet),
			"01001e00 00000000 00000000 c0a8b225 0000d7e1" + strings.Repeat("00", 48) + "07ea0a1d08381000 0f1e2d3c4b5a6978 fffff1f0"},
	} {
		got := RegisterBody(id, net.ParseIP("192.168.178.37"), tc.mode, tc.at)
		want := append(h(t, tc.want), make([]byte, 352-88)...)
		if !bytes.Equal(got, want) {
			t.Errorf("mode %d:\n got %x\nwant %x", tc.mode, got[:88], want[:88])
		}
	}
}

func TestClientFrameHeader(t *testing.T) {
	f := clientFrame(0x11, [6]byte{1, 2, 3, 4, 5, 6}, []byte{0xaa}, [4]byte{9, 8, 7, 6})
	want := h(t, "00000021 73734e52 00000011 00000000 010203040506 0000 09080706 00000000 aa")
	if !bytes.Equal(f, want) {
		t.Errorf("got  %x\nwant %x", f, want)
	}
}

func TestJSONBodyAnnounceMatchesCapture(t *testing.T) {
	id := testIdentity(t)
	got, err := JSONBody(SubAnnounce, announcePayload{
		HostAddress: "192.168.178.37", FunctionLevel: 2, CurrentUserID: id.UserID, HostPort: 55265, Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	js := "{\n  \"host_address\" : \"192.168.178.37\",\n  \"function_level\" : 2,\n  \"current_user_id\" : \"00000000000000000000000000000001\",\n  \"host_port\" : 55265,\n  \"version\" : 1\n}"
	want := append(h(t, "000000b1 0210 00000000000000000000 a1000000"), js...)
	if !bytes.Equal(got, want) {
		t.Errorf("got\n%x\n%s\nwant\n%x", got[:20], got[20:], want[:20])
	}
	g, _ := JSONBody(SubGetUsers, nil)
	if w := h(t, "00000010 0100 00000000000000000000 00000000"); !bytes.Equal(g, w) {
		t.Errorf("get users body %x, want %x", g, w)
	}
}

func TestParseJSONReply(t *testing.T) {
	ack := h(t, "00000024 73734e52 00000000 00000000 00000010 0210 0000 00000000 00000000 00000000")
	sub, data, st, err := parseJSONReply(ack)
	if err != nil || sub != SubAnnounce || data != nil || st != 0 {
		t.Errorf("ack: sub %04x data %q status %x err %v", sub, data, st, err)
	}
	js := `{"conn_user":{"select":{"id":"0f1e2d3c4b5a6978","kind":1},"users":[{"host_id":"0f1e2d3c4b5a6978","name":"MacBook"}]},"profiles":[],"version":3}`
	f := serverJSON(SubGetUsers, []byte(js))
	sub, data, _, err = parseJSONReply(f)
	if err != nil || sub != SubGetUsers || string(data) != js {
		t.Errorf("json: sub %04x data %q err %v", sub, data, err)
	}
	if _, _, _, err := parseJSONReply(h(t, "00000010 73734e52 fffffffe 00000000")); err == nil {
		t.Error("error frame accepted")
	}
}

func TestBlocksMatchCapture(t *testing.T) {
	gray150 := Settings{Color: false, DPI: 150}
	color600 := Settings{Color: true, DPI: 600}
	if w := h(t, "00960096000028d0000044dc05"+strings.Repeat("00", 19)); !bytes.Equal(WindowBlock(gray150), w) {
		t.Errorf("E9 gray/150 %x", WindowBlock(gray150))
	}
	if w := h(t, "02580258000028d0000044dc05"+strings.Repeat("00", 19)); !bytes.Equal(WindowBlock(color600), w) {
		t.Errorf("E9 color/600 %x", WindowBlock(color600))
	}
	g := h(t, "00030101d000c18080808080800000000000000000000000000000000000003000100096009605810500000028d0000044dc04000000000000000000")
	if got := ModeBlock(gray150); !bytes.Equal(got[:len(g)], g) || len(got) != 80 {
		t.Errorf("D4 gray/150 %x", got)
	}
	c := h(t, "00030101d000c18080808080808000000000000000000000000000000000003000100258025805810a00000028d0000044dc04000000000000000000")
	if got := ModeBlock(color600); !bytes.Equal(got[:len(c)], c) {
		t.Errorf("D4 color/600 %x", got)
	}
	if readLen(gray150) != 0x300000 || readLen(color600) != 0x20000 {
		t.Error("read lengths")
	}
}

func TestCDBs(t *testing.T) {
	// As sent by ScanSnap Home (ScanSnack, docs/protocol-ix1500.md and scsi.py).
	for name, c := range map[string][2][]byte{
		"inquiry": {cdbInquiry, h(t, "120000006000")},
		"vpd f0":  {cdbInquiryVPDf0, h(t, "1201f0009000")},
		"e7":      {cdbE7, h(t, "e70001000000000c0000")},
		"c2":      {cdbHardwareStatus, h(t, "c2000000000000003000")},
		"d5":      {mustHex("d50000010808"), h(t, "d50000010808")},
		"e9":      {mustHex("e9000000000000200000"), h(t, "e9000000000000200000")},
		"d4":      {mustHex("d40000005000"), h(t, "d40000005000")},
	} {
		if !bytes.Equal(c[0], c[1]) {
			t.Errorf("%s CDB %x, want %x", name, c[0], c[1])
		}
	}
	if got, want := infoCDB(1), h(t, "280080000080000020000100"); !bytes.Equal(got, want) {
		t.Errorf("info side 1 %x", got)
	}
	if got, want := infoCDB(0), h(t, "280080000000000020000000"); !bytes.Equal(got, want) {
		t.Errorf("info side 0 %x", got)
	}
	if got, want := readCDB(1, 3, 0x20000), h(t, "280000020080020000000103"); !bytes.Equal(got, want) {
		t.Errorf("read %x", got)
	}
	info := parseImageInfo(h(t, "000005180000089800000518000007300000009600960000051a000007330000"))
	if info.Width != 0x518 || info.Height != 0x730 || info.DPIX != 150 || info.DPIY != 150 {
		t.Errorf("info %+v", info)
	}
	body := scsiBody([]byte{0xe9, 0, 0, 0, 0, 0, 0, 0x20, 0, 0}, make([]byte, 32), 0)
	if body[11] != 32 || body[3] != 10 || body[16] != 0xe9 || len(body) != 64 {
		t.Errorf("scsi body %x", body)
	}
}

func TestParseNotification(t *testing.T) {
	b := make([]byte, 48)
	copy(b, h(t, "00000030 73734e52 00000001 00000000 07"))
	copy(b[20:], net.IPv4(192, 168, 1, 50).To4())
	n, ok := ParseNotification(b)
	if !ok || n.Counter != 7 || !n.ScannerIP.Equal(net.IPv4(192, 168, 1, 50)) {
		t.Errorf("got %+v %v", n, ok)
	}
	b[11] = 2
	if _, ok := ParseNotification(b); ok {
		t.Error("command 2 accepted")
	}
}

func TestProbe(t *testing.T) {
	p := Probe(Magic, 1, net.IPv4(192, 168, 1, 10), [6]byte{2, 0, 0, 1, 2, 3}, 55264, 0x1000)
	want := h(t, "73734e52 00000001 c0a8010a 020000010203 00000000 d7e0 1000 000000000000")
	if !bytes.Equal(p, want) {
		t.Errorf("got  %x\nwant %x", p, want)
	}
}

func TestRegisterErrorMeaning(t *testing.T) {
	var err error = &RegisterError{Status: StatusNotSelected}
	if !strings.Contains(err.Error(), "-7") || !errorsIs(err, ErrNotSelected) {
		t.Errorf("%v", err)
	}
}

func TestPickProfile(t *testing.T) {
	ps := []Profile{{ProfID: "a", UserID: "X"}, {ProfID: "b", HostAddress: "10.0.0.2"}, {ProfID: "c", UserID: "ME"}}
	if p, _ := PickProfile(ps, "me", "10.0.0.2"); p.ProfID != "c" {
		t.Errorf("own: %s", p.ProfID)
	}
	if p, _ := PickProfile(ps[:2], "me", "10.0.0.2"); p.ProfID != "b" {
		t.Errorf("same host: %s", p.ProfID)
	}
	if _, err := PickProfile(nil, "me", ""); err == nil {
		t.Error("no profiles accepted")
	}
}

func TestIdentityFile(t *testing.T) {
	path := t.TempDir() + "/id.json"
	a, err := LoadOrCreateIdentity(path, "AirScap", [6]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if a.MAC[0]&0x02 == 0 || len(a.UserID) != 32 || a.HostID == ([8]byte{}) {
		t.Errorf("new identity %+v", a)
	}
	b, err := LoadOrCreateIdentity(path, "other", [6]byte{1})
	if err != nil || b != a {
		t.Errorf("reloaded %+v, %v", b, err)
	}
	if u, err := ParseUserID("{a1b2c3d4-0000-4000-8000-000000000001}"); err != nil || u != "a1b2c3d4000040008000000000000001" {
		t.Errorf("ParseUserID %q %v", u, err)
	}
}

func TestHostIDMatch(t *testing.T) {
	id := Identity{HostID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	for _, c := range []struct{ list, want string }{
		{"0102030405060708", "exact"},
		{"0807060504030201", "reversed"},
		{"aaaaaaaaaaaaaaaa", "none"},
	} {
		var u Users
		u.ConnUser.Users = []User{{HostID: c.list}}
		if got := u.HostIDMatch(id); got != c.want {
			t.Errorf("%s: got %s, want %s", c.list, got, c.want)
		}
	}
}

func TestNewIdentityIsRandomAndUnsaved(t *testing.T) {
	a, err := NewIdentity("X", [6]byte{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewIdentity("X", [6]byte{})
	if a.HostID == b.HostID || a.UserID == b.UserID {
		t.Error("two new identities are equal")
	}
	if a.MAC[0]&0x02 == 0 || a.MAC[0]&0x01 != 0 {
		t.Errorf("MAC %x is not a locally administered unicast address", a.MAC)
	}
}
