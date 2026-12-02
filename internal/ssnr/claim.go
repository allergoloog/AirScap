package ssnr

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// Claim adds this host as a user with one profile to the scanner, so that
// it appears on the touch panel and can be selected there. It WRITES TO THE
// SCANNER (sub-command 0x0110) and is only run when the user asked for it.
//
// Sequence (ScanSnack, docs/protocol-ix1500.md): RESERVE in pairing mode →
// read users and profiles → write the list with our user and profile added
// → announce → finish pairing (0x30 → 0x12 → RESERVE connect mode). Pairing
// is always finished, also after an error; otherwise the panel shows
// "Processing" until the scanner is switched off. Other users and profiles
// are kept unchanged and in their order (the scanner rejects a reordered
// list). The selection on the panel cannot be changed this way.

// MaxNameLen is the longest user name the panel accepts.
const MaxNameLen = 30

// profileTemplate is a profile as ScanSnap Home creates it (color/300, auto
// detection) without names, IDs or addresses. From ScanSnack
// (github.com/elte0/scansnack, MIT License, Copyright (c) the ScanSnack authors).
//
//go:embed profile_template.json
var profileTemplate []byte

// object is a JSON object that keeps its key order.
type object []field

type field struct {
	Key string
	Val json.RawMessage
}

func (o *object) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("expected a JSON object")
	}
	*o = nil
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		*o = append(*o, field{Key: k.(string), Val: v})
	}
	_, err = dec.Token()
	return err
}

func (o object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(f.Key)
		b.Write(k)
		b.WriteByte(':')
		b.Write(f.Val)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func (o object) get(key string) json.RawMessage {
	for _, f := range o {
		if f.Key == key {
			return f.Val
		}
	}
	return nil
}

func (o object) str(key string) string {
	var s string
	_ = json.Unmarshal(o.get(key), &s)
	return s
}

// set replaces a value in place, or appends the key.
func (o *object) set(key string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	for i := range *o {
		if (*o)[i].Key == key {
			(*o)[i].Val = raw
			return
		}
	}
	*o = append(*o, field{Key: key, Val: raw})
}

func newProfileID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return strings.ToUpper(hex.EncodeToString(b))
}

// ClaimPayload builds the 0x0110 payload from the 0x0100 reply: the user
// list with our entry in place (or appended), all other profiles unchanged,
// plus our own profile.
func ClaimPayload(current []byte, id Identity, hostIP string) (object, error) {
	var top object
	if err := json.Unmarshal(current, &top); err != nil {
		return nil, fmt.Errorf("users reply: %w", err)
	}
	var conn object
	if err := json.Unmarshal(top.get("conn_user"), &conn); err != nil {
		return nil, errors.New("users reply has no conn_user")
	}
	// With no computer chosen on the touch panel the reply has no "select"
	// (seen after switching the scanner on, with ScanSnap Home off). The
	// write must carry one; point it at ourselves, as panelbeater does
	// successfully in that case. An existing selection is never changed.
	sel := conn.get("select")
	if sel == nil {
		sel, _ = json.Marshal(map[string]any{"id": id.HostIDHex(), "kind": 1})
	}
	var users []json.RawMessage
	if err := json.Unmarshal(conn.get("users"), &users); err != nil {
		return nil, fmt.Errorf("users list: %w", err)
	}

	name := id.Name
	if len([]rune(name)) > MaxNameLen {
		name = string([]rune(name)[:MaxNameLen])
	}
	const colorID = 2
	var me object
	me.set("name", name)
	me.set("app_ver", 1)
	me.set("prof_stat", 1)
	me.set("scloud_user", "")
	me.set("host_id", id.HostIDHex())
	me.set("icon_id", 9)
	me.set("color_id", colorID)
	meRaw, _ := json.Marshal(me)

	replaced := false
	for i, u := range users {
		var uo object
		if json.Unmarshal(u, &uo) == nil {
			if hid, err := ParseHostID(uo.str("host_id")); err == nil && hid == id.HostID {
				users[i], replaced = meRaw, true
			}
		}
	}
	if !replaced {
		users = append(users, meRaw)
	}

	var profiles []json.RawMessage
	if p := top.get("profiles"); p != nil {
		if err := json.Unmarshal(p, &profiles); err != nil {
			return nil, fmt.Errorf("profiles: %w", err)
		}
	}
	var others []json.RawMessage
	profID, maxOrder := "", 0
	for _, p := range profiles {
		var po object
		if err := json.Unmarshal(p, &po); err != nil {
			return nil, fmt.Errorf("profile: %w", err)
		}
		if strings.EqualFold(po.str("user_id"), id.UserID) {
			if profID == "" {
				profID = po.str("prof_id")
			}
			continue
		}
		others = append(others, p)
		var order int
		if json.Unmarshal(po.get("disp_order"), &order) == nil && order > maxOrder {
			maxOrder = order
		}
	}
	if profID == "" {
		profID = newProfileID()
	}
	var own object
	if err := json.Unmarshal(profileTemplate, &own); err != nil {
		return nil, fmt.Errorf("profile template: %w", err)
	}
	own.set("prof_id", profID)
	own.set("prof_name", name)
	own.set("user_name", name)
	own.set("user_id", id.UserID)
	own.set("color_id", colorID)
	own.set("host_address", hostIP)
	own.set("disp_order", maxOrder+1)
	ownRaw, _ := json.Marshal(own)

	var newConn object
	newConn.set("users", users)
	newConn.set("select", sel)
	version := top.get("version")
	if version == nil {
		version = json.RawMessage("3")
	}
	var payload object
	payload.set("conn_user", newConn)
	payload.set("version", version)
	payload.set("profiles", append(others, ownRaw))
	return payload, nil
}

// IsUser reports whether the 0x0100 reply lists this host as a user.
func (u *Users) IsUser(id Identity) bool {
	if u == nil {
		return false
	}
	for _, x := range u.ConnUser.Users {
		if hid, err := ParseHostID(x.HostID); err == nil && hid == id.HostID {
			return true
		}
	}
	return false
}

// HostIDMatch tells how this host's ID appears in the user list: "exact",
// "reversed" (byte order swapped), or "none". For diagnosis only.
func (u *Users) HostIDMatch(id Identity) string {
	if u.IsUser(id) {
		return "exact"
	}
	r := id
	for i := range 8 {
		r.HostID[i] = id.HostID[7-i]
	}
	if u.IsUser(r) {
		return "reversed"
	}
	return "none"
}

// SelectedIs reports whether the panel selection is this host. ok is false
// if the reply does not say (missing or unparsable selection).
func (u *Users) SelectedIs(id Identity) (is, ok bool) {
	if u == nil || u.ConnUser.Select == nil {
		return false, false
	}
	hid, err := ParseHostID(u.ConnUser.Select.ID)
	if err != nil || hid == [8]byte{} || hid == [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
		return false, false
	}
	return hid == id.HostID, true
}

// FinishPairing ends the pairing mode: 0x30 → 0x12 → RESERVE (connect mode).
// The RESERVE status is returned for information; -7 is expected when
// another user is selected on the panel.
func (c *Control) FinishPairing(hostIP string) error {
	if _, err := c.State(); err != nil {
		slog.Warn("finish pairing: 0x30 failed", "err", err)
	}
	c.Cmd12()
	return c.Register(hostIP, ModeConnect)
}

// Claim adds this host as a user with a profile (see the package comment
// above). backup, if not nil, receives the scanner's user list before it is
// changed.
func (c *Control) Claim(hostIP string, backup func([]byte)) (err error) {
	if err := c.Register(hostIP, ModePair); err != nil {
		slog.Warn("pairing mode not confirmed", "err", err)
	}
	defer func() {
		if ferr := c.FinishPairing(hostIP); ferr != nil {
			slog.Info("pairing finished", "reserve", ferr)
		}
	}()
	raw, err := c.JSONCall(SubGetUsers, nil)
	if err != nil {
		return fmt.Errorf("read users: %w", err)
	}
	if backup != nil {
		backup(raw)
	}
	payload, err := ClaimPayload(raw, c.Ident, hostIP)
	if err != nil {
		return err
	}
	if _, err := c.JSONCall(SubSetProfiles, payload); err != nil {
		return fmt.Errorf("write users and profiles: %w", err)
	}
	if err := c.Announce(hostIP); err != nil {
		slog.Warn("announce after claim failed", "err", err)
	}
	slog.Info("added this host as a user on the scanner", "name", c.Ident.Name)
	return nil
}
