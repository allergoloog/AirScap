package vens

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func welcomeWith(magic string) []byte {
	w := make([]byte, WelcomeSize)
	w[3] = WelcomeSize
	copy(w[4:8], magic)
	return w
}

func TestWelcomeSwitchesProtocolMagic(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic) })

	if err := ValidateWelcome(welcomeWith("VENS")); err != nil {
		t.Fatalf("VENS welcome: %v", err)
	}
	if ProtocolMagic() != Magic {
		t.Fatalf("magic = %q after VENS welcome", ProtocolMagic())
	}
	var token [8]byte
	if got := MarshalReleaseRequest(token, 1)[4:8]; !bytes.Equal(got, []byte("VENS")) {
		t.Fatalf("release request magic = %q, want VENS", got)
	}

	// iX1500: greets with ssNR; outgoing packets follow.
	if err := ValidateWelcome(welcomeWith("ssNR")); err != nil {
		t.Fatalf("ssNR welcome: %v", err)
	}
	if ProtocolMagic() != MagicSSNR {
		t.Fatalf("magic = %q after ssNR welcome", ProtocolMagic())
	}
	if got := MarshalReleaseRequest(token, 1)[4:8]; !bytes.Equal(got, []byte("ssNR")) {
		t.Errorf("release request magic = %q, want ssNR", got)
	}
	if got := MarshalGetWifiStatusRequest(token)[4:8]; !bytes.Equal(got, []byte("ssNR")) {
		t.Errorf("wifi status request magic = %q, want ssNR", got)
	}
	if got := MarshalReserveRequest(token, "192.168.1.2", 55265, "171136176174", time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))[4:8]; !bytes.Equal(got, []byte("ssNR")) {
		t.Errorf("reserve request magic = %q, want ssNR", got)
	}
	// Discovery keeps VENS: the iX1500 answers it as is.
	if got := MarshalDiscoveryVENS("192.168.1.2", token, 55264, false)[0:4]; !bytes.Equal(got, []byte("VENS")) {
		t.Errorf("discovery magic = %q, want VENS", got)
	}
}

func TestWelcomeBadMagicShowsBytes(t *testing.T) {
	t.Cleanup(func() { setProtocolMagic(Magic) })
	err := ValidateWelcome(welcomeWith("ABCD"))
	if err == nil || !strings.Contains(err.Error(), "41424344") {
		t.Fatalf("err = %v, want hex of the packet", err)
	}
	if ProtocolMagic() != Magic {
		t.Fatal("bad welcome must not change the magic")
	}
}
