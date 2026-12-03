package scanner

import (
	"net"
	"testing"
)

func TestSenderAllowed(t *testing.T) {
	scan := &net.UDPAddr{IP: net.ParseIP("192.168.1.20"), Port: 52217}
	other := &net.UDPAddr{IP: net.ParseIP("192.168.1.66"), Port: 52217}
	mapped := &net.UDPAddr{IP: net.ParseIP("::ffff:192.168.1.20"), Port: 52217}
	if !senderAllowed(scan, "192.168.1.20") || !senderAllowed(mapped, "192.168.1.20") {
		t.Error("scanner rejected")
	}
	if senderAllowed(other, "192.168.1.20") {
		t.Error("other host accepted")
	}
	if senderAllowed(scan, "no-such-host.invalid") {
		t.Error("unresolvable expected address accepted")
	}
	if !senderAllowed(other, "") {
		t.Error("unknown scanner address should not block")
	}
}
