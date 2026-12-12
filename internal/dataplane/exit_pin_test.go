package dataplane

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/alakiani/ways/internal/link"
	"github.com/alakiani/ways/internal/protocol"
)

// A pinned Device's traffic is matched ahead of every Rule and sent to its
// Exit's mark (ADR 0016). The pin set and map are declared with it.
func TestPinnedDevicesAreMatchedAheadOfTheRules(t *testing.T) {
	r := bridgeRuleset()
	r.Pins = []pin{{Addr: netip.MustParseAddr("10.77.0.5"), Mark: linkMark(3)}}
	got := render(r)
	for _, want := range []string{
		"set pin_addrs { type ipv4_addr; elements = { 10.77.0.5 } }",
		"map pin_marks { type ipv4_addr : mark; elements = { 10.77.0.5 : 0x20003 } }",
		`iifname "ways0" ip saddr @pin_addrs counter meta mark set ip saddr map @pin_marks accept`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, got)
		}
	}
	pinned := strings.Index(got, "@pin_addrs")
	if pinned < 0 || pinned > strings.Index(got, "@rule_1") {
		t.Error("a pinned Device is matched after the destination Rules")
	}
}

// With no pins the objects are still declared, so the rules always load.
func TestNoPinsStillDeclaresEmptyObjects(t *testing.T) {
	got := render(bridgeRuleset())
	for _, want := range []string{
		"set pin_addrs { type ipv4_addr; }",
		"map pin_marks { type ipv4_addr : mark; }",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("ruleset lacks %q", want)
		}
	}
	if strings.Contains(got, "@pin_addrs") {
		t.Error("a ruleset with no pins matches them")
	}
}

// A pin follows its Exit's Link: the Link's mark while it is up and reports
// egress OK, and the drop mark otherwise, so the traffic is dropped rather
// than sent another way (ADR 0016).
func TestPinFollowsItsExitsLink(t *testing.T) {
	exit := protocol.Peer{ID: "nd_exit", Roles: []protocol.Role{protocol.RoleExit}}
	p := &Plane{st: &protocol.State{Bridge: &protocol.BridgeState{Devices: []protocol.Device{
		{Address: "10.77.0.5/32", Exit: "nd_exit"},
		{Address: "10.77.0.6/32"},
	}}}}

	p.cfg.Links = &fakeLinks{links: []link.Status{{ID: 7, Peer: exit, Up: true, PeerEgressOK: true}}}
	got := p.pins()
	if len(got) != 1 || got[0].Addr != netip.MustParseAddr("10.77.0.5") || got[0].Mark != linkMark(7) {
		t.Fatalf("pins with the Exit up = %+v, want 10.77.0.5 on link 7", got)
	}

	p.cfg.Links = &fakeLinks{links: []link.Status{{ID: 7, Peer: exit, Up: true, PeerEgressOK: false}}}
	if got := p.pins(); len(got) != 1 || got[0].Mark != dropMark {
		t.Errorf("pins with the Exit's egress down = %+v, want the drop mark", got)
	}

	p.cfg.Links = &fakeLinks{}
	if got := p.pins(); len(got) != 1 || got[0].Mark != dropMark {
		t.Errorf("pins with no Link to the Exit = %+v, want the drop mark", got)
	}
}

// Moving a pinned Device touches only its own elements, and a Device that
// is no longer pinned leaves both objects.
func TestPinUpdatesMoveAndRemove(t *testing.T) {
	a := netip.MustParseAddr("10.77.0.5")
	b := netip.MustParseAddr("10.77.0.6")
	old := []pin{{Addr: a, Mark: linkMark(3)}, {Addr: b, Mark: linkMark(3)}}

	if got := pinUpdates(old, old); got != "" {
		t.Errorf("unchanged pins produced %q", got)
	}

	moved := []pin{{Addr: a, Mark: dropMark}, {Addr: b, Mark: linkMark(3)}}
	got := pinUpdates(old, moved)
	if !strings.Contains(got, "delete element inet ways pin_marks { 10.77.0.5 }") ||
		!strings.Contains(got, "add element inet ways pin_marks { 10.77.0.5 : 0x40001 }") ||
		strings.Contains(got, "10.77.0.6") {
		t.Errorf("moving 10.77.0.5 to the drop mark:\n%s", got)
	}

	removed := []pin{{Addr: b, Mark: linkMark(3)}}
	got = pinUpdates(old, removed)
	if !strings.Contains(got, "delete element inet ways pin_addrs { 10.77.0.5 }") ||
		!strings.Contains(got, "delete element inet ways pin_marks { 10.77.0.5 }") {
		t.Errorf("unpinning 10.77.0.5 left it in the maps:\n%s", got)
	}
}
