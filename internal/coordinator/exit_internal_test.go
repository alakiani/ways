package coordinator

import (
	"testing"

	"github.com/alakiani/ways/internal/protocol"
)

// An Admin pins a User to an Exit, and only an Exit can be pinned to (ADR 0016).
func TestAdminPinsUserToAnExit(t *testing.T) {
	a := newAPI(t)
	admin := a.admin()
	exit, _ := a.s.CreateNode(bg, "ab1", []protocol.Role{protocol.RoleExit}, nil)
	bridge, _ := a.s.CreateNode(bg, "ir1", []protocol.Role{protocol.RoleBridge}, []string{"IR"})
	cl, me := a.user("maryam")
	cl.must(200, "POST", "/v1/me/devices", protocol.NewDevice{Name: "phone", PublicKey: pubKey(t)}, nil)

	var u protocol.UserInfo
	admin.must(200, "POST", "/v1/admin/users/"+me.ID+"/exit", protocol.SetExit{ExitNodeID: exit.ID}, &u)
	if u.ExitNodeID != exit.ID {
		t.Fatalf("exit = %q, want %q", u.ExitNodeID, exit.ID)
	}
	admin.must(400, "POST", "/v1/admin/users/"+me.ID+"/exit", protocol.SetExit{ExitNodeID: bridge.ID}, nil)
	admin.must(400, "POST", "/v1/admin/users/"+me.ID+"/exit", protocol.SetExit{ExitNodeID: "nd_missing"}, nil)
	admin.must(404, "POST", "/v1/admin/users/us_missing/exit", protocol.SetExit{ExitNodeID: exit.ID}, nil)

	// A fresh value: the field is omitted once unpinned, so a reused struct
	// would keep the old pin.
	var unpinned protocol.UserInfo
	admin.must(200, "POST", "/v1/admin/users/"+me.ID+"/exit", protocol.SetExit{}, &unpinned)
	if unpinned.ExitNodeID != "" {
		t.Errorf("unpin left %q in the answer", unpinned.ExitNodeID)
	}
	if acct, _ := a.s.Account(bg, me.ID); acct.ExitNodeID != "" {
		t.Errorf("unpin left %q in the store", acct.ExitNodeID)
	}
}

// Only the pinned User's ordinary Devices carry the pin in the Bridge
// snapshot; an Abroad Device keeps the Abroad Rule and is never pinned.
func TestPinnedDevicesCarryTheirExitInTheSnapshot(t *testing.T) {
	m := newMesh(t, "ir1")
	exit, _ := m.s.CreateNode(bg, "ab1", []protocol.Role{protocol.RoleExit}, nil)
	u, _ := m.s.CreateUser(bg, "maryam")
	if err := m.s.SetUserAbroad(bg, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := m.s.CreateDevice(bg, u.ID, "phone", "pub-phone"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.s.AddDevice(bg, u.ID, "travel", "pub-travel", "", true); err != nil {
		t.Fatal(err)
	}
	if err := m.s.SetUserExit(bg, u.ID, exit.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.c.Reconcile(bg); err != nil {
		t.Fatal(err)
	}
	devs := m.state("ir1").Bridge.Devices
	if len(devs) != 2 {
		t.Fatalf("devices = %+v, want both", devs)
	}
	for _, d := range devs {
		switch d.PublicKey {
		case "pub-phone":
			if d.Exit != exit.ID {
				t.Errorf("ordinary Device exit = %q, want %q", d.Exit, exit.ID)
			}
		case "pub-travel":
			if d.Exit != "" {
				t.Errorf("an Abroad Device was pinned: %q", d.Exit)
			}
		}
	}
}
