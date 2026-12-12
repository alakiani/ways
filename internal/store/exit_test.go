package store_test

import "testing"

// A User's pin to an Exit is stored, read back in their Devices, and cleared
// on unpin. Deleting the Exit clears it too, so no Device points at a Node
// that is gone (ADR 0016).
func TestUserExitPinIsStoredAndClearedWithItsNode(t *testing.T) {
	s := open(t, newClock())
	exit := mustNode(t, s, "ab1")
	u, err := s.CreateUser(ctx, "maryam")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDevice(ctx, u.ID, "phone", "key1"); err != nil {
		t.Fatal(err)
	}

	if err := s.SetUserExit(ctx, u.ID, exit.ID); err != nil {
		t.Fatal(err)
	}
	acct, _ := s.Account(ctx, u.ID)
	if acct.ExitNodeID != exit.ID {
		t.Fatalf("pin = %q, want %q", acct.ExitNodeID, exit.ID)
	}
	if devs, _ := s.Devices(ctx); len(devs) != 1 || devs[0].Exit != exit.ID {
		t.Fatalf("device exit = %+v, want the pinned Exit", devs)
	}

	if err := s.DeleteNode(ctx, exit.ID); err != nil {
		t.Fatal(err)
	}
	acct, _ = s.Account(ctx, u.ID)
	if acct.ExitNodeID != "" {
		t.Errorf("pin survived its Node: %q", acct.ExitNodeID)
	}
	if devs, _ := s.Devices(ctx); devs[0].Exit != "" {
		t.Errorf("device still pinned after its Exit was deleted: %+v", devs)
	}

	other := mustNode(t, s, "ab2")
	if err := s.SetUserExit(ctx, u.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserExit(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if acct, _ := s.Account(ctx, u.ID); acct.ExitNodeID != "" {
		t.Errorf("unpin left %q", acct.ExitNodeID)
	}
}
