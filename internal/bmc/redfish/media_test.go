package redfish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/bmc/redfish/redfishtest"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// secretToken stands for a token in an image URL.
const secretToken = "TOKEN-NEVER-RETURNED-0123456789abcdefghijklm" //nolint:gosec // G101: a fake token

const libURL = "https://vm.example:8443/vm/" + secretToken + "/rescue.iso"

// matchLib matches libURL as the token store would.
func matchLib(raw string) (string, string, bool) {
	if raw == libURL {
		return "tok-1", "rescue.iso", true
	}
	return "", "", false
}

// source returns a MediaSource for u and counts its calls.
func source(u string, usb bool, calls *int) rf.MediaSource {
	return rf.MediaSource{USB: usb, URL: func(context.Context) (rf.MediaURL, error) {
		*calls++
		return rf.NewMediaURL(u), nil
	}}
}

// mediaPosts returns the writes the BMC got.
func (e *env) writes() int {
	n := 0
	for _, s := range e.BMC.Requests() {
		if s.Method != http.MethodGet {
			n++
		}
	}
	return n
}

// TestMediaSlots: the System's VirtualMedia slots are listed with their
// media types; a Lumarack image shows as its name and token ID, another
// URL as its host only, never the URL.
func TestMediaSlots(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	p, slots, err := e.r.MediaSlots(ctx, e.Oper, e.target(), redfishtest.System, matchLib)
	if err != nil || p != e.target().ProfileID {
		t.Fatalf("%q %v", p, err)
	}
	want := []rf.MediaSlot{{ID: "1", MediaTypes: []string{"CD", "DVD"}}, {ID: "2", MediaTypes: []string{"USBStick"}}}
	if fmt.Sprint(slots) != fmt.Sprint(want) {
		t.Fatalf("slots %+v", slots)
	}
	e.creds.cleared(t)

	e.fake.Set(redfishtest.CDPath, `{"MediaTypes":["CD"],"Inserted":true,"Image":"`+libURL+`"}`)
	e.fake.Set(redfishtest.USBPath, `{"MediaTypes":["USBStick","CD"],"Inserted":true,
		"Image":"http://user:pass@images.example:8080/a.img?sig=SIGNED-QUERY"}`)
	_, slots, err = e.r.MediaSlots(ctx, e.Oper, e.target(), redfishtest.System, matchLib)
	if err != nil {
		t.Fatal(err)
	}
	if s := slots[0]; !s.Inserted || s.Image != "rescue.iso" || s.TokenID != "tok-1" || s.Host != "" {
		t.Fatalf("library slot %+v", s)
	}
	if s := slots[1]; s.Image != "" || s.TokenID != "" || s.Host != "images.example" ||
		!slices.Equal(s.MediaTypes, []string{"CD", "USBStick"}) {
		t.Fatalf("URL slot %+v", s)
	}
	out := fmt.Sprintf("%+v", slots)
	for _, leak := range []string{secretToken, "SIGNED-QUERY", "pass", "/vm/"} {
		if strings.Contains(out, leak) {
			t.Fatalf("slot state holds %q: %s", leak, out)
		}
	}

	// A viewer is refused before any request.
	viewer := e.Member(t, rbac.RoleViewer)
	n := len(e.BMC.Requests())
	if _, _, err := e.r.MediaSlots(ctx, viewer, e.target(), redfishtest.System, matchLib); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if len(e.BMC.Requests()) != n {
		t.Fatal("a viewer's read reached the BMC")
	}
}

// TestMediaManagerFallback: without a VirtualMedia link on the System, the
// Manager's from the System's ManagedBy link is used.
func TestMediaManagerFallback(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.fake.Set(redfishtest.SysPath, `{"Links":{"ManagedBy":[{"@odata.id":"`+redfishtest.MgrPath+`"}]}}`)
	_, slots, err := e.r.MediaSlots(context.Background(), e.Oper, e.target(), redfishtest.System, nil)
	if err != nil || len(slots) != 1 || slots[0].ID != "CD" {
		t.Fatalf("%+v %v", slots, err)
	}
}

// TestInsertMedia: an ISO is posted to a CD slot's InsertMedia target,
// read-only, after a fresh read; the URL is asked for once, just before
// the POST, and a disk image goes only to a USBStick slot.
func TestInsertMedia(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	calls := 0
	p, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls))
	if err != nil || p != e.target().ProfileID || calls != 1 {
		t.Fatalf("%q %v %d", p, err, calls)
	}
	acts := e.fake.Actions()
	if len(acts) != 1 || acts[0].Path != redfishtest.InsertCD || acts[0].Body["Image"] != libURL ||
		acts[0].Body["Inserted"] != true || acts[0].Body["WriteProtected"] != true {
		t.Fatalf("actions %+v", acts)
	}
	e.creds.cleared(t)

	// Already inserted: refused before the URL is asked for.
	if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); !errors.Is(err, rf.ErrMediaInserted) || calls != 1 {
		t.Fatalf("inserted: %v %d", err, calls)
	}
	// A disk image needs USBStick; an ISO needs CD or DVD.
	for _, tc := range []struct {
		slot string
		usb  bool
	}{{"1", true}, {"2", false}, {"9", false}} {
		if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, tc.slot, source(libURL, tc.usb, &calls)); !errors.Is(err, rf.ErrMediaNotOffered) {
			t.Errorf("slot %s usb %v: %v", tc.slot, tc.usb, err)
		}
	}
	if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "2", source("https://x.example/a.img", true, &calls)); err != nil {
		t.Fatalf("USB: %v", err)
	}
	if calls != 2 || len(e.fake.Actions()) != 2 || e.fake.Actions()[1].Path != redfishtest.InsertUSB {
		t.Fatalf("calls %d, actions %+v", calls, e.fake.Actions())
	}
	for _, tc := range []struct{ system, slot string }{{"../x", "1"}, {redfishtest.System, "a/b"}, {"System.Embedded.9", "1"}} {
		_, err := e.r.InsertMedia(ctx, e.Oper, e.target(), tc.system, tc.slot, source(libURL, false, &calls))
		if !errors.Is(err, rf.ErrInvalidMedia) && !errors.Is(err, rf.ErrMediaNotOffered) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if calls != 2 {
		t.Fatalf("the URL was asked for on a refused insert: %d", calls)
	}

	// A viewer is refused before any request, and so is a sealed vault.
	viewer := e.Member(t, rbac.RoleViewer)
	n := len(e.BMC.Requests())
	if _, err := e.r.InsertMedia(ctx, viewer, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	e.Vault.Seal()
	if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if len(e.BMC.Requests()) != n || calls != 2 {
		t.Fatal("a refused insert reached the BMC")
	}
}

// TestEjectAndBoot: eject posts to the slot's EjectMedia target and
// returns the slot as read before; the boot override PATCHes the System
// with Cd once, only when Cd is allowed.
func TestEjectAndBoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	calls := 0
	if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); err != nil {
		t.Fatal(err)
	}
	_, before, err := e.r.EjectMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", matchLib)
	if err != nil || before.TokenID != "tok-1" || before.Image != "rescue.iso" || !before.Inserted {
		t.Fatalf("%+v %v", before, err)
	}
	if acts := e.fake.Actions(); len(acts) != 2 || acts[1].Path != redfishtest.EjectCD || acts[1].Method != http.MethodPost {
		t.Fatalf("actions %+v", acts)
	}

	if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); err != nil {
		t.Fatal(err)
	}
	_, mounted, err := e.r.BootOnce(ctx, e.Oper, e.target(), redfishtest.System, matchLib)
	if err != nil || len(mounted) != 1 || mounted[0].ID != "1" || mounted[0].TokenID != "tok-1" {
		t.Fatalf("%+v %v", mounted, err)
	}
	acts := e.fake.Actions()[1:]
	boot, _ := json.Marshal(acts[2].Body)
	if acts[2].Method != http.MethodPatch || acts[2].Path != redfishtest.SysPath ||
		string(boot) != `{"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"Cd"}}` {
		t.Fatalf("boot %+v %s", acts[2], boot)
	}
	e.fake.Set(redfishtest.SysPath, `{"Boot":{"BootSourceOverrideTarget@Redfish.AllowableValues":["Pxe","Hdd"]}}`)
	if _, _, err := e.r.BootOnce(ctx, e.Oper, e.target(), redfishtest.System, nil); !errors.Is(err, rf.ErrMediaNotOffered) {
		t.Fatalf("Cd not allowed: %v", err)
	}
	if len(e.fake.Actions()) != 4 {
		t.Fatal("a refused boot was sent")
	}
}

// TestMediaHostile: links and action targets outside the resource they
// came from are never followed or posted to (T30); oversized or odd
// images show nothing; the BMC's error text never reaches the caller.
func TestMediaHostile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	other := `"/redfish/v1/Systems/Other/VirtualMedia/1/Actions/VirtualMedia.InsertMedia"`
	for _, tc := range []struct {
		name, path, body string
		want             error
	}{
		{"insert target in another slot", redfishtest.CDPath, `{"MediaTypes":["CD"],"Actions":{"#VirtualMedia.InsertMedia":{"target":"` +
			redfishtest.USBPath + `/Actions/VirtualMedia.InsertMedia"}}}`, rf.ErrMediaNotOffered},
		{"insert target in another system", redfishtest.CDPath, `{"MediaTypes":["CD"],"Actions":{"#VirtualMedia.InsertMedia":{"target":` +
			other + `}}}`, rf.ErrMediaNotOffered},
		{"absolute insert target", redfishtest.CDPath, `{"MediaTypes":["CD"],"Actions":{"#VirtualMedia.InsertMedia":{"target":"https://evil.example` +
			redfishtest.InsertCD + `"}}}`, rf.ErrMediaNotOffered},
		{"dot segment target", redfishtest.CDPath, `{"MediaTypes":["CD"],"Actions":{"#VirtualMedia.InsertMedia":{"target":"` +
			redfishtest.CDPath + `/Actions/../../2/Actions/VirtualMedia.InsertMedia"}}}`, rf.ErrMediaNotOffered},
		{"no insert action", redfishtest.CDPath, `{"MediaTypes":["CD"]}`, rf.ErrMediaNotOffered},
		{"floppy only", redfishtest.CDPath, `{"MediaTypes":["Floppy"],"Actions":{"#VirtualMedia.InsertMedia":{"target":"` +
			redfishtest.InsertCD + `"}}}`, rf.ErrMediaNotOffered},
		{"collection member elsewhere", redfishtest.VMPath, `{"Members":[{"@odata.id":"/redfish/v1/Systems/Other/VirtualMedia/1"}]}`,
			rf.ErrMediaNotOffered},
		{"collection outside the system, manager elsewhere", redfishtest.SysPath,
			`{"VirtualMedia":{"@odata.id":"/redfish/v1/Systems/Other/VirtualMedia"},"Links":{"ManagedBy":[{"@odata.id":"/redfish/v1/Chassis/X"}]}}`,
			rf.ErrMediaNotOffered},
		{"collection by URL", redfishtest.SysPath, `{"VirtualMedia":{"@odata.id":"https://evil.example/redfish/v1/Systems/` +
			redfishtest.System + `/VirtualMedia"}}`, rf.ErrMediaNotOffered},
		{"not JSON", redfishtest.CDPath, `[1,2]`, rf.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.fake.Set(tc.path, tc.body)
			calls := 0
			if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if calls != 0 || e.writes() != 0 {
				t.Fatalf("%d URL calls, %d writes", calls, e.writes())
			}
			notFollowed(t, e.paths(), "Other", "evil", "Chassis/X", "..")
		})
	}

	t.Run("BMC refusal", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.fake.Override(redfishtest.InsertCD, write(400, "application/json", `{"error":"evil text `+rlo+`"}`))
		calls := 0
		_, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls))
		if !errors.Is(err, rf.ErrMediaRefused) || strings.Contains(err.Error(), "evil") {
			t.Fatalf("%v", err)
		}
		e.fake.Override(redfishtest.EjectCD, write(302, "", ""))
		if _, _, err := e.r.EjectMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", nil); !errors.Is(err, rf.ErrMediaRefused) {
			t.Fatalf("redirect: %v", err)
		}
	})

	t.Run("slots", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		var members []string
		for i := range 20 {
			members = append(members, fmt.Sprintf(`{"@odata.id":"%s/%d"}`, redfishtest.VMPath, i+1))
		}
		e.fake.Set(redfishtest.VMPath, `{"Members":[`+strings.Join(members, ",")+`]}`)
		e.fake.Set(redfishtest.CDPath, `{"MediaTypes":["CD"],"Inserted":true,"Image":"http://x.example/`+strings.Repeat("a", 5000)+`"}`)
		e.fake.Set(redfishtest.USBPath, `{"MediaTypes":["USBStick"],"Inserted":true,"Image":"http://127.0.0.1/`+rlo+`"}`)
		e.fake.Set(redfishtest.VMPath+"/3", `{"MediaTypes":["DVD"],"Image":"not a url `+secretToken+`"}`)
		_, slots, err := e.r.MediaSlots(ctx, e.Oper, e.target(), redfishtest.System, matchLib)
		if err != nil {
			t.Fatal(err)
		}
		if len(slots) != 3 {
			t.Fatalf("slots %+v", slots)
		}
		for _, s := range slots {
			if s.Host != "" || s.Image != "" || s.TokenID != "" {
				t.Fatalf("slot %+v", s)
			}
		}
		got := 0
		for _, p := range e.paths() {
			if strings.HasPrefix(p, redfishtest.VMPath+"/") {
				got++
			}
		}
		if got > 8 {
			t.Fatalf("%d slots read, want at most 8", got)
		}
	})

	// A member listed twice, also with a trailing slash, is one slot, read
	// once (T9.9c review L1).
	t.Run("duplicate members", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		cd, usb := `{"@odata.id":"`+redfishtest.CDPath+`"}`, `{"@odata.id":"`+redfishtest.USBPath+`"}`
		e.fake.Set(redfishtest.VMPath, `{"Members":[`+cd+`,`+usb+`,`+cd+`,{"@odata.id":"`+redfishtest.CDPath+`/"},`+usb+`]}`)
		_, slots, err := e.r.MediaSlots(ctx, e.Oper, e.target(), redfishtest.System, matchLib)
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]int{}
		for _, s := range slots {
			ids[s.ID]++
		}
		if len(slots) != 2 || len(ids) != 2 {
			t.Fatalf("slots %+v", slots)
		}
		reads := 0
		for _, p := range e.paths() {
			if strings.TrimSuffix(p, "/") == redfishtest.CDPath {
				reads++
			}
		}
		if reads != 1 {
			t.Fatalf("CD slot read %d times", reads)
		}
	})
}

// TestMediaNoSecrets: the image URL appears in no error, slot or log, and
// the credential is cleared after a failed insert.
func TestMediaNoSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	e.fake.Override(redfishtest.InsertCD, write(500, "", ""))
	calls := 0
	_, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls))
	if !errors.Is(err, rf.ErrMediaRefused) {
		t.Fatal(err)
	}
	e.creds.cleared(t)
	_, slots, _ := e.r.MediaSlots(ctx, e.Oper, e.target(), redfishtest.System, matchLib)
	var logs bytes.Buffer
	u := rf.NewMediaURL(libURL)
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "err", err, "slots", slots, "url", u)
	js, _ := json.Marshal(map[string]any{"slots": slots, "url": u})
	out := logs.String() + string(js) + fmt.Sprintf("%v %+v %#v %s", err, slots, u, u)
	if strings.Contains(out, secretToken) {
		t.Fatalf("token leaked: %s", out)
	}
}

// TestMediaRefusals: no media request reaches the BMC without a confirmed
// pin.
func TestMediaRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	if err := e.Pins.ResetPin(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if _, err := e.r.InsertMedia(ctx, e.Oper, e.target(), redfishtest.System, "1", source(libURL, false, &calls)); !errors.Is(err, rf.ErrPin) {
		t.Fatalf("insert: %v", err)
	}
	if _, _, err := e.r.BootOnce(ctx, e.Oper, e.target(), redfishtest.System, nil); !errors.Is(err, rf.ErrPin) {
		t.Fatalf("boot: %v", err)
	}
	if _, _, err := e.r.MediaSlots(ctx, e.Oper, e.target(), redfishtest.System, nil); !errors.Is(err, rf.ErrPin) {
		t.Fatalf("slots: %v", err)
	}
	if len(e.BMC.Requests()) != 0 || calls != 0 {
		t.Fatal("a request reached the BMC without a confirmed pin")
	}
}
