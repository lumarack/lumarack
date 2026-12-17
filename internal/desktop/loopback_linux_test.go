//go:build linux

package desktop

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

const procHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func procRow(local, remote, uid string) string {
	return "   0: " + local + " " + remote + " 01 00000000:00000000 00:00000000 00000000  " + uid + "        0 12345 1 0000000000000000 100 0 0 10 0\n"
}

func TestPeerUID(t *testing.T) {
	t.Parallel()
	peer := netip.MustParseAddrPort("127.0.0.1:50000") // 0xC350
	srv := netip.MustParseAddrPort("127.0.0.1:8080")   // 0x1F90
	peerRow := procRow("0100007F:C350", "0100007F:1F90", "1001")
	srvRow := procRow("0100007F:1F90", "0100007F:C350", "1000")

	tests := []struct {
		name    string
		table   string
		wantUID uint32
		wantErr bool
	}{
		{"peer row", procHeader + srvRow + peerRow, 1001, false},
		{"only the server-side row is refused", procHeader + srvRow, 0, true},
		{"empty table", procHeader, 0, true},
		{"no table", "", 0, true},
		{"rows with different uids", procHeader + peerRow + procRow("0100007F:C350", "0100007F:1F90", "0"), 0, true},
		{"time-wait row (uid 0, inode 0)", procHeader + strings.Replace(strings.Replace(peerRow, " 01 ", " 06 ", 1), "12345", "0", 1), 0, true},
		{"not established", procHeader + strings.Replace(peerRow, " 01 ", " 0A ", 1), 0, true},
		{"bad uid", procHeader + procRow("0100007F:C350", "0100007F:1F90", "x"), 0, true},
		{"short and garbage lines", procHeader + "garbage\n\n1: zz:zz yy:yy\n" + peerRow, 1001, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			uid, err := peerUID(strings.NewReader(tc.table), peer, srv)
			if (err != nil) != tc.wantErr || uid != tc.wantUID {
				t.Fatalf("peerUID = %d, %v; want %d, err %v", uid, err, tc.wantUID, tc.wantErr)
			}
		})
	}
}

func TestParseProcAddrIPv6(t *testing.T) {
	t.Parallel()
	// ::1 as /proc/net/tcp6 prints it on a little-endian host.
	got, err := parseProcAddr("00000000000000000000000001000000:0050")
	if err != nil || got != netip.MustParseAddrPort("[::1]:80") {
		t.Fatalf("parseProcAddr = %v, %v", got, err)
	}
	for _, bad := range []string{"", "0100007F", "0100007F:ZZ", "01:50", "0100007F:10000"} {
		if _, err := parseProcAddr(bad); err == nil {
			t.Errorf("parseProcAddr(%q) accepted", bad)
		}
	}
}

// TestSameUserLive connects to a real listener: the client is this
// process, so the real /proc/net/tcp row carries our uid, and a peer check
// from the other direction finds the server-side row, which is also ours;
// the directional match is covered by TestPeerUID.
func TestSameUserLive(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("no /proc/net/tcp")
	}
	ln, err := ListenLoopback(t.Context(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if c != nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	c := dial(t, ln.Port())
	defer func() { _ = c.Close() }()
	if err := <-accepted; err != nil {
		t.Fatalf("a same-uid connection was refused: %v", err)
	}
}
