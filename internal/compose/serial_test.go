package compose

import (
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/desktop"
)

func TestSerial(t *testing.T) {
	t.Parallel()
	if _, err := Serial(SerialConfig{}); err == nil {
		t.Fatal("built without dependencies")
	}
	if _, err := Serial(SerialConfig{Audit: &audit.Log{}, Authz: &rbac.Service{}}); err == nil {
		t.Fatal("built without a backend")
	}
	s, err := Serial(SerialConfig{Audit: &audit.Log{}, Authz: &rbac.Service{}, Backend: desktop.NewSerialBackend()})
	if err != nil || s == nil {
		t.Fatalf("Serial = %v, %v", s, err)
	}
}
