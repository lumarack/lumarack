package redfish

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/lumarack/lumarack/internal/core/credential"
)

// ResetTypes are the only ComputerSystem.Reset values Lumarack sends
// (T5.1 Decision 6).
var ResetTypes = []string{"On", "GracefulShutdown", "ForceOff", "GracefulRestart"}

// ValidResetType reports whether v is one of ResetTypes.
func ValidResetType(v string) bool { return slices.Contains(ResetTypes, v) }

// systemID is the shape of a System's short ID.
var systemID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidSystemID reports whether s can name a System: its short ID.
func ValidSystemID(s string) bool { return systemID.MatchString(s) }

// Power states and health values. Anything a BMC sends outside them is
// stored as Unknown.
const (
	Unknown = ""

	PowerOn          = "On"
	PowerOff         = "Off"
	PowerPoweringOn  = "PoweringOn"
	PowerPoweringOff = "PoweringOff"
	PowerPaused      = "Paused"

	HealthOK       = "OK"
	HealthWarning  = "Warning"
	HealthCritical = "Critical"
)

// Errors a Reader returns. They hold no BMC text.
var (
	// ErrNoProfile: the host resolves no BMC credential profile, or not
	// the one the caller named.
	ErrNoProfile = errors.New("the host has no BMC credential profile for Redfish")
	// ErrCredential: the profile is unreadable or not a password.
	ErrCredential = errors.New("the BMC credential profile cannot be used for Redfish")
	// ErrPin: the endpoint has no confirmed pin, or its device no longer
	// matches it (G7, T44).
	ErrPin = errors.New("the endpoint's certificate is not confirmed")
	// ErrPinUnconfirmed: the endpoint has no confirmed pin (PinReader).
	ErrPinUnconfirmed = errors.New("the endpoint's certificate is not confirmed yet")
	// ErrPinChanged: the endpoint's device showed another certificate
	// since its pin was confirmed (PinReader).
	ErrPinChanged = errors.New("the endpoint's certificate changed")
	// ErrNotBMC: the endpoint is missing or not a BMC.
	ErrNotBMC = errors.New("the endpoint is not a BMC")
	// ErrAuth: the BMC refused the credential (401 or 403).
	ErrAuth = errors.New("the BMC refused the credential")
	// ErrUnasked: the BMC shows its systems without a login, so a test says
	// nothing about one.
	ErrUnasked = errors.New("the BMC did not ask for the login")
	// ErrTestUnclear: a test sent its login and got no answer to it. It
	// comes with the error that ended the test.
	ErrTestUnclear = errors.New("the BMC did not say whether the login is right")
	// ErrNoRedfish: the BMC serves no Redfish service root.
	ErrNoRedfish = errors.New("the BMC does not serve Redfish")
	// ErrUnreachable: the connection failed.
	ErrUnreachable = errors.New("the BMC could not be reached")
	// ErrTimeout: the BMC did not answer in time.
	ErrTimeout = errors.New("the BMC did not answer in time")
	// ErrInvalid: an answer broke a bound or was malformed (T30).
	ErrInvalid = errors.New("the BMC's answer was invalid")
	// ErrBMC: the BMC answered with an unexpected status.
	ErrBMC = errors.New("the BMC answered with an error")
	// ErrNotAllowed: the BMC does not offer the reset type, or the
	// system or reset type is not valid.
	ErrNotAllowed = errors.New("the reset type is not allowed for this system")
	// ErrResetRefused: the BMC refused the reset.
	ErrResetRefused = errors.New("the BMC refused the reset")
)

// ErrNewAddress is an ErrCredential: nobody confirmed that the BMC's saved
// password may go to its address (T211).
var ErrNewAddress = fmt.Errorf("nobody confirmed the BMC's address for the saved password: %w", ErrCredential)

// Target names a BMC endpoint. Fingerprint and ProfileID are what the
// collector keyed it by; Collect refuses when they are no longer current.
// Reset uses only the IDs, and the current pin and profile.
type Target struct {
	WorkspaceID, HostID, EndpointID string
	Fingerprint, ProfileID          string
}

// Condition is an active alert (Redfish Status.Conditions).
type Condition struct {
	Severity  string `json:"severity"`
	MessageID string `json:"message_id"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// Reading is one temperature or fan. Value is nil when the BMC gave none
// or one out of range.
type Reading struct {
	Name   string   `json:"name"`
	Value  *float64 `json:"value"`
	Units  string   `json:"units"`
	Health string   `json:"health"`
}

// System is one ComputerSystem. ID is the last segment of its path.
// ResetTypes are those of ResetTypes the BMC offers.
type System struct {
	ID           string      `json:"id"`
	PowerState   string      `json:"power_state"`
	Health       string      `json:"health"`
	HealthRollup string      `json:"health_rollup"`
	Conditions   []Condition `json:"conditions"`
	ResetTypes   []string    `json:"allowed_reset_types,omitempty"`
}

// Chassis is one Chassis with its thermal readings.
type Chassis struct {
	ID           string      `json:"id"`
	Health       string      `json:"health"`
	HealthRollup string      `json:"health_rollup"`
	Conditions   []Condition `json:"conditions"`
	Temperatures []Reading   `json:"temperatures"`
	Fans         []Reading   `json:"fans"`
}

// Snapshot is what one poll read. It holds no URL, header, body or
// credential. Dropped counts items cut by a bound or unreadable, and
// Skipped links that were not followed.
type Snapshot struct {
	Systems []System  `json:"systems"`
	Chassis []Chassis `json:"chassis"`
	Dropped int       `json:"dropped"`
	Skipped int       `json:"skipped"`
}

// Reader reads one BMC through Redfish. internal/bmc/redfish implements
// it, keeping net/http out of this package (AGENTS.md rule 1).
type Reader interface {
	// Collect polls t with no user present, over the collector's pinned
	// client and the host's own credential (T49).
	Collect(ctx context.Context, t Target) (Snapshot, error)
	// Reset sends ComputerSystem.Reset to system as actorID, over the
	// actor's own pinned client and credential. The caller checks power.
	// It returns the BMC profile it resolved for the host, once known, so
	// the caller's audit names it.
	Reset(ctx context.Context, actorID string, t Target, system, resetType string) (profileID string, err error)
}

// LoginTester tries a login that is not saved (R0.13, T157).
// internal/bmc/redfish implements it.
type LoginTester interface {
	// TestLogin reads the BMC's systems with login as actorID, over the
	// actor's own pinned client. It stops at the first refusal, so that one
	// test is one attempt.
	TestLogin(ctx context.Context, actorID string, t Target, login credential.Credential) error
}

// PinReader reads an endpoint's pin with no user present, for the
// collector. internal/bmc/redfish implements it.
type PinReader interface {
	// PinState returns the confirmed pin's fingerprint, or
	// ErrPinUnconfirmed, ErrPinChanged or ErrNotBMC.
	PinState(ctx context.Context, workspaceID, hostID, endpointID string) (string, error)
}
