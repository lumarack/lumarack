package auth

import "errors"

// Sentinel errors. None of them carries a password, token or hash.
var (
	// ErrInvalidCredentials is returned for an unknown user and a wrong
	// password alike.
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrSessionInvalid is returned for an unknown, expired or malformed
	// session token alike.
	ErrSessionInvalid   = errors.New("session is invalid or expired")
	ErrInvalidUsername  = errors.New("username must be 1 to 64 letters, digits, '.', '_' or '-'")
	ErrUsernameTaken    = errors.New("username is taken")
	ErrWeakPassword     = errors.New("password is too short")
	ErrPasswordTooLong  = errors.New("password is too long")
	ErrNotFound         = errors.New("user not found")
	ErrInvalidPolicy    = errors.New("session policy is out of bounds")
	ErrSetupDone        = errors.New("setup is already complete")
	ErrInvalidSetupCode = errors.New("setup token is invalid")
	// ErrNotAudited: the action took effect but its audit event could not
	// be written. Logout returns it: a session always ends.
	ErrNotAudited = errors.New("audit event not written")
)

// errInvalidHash marks a stored password hash that is malformed or outside
// the accepted parameters; it never verifies.
var errInvalidHash = errors.New("invalid password hash")
