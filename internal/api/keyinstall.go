package api

import (
	"errors"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// keyPlanJSON is what installing a key on an endpoint would do. Profile is
// the login that is used to do it, without its secret.
type keyPlanJSON struct {
	Username string     `json:"username"`
	AnyUser  bool       `json:"anyUser"`
	Profile  keyUseJSON `json:"profile"`
	Host     string     `json:"host"`
	Address  string     `json:"address"`
	Port     int        `json:"port"`
	Jumps    int        `json:"jumps"`
	Prod     bool       `json:"prod"`
}

type keyUseJSON struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	SecretType string `json:"secretType"`
}

// keyInstalledJSON answers an installation: what happened to the file, and
// what the host said to the key.
type keyInstalledJSON struct {
	State       string        `json:"state"`
	Fingerprint string        `json:"fingerprint"`
	Test        loginTestJSON `json:"test"`
}

// planKey previews a key installation. It opens no connection.
func (h *loginHandlers) planKey(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	p, err := h.logins.PlanKeyInstall(r.Context(), actor(r), ws, hostID, epID)
	if err != nil {
		h.keyInstallError(w, "previewing a key installation", err)
		return
	}
	writeJSON(w, http.StatusOK, keyPlanJSON{Username: p.Username, AnyUser: p.AnyUser,
		Profile: keyUseJSON{ID: p.Profile.ID, Name: p.Profile.Name, SecretType: string(p.Profile.SecretType)},
		Host:    p.HostName, Address: p.Address, Port: p.Port, Jumps: p.Jumps, Prod: p.Prod})
}

// installKey adds the public key of a stored profile to the host's login user
// and tries it (R0.14, T180, T181). The host's login in Lumarack does not
// change here.
func (h *loginHandlers) installKey(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body struct {
		ProfileID string `json:"profileId"`
		// Username is the login user the preview showed.
		Username string `json:"username"`
		// Confirm is "prod" for a host in prod.
		Confirm string `json:"confirm"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.ProfileID == "" || len(body.ProfileID) > maxPathID || body.Username == "" || len(body.Username) > maxPathID ||
		body.Confirm != "" && body.Confirm != envProd {
		writeError(w, http.StatusBadRequest, "Choose a key credential first.")
		return
	}
	done, ok := h.takeTest(w, actor(r), ws, epID, string(credential.KindSSH), body.Username)
	if !ok {
		return
	}
	var out sshx.KeyInstalled
	var err error
	// Either login may have been refused.
	defer func() { done(errors.Join(err, out.Test)) }()
	out, err = h.logins.InstallKey(r.Context(), actor(r), ws, hostID, epID,
		sshx.KeyInstall{ProfileID: body.ProfileID, Username: body.Username, ProdConfirmed: body.Confirm == envProd})
	if err != nil {
		h.keyInstallError(w, "installing a key", err)
		return
	}
	test, known := testResult(out.Test)
	if !known || errors.Is(out.Test, sshx.ErrNotAudited) {
		h.logger.Error("testing an installed key", "err", out.Test)
	}
	if !known {
		test = loginTestJSON{loginUnclear, "The key could not be tried on a new connection. Test it before you use it for this host."}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, keyInstalledJSON{State: out.State, Fingerprint: out.Fingerprint, Test: test})
}

// keyInstallError answers a refusal. A message says so when the key was, or
// may have been, added.
func (h *loginHandlers) keyInstallError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, sshx.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	for _, c := range []struct {
		err       error
		status    int
		code, msg string
	}{
		{sshx.ErrKeyUnrecorded, http.StatusInternalServerError, "unrecorded", "The key was added to the host, but this could not be recorded in the audit log. Check the server log."},
		{sshx.ErrKeyTooSlow, http.StatusGatewayTimeout, "timeout", "The host answered too slowly. The key was not added. Try again."},
		{sshx.ErrKeyProd, http.StatusConflict, "prod_unconfirmed", "This is a prod host. Confirm it first."},
		{sshx.ErrKeyLoginChanged, http.StatusConflict, "login_changed", "The host's login changed meanwhile, so the key was not added. Look at the preview again."},
		{sshx.ErrKeyProfile, http.StatusConflict, "key_profile", "This credential is not an SSH private key for the host's login user."},
		{sshx.ErrKeyHome, http.StatusConflict, "home", "The login has no usable home directory on this host. Keys can be installed on Linux and Unix hosts only. The key was not added."},
		{sshx.ErrKeyUnsafe, http.StatusConflict, "unsafe", "The home directory, .ssh or authorized_keys is a link, belongs to another user, can be written by others or was just changed. The key was not added. Check it on the host."},
		{sshx.ErrKeyFileTooLarge, http.StatusConflict, "too_large", "The authorized_keys file is larger than 1 MiB. The key was not added."},
		{sshx.ErrKeyWrite, http.StatusBadGateway, "write", "The host did not let this login change its authorized_keys file. The key was not added."},
		{sshx.ErrKeyUnverified, http.StatusBadGateway, "unverified", "The file could not be checked after the change. Look at ~/.ssh/authorized_keys on the host. The host's login in Lumarack did not change."},
		{sshx.ErrSFTPRefused, http.StatusBadGateway, "sftp_refused", "The host does not offer SFTP, which is needed to install a key. The key was not added."},
		{login.ErrNoTester, http.StatusBadRequest, "unsupported", "Keys cannot be installed here."},
	} {
		if errors.Is(err, c.err) {
			writeJSON(w, c.status, map[string]string{"error": c.msg, "code": c.code})
			return
		}
	}
	status, code, msg := remoteRefusal(err)
	if code == "internal" {
		h.logger.Error(doing, "err", err)
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
