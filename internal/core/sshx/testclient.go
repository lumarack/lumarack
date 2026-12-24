package sshx

// NewTestClient is a client without a connection, for tests of packages that
// hold one behind an interface. Nothing can run on it.
func NewTestClient(id string) *Client { return &Client{ID: id} }
