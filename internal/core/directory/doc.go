// Package directory signs users in with the password they have in an LDAP
// directory or Active Directory (R0.13, T163 to T170).
//
// The user is searched for with a service account, or, in Active Directory
// without one, by binding with their user principal name, and the password
// is checked by one bind as the entry found. An account here is linked to the
// entry's objectGUID or entryUUID, never to a name. While a session opened
// this way lives, the service account asks every few minutes whether the
// entry is still there and enabled, and which groups it is in.
//
// Every connection uses TLS with a verified certificate, no referral is
// followed, and only simple binds are made: the NTLM and GSSAPI code that the
// LDAP library brings along is never called.
package directory
