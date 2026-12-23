# Directory sign-in and roles for groups

Users can sign in with the password they have in Active Directory or another LDAP directory, and groups can give roles. Both belong to the server. In the desktop app, choose "Account in the server's directory" when you sign in to a team server, or sign in with the browser.

Lumarack never writes to the directory and never stores a user's directory password.

## Before you start

- **Keep one instance admin with a Lumarack password and two-factor login.** Sign-in with a service account needs the vault to be unsealed, and any directory can be down. This admin gets you in then. Lumarack does not let you disable or demote the last one.
- **The connection is always encrypted** with LDAPS or StartTLS, and the certificate is always checked. If your directory has a certificate from your own CA, have the CA's certificate ready in PEM form. There is no setting to skip the check.
- **Use the name in the certificate** as the server address, not an IP address the certificate does not contain.

## Setting it up

Administration, *Directory (LDAP, Active Directory)*, *Set up a directory*. *Test* tries what is in the form without saving it, and names the step that fails. Give a user there to see whether they are found and how many groups are read.

### Active Directory

1. Create a normal domain user for Lumarack, such as `lumarack@example.com`, with a long password. It needs no admin rights: a domain user may read users and groups. If your domain is hardened, it must be able to read `objectGUID`, `sAMAccountName`, `userPrincipalName`, `userAccountControl`, `accountExpires` and `tokenGroups` of the users who sign in. For `tokenGroups`, membership in *Windows Authorization Access Group* is usually what is missing.
2. Kind *Active Directory*, servers such as `dc1.example.com:636` (LDAPS). List a second domain controller as well.
3. Service account `lumarack@example.com`, base DN `dc=example,dc=com`.
4. To let in only some people, set the filter, for example `(memberOf=cn=lumarack-users,ou=groups,dc=example,dc=com)`. This filter sees direct members only. For nested groups use `(memberOf:1.2.840.113556.1.4.1941:=cn=lumarack-users,ou=groups,dc=example,dc=com)`.

Users type their account name (`ada`) or their user principal name (`ada@example.com`). `EXAMPLE\ada` is not accepted.

**Without a service account:** choose *With the user's own sign-in* and give the domain. Nobody can be asked about a user later, so a session then lasts one hour at most, and somebody disabled in the directory may work that long. Names can hold only Latin letters then.

### OpenLDAP and others

1. Create an entry for Lumarack with a password, and let it read the users and groups, including the operational attribute `entryUUID`. It does not need to read `userPassword`.
2. Kind *OpenLDAP or another LDAP directory*, the entry's full DN as the service account, the base DN of the users, and the attribute with the user name (`uid` if left empty).
3. Groups may be `groupOfNames`, `groupOfUniqueNames` or `posixGroup`, also inside each other. If they live elsewhere, give their base DN.

A user counts as closed when the password policy locked them for good (`pwdAccountLockedTime` is `000001010000Z`), `nsAccountLock` is true or `shadowExpire` has passed. The service account must be able to read these attributes: one it cannot see looks the same as one that is not set. Your directory may have another way to mark leavers. Exclude them with the filter then, for example `(!(employeeType=former))`.

### Keycloak with Active Directory behind it

If Keycloak already reads your directory, use single sign-on (`CONFIGURATION.md`) instead of a second connection. To give roles by group:

1. In the client's dedicated scope, add a mapper *Group Membership* with the claim name `groups`, *Add to ID token* on.
2. Set `groups_claim: groups` for the provider in Lumarack's configuration file and restart.
3. Under *Roles for groups*, enter the group exactly as Keycloak sends it. With *Full group path* on, that is `/ops`.

Keycloak sends only the groups a user is a direct member of in Keycloak. For groups nested in Active Directory, set the *User Groups Retrieve Strategy* of the LDAP group mapper in Keycloak to the recursive one.

## Who gets an account

An account belongs to a user's stable ID in the directory (`objectGUID` or `entryUUID`). A renamed user keeps their account. Somebody who gets the name of a leaver does not get the leaver's account, and a Lumarack account with the same name is never taken over. There are three ways:

- **An admin links a user:** Administration, *Users and sign-in*, *Link*, then find them by name.
- **Users link themselves** on their account page, with their Lumarack password (and code) and their directory password.
- **Accounts are created at the first sign-in**, if you turn that on. A new account has no access until it gets a role. Names that are taken or that Lumarack does not allow are refused; link those by hand. At most 50 accounts are created per hour.

Two-factor login works as for other accounts: the user sets it up on the account page, and a workspace can require it.

## Roles for groups

Administration, *Roles for groups*. A group can be viewer, operator or admin of a workspace, viewer or operator of one folder, or instance admin.

- The higher right counts when a user has one by hand and one through a group. Taking away one leaves the other. The member list of a workspace and the user list say through which group somebody has a right.
- *Instance admin* asks for a confirmation. Whoever can add members to that group can make themself an instance admin here.
- Folders can be chosen only in workspaces you are a member of yourself.
- "Run commands on many hosts" given for a folder does not extend to the rest of a workspace where the user is an operator.
- A group is remembered by its ID in the directory, so renaming it changes nothing. A single sign-on group is remembered by the text the provider sends: rename it there, and the role is gone.
- A role belongs to the directory or provider it was made for. After you remove the directory, or give a provider another issuer, the list shows the old roles as not in use, and nobody has them any more. Make them again if the new one's groups should have them.

## How soon changes arrive

| Change in the directory | Effect here |
| --- | --- |
| User disabled, expired, deleted or no longer matched by the filter | Signed out within about 5 minutes |
| User added to or removed from a group | Role follows within about 5 minutes; at once after a change under *Roles for groups* |
| Account locked after wrong passwords, or password changed | New sign-ins are refused; an open session goes on |
| Directory does not answer, or the vault is sealed | No new sign-ins; open sessions end after about half an hour |
| Without a service account | All of this at the end of the session, one hour at most |
| User who also has a Lumarack password, signed in with that | Roles by group follow the directory as above. Disabling them there does not end this session or that password: disable them in Lumarack too |

Single sign-on is different: the provider is asked only at sign-in. Groups from it are applied then and hold until the session ends, 12 hours at most. To end access at once, disable the user under *Users and sign-in*.

## Wrong passwords and lockout

After three wrong passwords for a user (you can change the number), Lumarack stops asking the directory about them for 30 minutes. Without a service account Lumarack cannot tell that `ada` and `ada.lovelace@example.com` are one account, so each name gets half of that number, rounded up: with 3, four wrong passwords can reach the directory through both names. Let the directory's lockout begin at five or more then. Keep the number lower than the directory's own lockout, so that nobody can lock accounts from Lumarack's sign-in page. The count starts again when the server restarts. The service account is protected the same way: after three refusals Lumarack waits.

## When it does not work

The sign-in page never says whether a user exists. The reason is in the audit log, action `auth.directory_login`: `unknown_user`, `wrong_password`, `paused`, `not_linked`, `username_not_usable`, `name_not_supported`, `incomplete` (the service account cannot read what decides about the user), `too_many_new_users` or `disabled_here`. A user who has to change their password first is refused as `wrong_password`, because the directory refuses them until then.

Removing the directory signs its users out. A directory you set up afterwards counts as a new one, even with the same address: link the accounts again.

## What was tested

OpenLDAP 2.6.10 and a Samba 4.19.5 Active Directory domain controller: LDAPS and StartTLS, nested groups, disabling, renaming, linking, two-factor login, wrong passwords and the test page. **It was not tested against Microsoft's own Active Directory**, nor with several domains in a forest. Referrals to other domains are not followed, so users of another domain are not found.
