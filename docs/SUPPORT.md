# Hardware support

What Lumarack does with each kind of management controller **today**, and what v1.0 aims for. This page is kept honest: a feature is "tested on hardware" only once the acceptance test (T6.3 in [PLAN.md](PLAN.md)) has passed on that card.

## Today

| Vendor | Controller | Panel through the proxy | Auto-login | HTML5 KVM | Redfish status and power | Tested on hardware |
| --- | --- | --- | --- | --- | --- | --- |
| Dell | iDRAC9 | Yes | Experimental (T4.4b) | Relayed, unverified | Standard Redfish | No |
| Dell | iDRAC8 | Yes | Experimental (T4.7) | No | Standard Redfish (partial on this card) | No |
| HPE | iLO 5 / iLO 6 | Yes | Experimental (T4.5) | Relayed, unverified | Standard Redfish | No |
| Supermicro | X11 / X12 / X13 | Yes | Experimental (T4.6) | Relayed, unverified | Standard Redfish | No |
| Generic | Any HTTPS panel | Yes | No | — | If the device offers Redfish | No |

What the columns mean right now:

- **Panel through the proxy: yes, on every HTTPS panel.** "Open panel" opens the BMC's web interface on its own host name (`<endpoint-id>.<bmc domain>`) through Lumarack's proxy, over a connection pinned to the certificate an admin confirmed. The user's browser never talks to the BMC directly, and BMC cookies stay on the server.
- **Auto-login: experimental, off by default.** There are drivers for iDRAC8, iDRAC9, iLO 5 and 6 and Supermicro X11 to X13. They were written from published descriptions. With 0.18 the maintainer tried an iDRAC 9 (firmware 7.00.00.183) and a Supermicro board (BMC firmware 01.04.03): Redfish status worked on the iDRAC, but no panel login did, neither by hand nor by Lumarack. 0.19 fixes the causes that were found. On the iDRAC 9 both logins now work, and so do both logins on an iDRAC 8. On the Supermicro board the panel works with the stored login; its first page stayed white until it was loaded again, and the correction of that was not tried on the board yet. No iLO was tried. A member who may manage credentials turns it on for one address at a time (edit the host's BMC address, **Log in to the panel by itself**). Then Lumarack sends the stored BMC login once when a panel opens, after the certificate check, and the users of a host share that session. If the login fails or the card is another one than expected, a page says why and offers **Try again**, **Log in by hand** and **Open directly**. By hand, the user logs in with a BMC account they know, and that login stays in their own proxy session. So "operators never see the BMC password" holds only where the driver works for your card; otherwise give operators their own BMC accounts. [CAPTURE.md](CAPTURE.md) says how to help with a recording.
- **HTML5 KVM: relayed, unverified.** The proxy relays the console's WebSocket connections with origin checks and size and idle bounds. On a real iDRAC 9 (firmware 7.00.00.183) the console opened with a stored login; no other real console was tried. The console of an iDRAC8 uses port 5900, which Lumarack does not pass on. The one-console-per-BMC lock (a second user sees "console in use") applies only where the experimental login is on.
- **Redfish status and power: standard Redfish.** Power state, health, temperatures, fans and alerts are polled through the DMTF Redfish standard (`/redfish/v1` Systems, Chassis, Thermal or ThermalSubsystem) with a credential profile from the vault, over the pinned connection. Power actions (`On`, `GracefulShutdown`, `ForceOff`, `GracefulRestart`) use `ComputerSystem.Reset`, only with values the BMC lists as allowed. **They are off by default** together with virtual media: a workspace admin turns on **BMC power actions and virtual media** for the workspace, a folder or a host. This needs no vendor driver, but vendor differences have only been tested against a simulated Redfish service, not real cards. iDRAC8's Redfish is older and partial; expect fewer readings there.
- **Virtual media: standard Redfish, not yet checked on hardware.** Mounting an image (from Lumarack's own library or a URL), a one-time boot from it and eject use the standard `VirtualMedia.InsertMedia` and `EjectMedia` actions and the System's `Boot` override, with the user's own BMC credential. They are tested against a simulated Redfish service only. Three vendor details are still open until the hardware check (T9.9c) runs on a real iDRAC9 or iLO 5/6: whether the boot override needs an `If-Match` header, whether `InsertMedia` accepts `Inserted` and `WriteProtected` (iLO 5 may want `Image` only), and whether `Cd` is the right boot target. Expect a "The BMC refused the virtual media action" error on a card that differs.
- **Discovery** recognises Redfish service roots, IPMI on UDP 623, vendor web pages and SSH banners on a scanned range. Its fingerprints are tested against simulated devices only.
- **Tested on hardware: no.** Every feature above is covered by automated tests against fakes in CI. None has passed the hardware acceptance test yet.

## v1.0 target

| Vendor | Controller | Auto-login | HTML5 KVM | Redfish |
| --- | --- | --- | --- | --- |
| Dell | iDRAC9 | Yes | Yes | Yes |
| Dell | iDRAC8 | Yes | Limited | Partial |
| HPE | iLO 5 / iLO 6 | Yes | Yes | Yes |
| Supermicro | X11 / X12 / X13 | Yes | Yes | Yes |
| Generic | Any HTTPS panel | No (proxy only) | — | If available |

v1.0 is released only when auto-login and KVM work on every card in this table (T6.3).

## Built but not tested on real hardware or hosts

These features exist and have automated tests, mostly against fakes, but nobody has yet checked them on the real thing:

- **Automatic login to BMC panels** with a real iLO. On one iDRAC 9, one iDRAC 8 and one Supermicro board it was tried briefly.
- **Virtual media** on any BMC (see above).
- **Alerts by email, Slack and Teams** with a real service: only local stand-ins got messages.
- **Updates** on Red Hat Enterprise Linux and SUSE Linux Enterprise: tried in containers of Fedora, Rocky Linux, openSUSE and Arch only.
- **Serial console** with a real adapter and console device.
- **Linux desktop** on a real GNOME desktop with Wayland: the short checklist in [T10.4](tasks/T10.4-desktop-macos-linux.md). It was tried on a virtual screen, and the isolation of its window is tested on every change.
- **Single sign-on** with anything but Keycloak (Entra ID, Google Workspace, Authentik).
- **Runbooks, Run command, MultiExec, host statistics and Telnet** on real hosts.
- **Windows desktop** manual checks.

Also: the Windows installer is not Authenticode-signed, the Linux packages are not GPG-signed (both are covered by the release's signed `checksums.txt`), and there is no macOS desktop app.

## Not supported

Controllers whose console needs Java (iDRAC7, older iLO 4, Supermicro X9 and X10) are not supported in v1.0. Their web panels may still open through the proxy, and Redfish status works where the firmware offers it, but nothing is promised for them.

## Acceptance test for a card (T6.3)

About 30 minutes for each card, on a lab server. Note vendor, model and firmware. A card is "tested on hardware" when every step passes, or is marked as not offered by the card.

| # | Do | Expected |
| --- | --- | --- |
| 1 | Add the host with its BMC address, compare the certificate's fingerprint with the card's own, confirm it | the pin is stored |
| 2 | **Open panel** with the experimental login off, log in by hand, click through three pages | the panel looks and works as it does directly |
| 3 | Store a BMC login for the host. Edit the BMC address, turn on **Log in to the panel by itself**, open the panel | you are logged in; the BMC's log shows **one** login |
| 4 | Change the stored password to a wrong one, open the panel once | a page that says the BMC refused the login; its log shows **one** failed login. Store the right one again |
| 5 | Open the HTML5 console, type, watch the screen for two minutes | works (not on an iDRAC8) |
| 6 | Open the console as a second Lumarack user | "console in use" |
| 7 | Leave the panel open for 40 minutes, go on; then close it | still logged in; after closing, the BMC lists no session that stays behind |
| 8 | Give the host a Redfish login, look at its details | power, health, temperatures and fans agree with the card's own page |
| 9 | **Never on a server in use.** Turn on BMC power actions for this host; graceful shutdown, power on, restart | the server does it; the state follows within a minute |
| 10 | Virtual media, iDRAC9 and iLO: the [check of T9.9c](tasks/T9.9-virtual-media.md#t99c-hardware-check) | see there |
| 11 | Discover devices on the card's address | vendor and kind are right |

If step 3 fails, the page says why, and the log has the path and status of the card's answer. The driver may not know this card. Please record it as [CAPTURE.md](CAPTURE.md) says and send the scrubbed file.

## Help us test

If you have one of the cards above and can help with a recording ([CAPTURE.md](CAPTURE.md)) or with the acceptance test, open an issue. Never attach raw recordings, logs or screenshots that hold passwords, session cookies or addresses you do not want public; we will tell you how to share them privately.
