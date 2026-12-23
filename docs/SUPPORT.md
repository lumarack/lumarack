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
- **Auto-login: experimental, off by default.** There are drivers for iDRAC8, iDRAC9, iLO 5 and 6 and Supermicro X11 to X13. They were written from published descriptions, and **no real card has been tried**. A member who may manage credentials turns it on for one address at a time (edit the host's BMC address, **Log in to the panel by itself**). Then Lumarack sends the stored BMC login once when a panel opens, after the certificate check, and the users of a host share that session. If the login fails or the card is another one than expected, the panel opens with the BMC's own login page, as it does with the switch off. There the user logs in with a BMC account they know, and that login stays in their own proxy session. So "operators never see the BMC password" holds only where the driver works for your card; otherwise give operators their own BMC accounts. [CAPTURE.md](CAPTURE.md) says how to help with a recording.
- **HTML5 KVM: relayed, unverified.** The proxy relays the console's WebSocket connections with origin checks and size and idle bounds. It has not been run against a real console. The console of an iDRAC8 uses port 5900, which Lumarack does not pass on. The one-console-per-BMC lock (a second user sees "console in use") applies only where the experimental login is on.
- **Redfish status and power: standard Redfish.** Power state, health, temperatures, fans and alerts are polled through the DMTF Redfish standard (`/redfish/v1` Systems, Chassis, Thermal or ThermalSubsystem) with a credential profile from the vault, over the pinned connection. Power actions (`On`, `GracefulShutdown`, `ForceOff`, `GracefulRestart`) use `ComputerSystem.Reset`, only with values the BMC lists as allowed. This needs no vendor driver, but vendor differences have only been tested against a simulated Redfish service, not real cards. iDRAC8's Redfish is older and partial; expect fewer readings there.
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

- **Automatic login to BMC panels** with a real iDRAC, iLO or Supermicro board.
- **Virtual media** on any BMC (see above).
- **Serial console** with a real adapter and console device.
- **Linux desktop isolation**: the manual checklist in [T10.4](tasks/T10.4-desktop-macos-linux.md).
- **Single sign-on** with anything but Keycloak (Entra ID, Google Workspace, Authentik), and, with any provider, a login that passes `required_acr` with a real second factor.
- **Runbooks, Run command, MultiExec, host statistics and Telnet** on real hosts.
- **Windows desktop** manual checks.

Also: the Windows installer is not Authenticode-signed, the Linux packages are not GPG-signed (both are covered by the release's signed `checksums.txt`), and there is no macOS desktop app.

## Not supported

Controllers whose console needs Java (iDRAC7, older iLO 4, Supermicro X9 and X10) are not supported in v1.0. Their web panels may still open through the proxy, and Redfish status works where the firmware offers it, but nothing is promised for them.

## Help us test

If you have one of the cards above and can help with a recording ([CAPTURE.md](CAPTURE.md)) or with the acceptance test, open an issue. Never attach raw recordings, logs or screenshots that hold passwords, session cookies or addresses you do not want public; we will tell you how to share them privately.
