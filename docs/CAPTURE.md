# Record a BMC panel for a login driver

Lumarack's login drivers for iDRAC, iLO and Supermicro were written from published descriptions. A recording from a real card shows whether they are right. This guide makes one and removes the private parts on your computer. You need Chrome or Edge, the `lumarack` program from a release archive, and about 15 minutes.

**The recording itself is secret.** It can hold the password you type and an open session. Never share it, attach it to an issue or put it in the repository. Only the result of step 3 is meant for others, after you have read it.

## 1. Prepare

1. On the BMC, create a **local account for this recording only**, with administrator rights and a password you use nowhere else. You delete it at the end.
2. Note the model and the firmware version.
3. Open a private window, go straight to the BMC's address (not through Lumarack), and accept the certificate. Do not log in yet.
4. Open the developer tools (F12), tab **Network**. Tick **Preserve log** and **Disable cache**.

## 2. Record

Take one step after the other and wait until the page is complete:

1. Reload the login page.
2. Log in once with a **wrong** password. Once only, so that the BMC locks nothing.
3. Log in with the right password. Wait for the main page.
4. Open two or three pages, such as sensors, logs and power. Change nothing.
5. Leave it alone for two minutes, so that the panel's own regular requests are recorded.
6. Open the HTML5 console. Wait 10 seconds, press Shift once, and close it. If it opens in a new window, open the developer tools there first and record that window in the same way, as a second file.
7. Log out.

Save with the arrow symbol in the Network tab, **Export HAR (sanitized)**, outside any folder that is synchronised or shared. This export leaves out the cookies. That is enough in most cases. The other export, with sensitive data, also holds the open session; the command in step 3 can then say where the session's value turns up again. Use it only if you were asked to, and only after logging out.

Then delete the account from step 1.1 on the BMC.

## 3. Remove the private parts

```
lumarack capture bmc.har bmc.txt
```

The command works on your computer only and sends nothing. It writes a new text file: the order of the requests, the names of pages, fields, headers and cookies, and what kind of value stood in each. The values themselves are left out, and so are pages, scripts and console data. `V1`, `V2` and so on mark the same value in different places, which is what a driver needs to know.

It prints what it removed. It cannot recognise everything. Names are kept when they look like a part of the panel, so a user name, or a short or word-like token, in a path or as the name of a field could remain. **Read the whole result** and look for:

- your user name, host names, domains, people and places
- passwords and tokens, or parts of them, in paths and names
- IP and MAC addresses, serial numbers and service tags
- anything you would not put on a public page

Replace what you find by hand.

## 4. Hand it over

Open an issue with the result, the model and the firmware version. Then delete the recording.

## Try the driver

You can also try the driver directly. In Lumarack, edit the host's BMC address, choose the driver and turn on **Log in to the panel by itself (experimental)**. Useful to know: does the panel open without a login page, does the console work, does the BMC list one session for two users, and is that session gone two minutes after the last panel was closed? If something fails, the server's log names the path without any secret.
