# The pictures in the README

They show a real Lumarack with invented hosts. The names are made up, and the addresses are from the ranges kept for documentation (RFC 5737). Nothing on a network is contacted: the demo server is Lumarack built with another dialler (`go build -overlay`), which brings every SSH connection to a small program on the same computer that plays all hosts. The source does not change, and Lumarack itself has no switch for it.

You need Go, Node 22 or later, and an installed Chrome, Chromium or Edge. Nothing else is downloaded, and your own browser profile is not used.

Run these in the repository, each server in a terminal of its own. Use a new, empty data folder, never the one of a Lumarack you work with.

1. Build the page and the demo server:

   ```sh
   make web
   go run ./tools/demo build -o bin/lumarack-demo     # on Windows: bin/lumarack-demo.exe
   ```

2. Start the invented hosts. They listen on `127.0.0.1:2222` only, and take this password as login and for sudo:

   ```sh
   go run ./tools/demo hosts -password demo-pw
   ```

3. Start the demo server and copy the setup token it prints:

   ```sh
   bin/lumarack-demo --listen 127.0.0.1:18443 --data-dir bin/demo-data
   ```

4. Fill it with the example hosts. It takes about a minute, because Lumarack fetches at most 10 host keys a minute:

   ```sh
   go run ./tools/demo seed -url http://127.0.0.1:18443 -token <setup token> -ssh deploy:demo-pw -save bin/demo.json
   ```

5. Wait about 8 minutes, so that the background checks have looked at each host twice. Then take the pictures:

   ```sh
   node tools/demo/shots.mjs bin/demo.json docs/images
   ```

   A name at the end takes only the pictures that begin with it, such as `cron`. If the browser is not found, set `BROWSER` to its program.

6. Look at each picture before you commit it, then stop both programs and delete `bin/demo-data` and `bin/demo.json`.

`go run ./tools/demo seed … -hosts 1000` adds that many hosts, for measuring.
