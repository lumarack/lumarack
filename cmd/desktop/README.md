# cmd/desktop

The Lumarack desktop app for Windows (T8.D1, `docs/tasks/T8.D1-desktop-shell.md`): a Wails v2 window around WebView2 that serves the same frontend and API as the server, in process, with no network listener.

Build it on Windows (or cross-compile from any OS) after building the frontend:

```
make web
make desktop        # bin/lumarack-desktop.exe
```

`make desktop` runs `go build -tags desktop,production -ldflags "-H windowsgui"` with `GOOS=windows CGO_ENABLED=0`. Without both the `desktop` and `production` tags this package builds a stub (Wails turns devtools on in non-production builds) that only says how to build it, so `go build ./...` and `go test ./...` work everywhere.

The app keeps its data in `%LOCALAPPDATA%\Lumarack` (`--data-dir` overrides it) and needs the WebView2 Evergreen runtime, which ships with Windows 11 and current Windows 10. The binary is not signed and not released yet (T8.D5).
