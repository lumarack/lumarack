// Command winres gives the Windows desktop app its icon and version
// information, with the standard library only (no resource compiler):
//
//	winres icon  [-o assets/logo/lumarack.ico]
//	winres syso  -version 1.2.3 [-icon ...] -o cmd/desktop/rsrc_windows_amd64.syso
//	winres check [-app] [-version 1.2.3] [-icon ...] <file.exe>
//
// icon draws the source icon from the favicon's shapes; syso writes the
// object file the Go linker takes into lumarack-desktop.exe; check fails
// when a built executable does not carry that icon. Run from the repository
// root.
//
//nolint:gosec // G306, G703: a build tool; it reads and writes the public files it is told to.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
)

const defaultIcon = "assets/logo/lumarack.ico"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("want a command: icon, syso or check")
	}
	fs := flag.NewFlagSet("winres "+args[0], flag.ContinueOnError)
	icon := fs.String("icon", defaultIcon, "the source icon")
	switch args[0] {
	case "icon":
		out := fs.String("o", defaultIcon, "the file to write")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ico, err := encodeICO(iconSizes)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, ico, 0o644)
	case "syso":
		out := fs.String("o", "", "the .syso file to write")
		version := fs.String("version", "", "MAJOR.MINOR.PATCH[-PRERELEASE]")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("syso needs -o")
		}
		ico, err := os.ReadFile(*icon)
		if err != nil {
			return err
		}
		obj, err := buildSyso(ico, *version)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, obj, 0o644)
	case "check":
		app := fs.Bool("app", false, "also require the desktop app's icon ID")
		version := fs.String("version", "", "the version the executable must report")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("check needs one executable")
		}
		ico, err := os.ReadFile(*icon)
		if err != nil {
			return err
		}
		if err := checkExe(fs.Arg(0), ico, *version, *app); err != nil {
			return fmt.Errorf("%s: %w", fs.Arg(0), err)
		}
		fmt.Println("icon and resources ok:", fs.Arg(0))
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}
