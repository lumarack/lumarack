// Package localterm runs shells of the computer the desktop app runs on
// (R0.11, T111–T118). Everything that can start a process is in files with
// the desktop build tag, and only internal/desktopapp imports the package, so
// the server binary holds no local shell (TestServerHasNoLocalShell).
package localterm
