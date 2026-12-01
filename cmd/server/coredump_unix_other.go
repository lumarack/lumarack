//go:build unix && !linux

package main

func setNotDumpable() error { return nil }
