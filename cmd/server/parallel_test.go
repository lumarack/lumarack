package main

import (
	"flag"
	"os"
	"strconv"
	"testing"
)

// maxParallel bounds the tests that run at once. These tests hash
// passphrases at the production Argon2id cost (64 MiB a run), and under the
// race detector one test per core of a large machine needed over 7 GB.
const maxParallel = 8

// TestMain lowers -test.parallel to maxParallel, unless it was given.
func TestMain(m *testing.M) {
	flag.Parse()
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "test.parallel" })
	if f := flag.Lookup("test.parallel"); !given && f != nil {
		if n, err := strconv.Atoi(f.Value.String()); err == nil && n > maxParallel {
			if err := f.Value.Set(strconv.Itoa(maxParallel)); err != nil {
				panic(err)
			}
		}
	}
	os.Exit(m.Run())
}
