//nolint:gosec // G115: resource types and IDs are 16-bit by format.
package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

var errBadResources = errors.New("the resource section is malformed")

// readResources returns an executable's resources by type and ID, taking
// the first language of each. Named entries are skipped.
func readResources(path string) (map[uint16]map[uint16][]byte, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening the executable: %w", err)
	}
	defer func() { _ = f.Close() }()
	var rva uint32
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		rva = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
	case *pe.OptionalHeader64:
		rva = h.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress
	}
	if rva == 0 {
		return nil, errors.New("it has no resources: no icon")
	}
	var sec []byte
	var base uint32
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			if sec, err = s.Data(); err != nil {
				return nil, fmt.Errorf("reading the resources: %w", err)
			}
			base = s.VirtualAddress
		}
	}
	start := int(rva - base)
	if start < 0 || start >= len(sec) {
		return nil, errBadResources
	}

	le := binary.LittleEndian
	// entries are a directory's ID entries: ID and offset from start.
	entries := func(at uint32) ([][2]uint32, error) {
		o := start + int(at&^(1<<31))
		if o < 0 || o+16 > len(sec) {
			return nil, errBadResources
		}
		named, ids := int(le.Uint16(sec[o+12:])), int(le.Uint16(sec[o+14:]))
		first := o + 16 + 8*named
		if ids > 4096 || first+8*ids > len(sec) {
			return nil, errBadResources
		}
		out := make([][2]uint32, ids)
		for i := range ids {
			out[i] = [2]uint32{le.Uint32(sec[first+8*i:]), le.Uint32(sec[first+8*i+4:])}
		}
		return out, nil
	}
	out := map[uint16]map[uint16][]byte{}
	types, err := entries(0)
	if err != nil {
		return nil, err
	}
	for _, t := range types {
		ids, err := entries(t[1])
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			langs, err := entries(id[1])
			if err != nil || len(langs) == 0 {
				// A named-only language level is not one we write.
				return nil, errBadResources
			}
			e := start + int(langs[0][1])
			if e < 0 || e+16 > len(sec) {
				return nil, errBadResources
			}
			at, size := int(le.Uint32(sec[e:])-base), int(le.Uint32(sec[e+4:]))
			if at < 0 || size < 0 || at > len(sec) || size > len(sec)-at {
				return nil, errBadResources
			}
			if out[uint16(t[0])] == nil {
				out[uint16(t[0])] = map[uint16][]byte{}
			}
			out[uint16(t[0])][uint16(id[0])] = sec[at : at+size]
		}
	}
	return out, nil
}

// checkExe fails unless the executable's icon (the lowest group, the one
// Windows shows) holds every image of ico. With app, the group must have
// the ID the window loads. With a version, the version information must
// name it.
func checkExe(path string, ico []byte, version string, app bool) error {
	want, err := parseICO(ico)
	if err != nil {
		return err
	}
	res, err := readResources(path)
	if err != nil {
		return err
	}
	groups := res[rtGroupIcon]
	if len(groups) == 0 {
		return errors.New("it has no icon")
	}
	var first []uint16
	for id := range groups {
		first = append(first, id)
	}
	slices.Sort(first)
	if app && first[0] != appIconID {
		return fmt.Errorf("its icon has ID %d, not %d: the window would show none", first[0], appIconID)
	}
	group := groups[first[0]]
	le := binary.LittleEndian
	if len(group) < 6 || len(group) < 6+14*int(le.Uint16(group[4:])) {
		return errBadResources
	}
	var have [][]byte
	for i := range int(le.Uint16(group[4:])) {
		have = append(have, res[rtIcon][le.Uint16(group[6+14*i+12:])])
	}
	for _, m := range want {
		if !slices.ContainsFunc(have, func(b []byte) bool { return bytes.Equal(b, m.data) }) {
			return fmt.Errorf("its icon lacks the %dpx image of the source icon", m.size)
		}
	}
	if version == "" {
		return nil
	}
	// The string's key and value, as versionNode lays them out: UTF-16,
	// the value on the next 4-byte boundary.
	for _, info := range res[rtVersion] {
		key := utf16z("ProductVersion")
		i := bytes.Index(info, key)
		if i < 0 {
			continue
		}
		v := (i + len(key) + 3) &^ 3
		if v < len(info) && bytes.HasPrefix(info[v:], utf16z(version)) {
			return nil
		}
	}
	return fmt.Errorf("its version information does not name version %s", version)
}
