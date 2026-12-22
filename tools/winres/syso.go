//nolint:gosec // G115: the counts and sizes are those of the source icon, far below the fields.
package main

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16

	// appIconID is IDI_APPLICATION: Wails loads the window class's icon,
	// which the title bar, taskbar and Alt+Tab show, from this resource.
	appIconID = 32512
	langEnUS  = 0x0409
)

type resource struct {
	typ, id uint16
	data    []byte
}

var semver = regexp.MustCompile(`^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})(-[0-9A-Za-z.-]+)?$`)

// quad is the numeric file version: MAJOR.MINOR.PATCH and 0.
func quad(version string) ([4]uint16, error) {
	var q [4]uint16
	m := semver.FindStringSubmatch(version)
	if m == nil {
		return q, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH[-PRERELEASE]", version)
	}
	for i := range 3 {
		n, err := strconv.ParseUint(m[i+1], 10, 16)
		if err != nil {
			return q, fmt.Errorf("version %q: %w", version, err)
		}
		q[i] = uint16(n)
	}
	return q, nil
}

// buildSyso is the COFF object holding the icon and version resources,
// which the Go linker copies into a windows/amd64 executable.
func buildSyso(ico []byte, version string) ([]byte, error) {
	images, err := parseICO(ico)
	if err != nil {
		return nil, err
	}
	info, err := versionInfo(version)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	group := make([]byte, 6, 6+14*len(images))
	le.PutUint16(group[2:], 1)
	le.PutUint16(group[4:], uint16(len(images)))
	var res []resource
	for i, m := range images {
		id := uint16(i + 1)
		res = append(res, resource{rtIcon, id, m.data})
		e := make([]byte, 14)
		e[0], e[1] = byte(m.size), byte(m.size)
		le.PutUint16(e[4:], 1)
		le.PutUint16(e[6:], 32)
		le.PutUint32(e[8:], uint32(len(m.data)))
		le.PutUint16(e[12:], id)
		group = append(group, e...)
	}
	res = append(res, resource{rtGroupIcon, appIconID, group}, resource{rtVersion, 1, info})
	section, relocs := resourceSection(res)
	return coff(section, relocs), nil
}

// resourceSection lays out the three-level directory (type, ID, language),
// the data entries and the data. relocs are the offsets of the fields that
// hold a data address, which the linker rebases. res must be sorted by type
// and ID.
func resourceSection(res []resource) (out []byte, relocs []uint32) {
	var types []uint16
	for _, r := range res {
		if !slices.Contains(types, r.typ) {
			types = append(types, r.typ)
		}
	}
	const dirHeader, dirEntry, dataEntry = 16, 8, 16
	rootSize := dirHeader + dirEntry*len(types)
	typeSize := 0
	for _, t := range types {
		typeSize += dirHeader
		for _, r := range res {
			if r.typ == t {
				typeSize += dirEntry
			}
		}
	}
	langStart := rootSize + typeSize
	entryStart := langStart + (dirHeader+dirEntry)*len(res)
	dataStart := entryStart + dataEntry*len(res)

	le := binary.LittleEndian
	out = make([]byte, dataStart)
	// dir writes a directory header with n ID entries and returns where
	// its entries go.
	dir := func(at, n int) int {
		le.PutUint16(out[at+14:], uint16(n))
		return at + dirHeader
	}
	const subdir = 1 << 31
	root := dir(0, len(types))
	typeAt, i := rootSize, 0
	for ti, t := range types {
		n := 0
		for _, r := range res {
			if r.typ == t {
				n++
			}
		}
		le.PutUint32(out[root+dirEntry*ti:], uint32(t))
		le.PutUint32(out[root+dirEntry*ti+4:], uint32(typeAt)|subdir)
		ids := dir(typeAt, n)
		for k := range n {
			r := res[i]
			lang := langStart + (dirHeader+dirEntry)*i
			entry := entryStart + dataEntry*i
			le.PutUint32(out[ids+dirEntry*k:], uint32(r.id))
			le.PutUint32(out[ids+dirEntry*k+4:], uint32(lang)|subdir)
			l := dir(lang, 1)
			le.PutUint32(out[l:], langEnUS)
			le.PutUint32(out[l+4:], uint32(entry))
			i++
		}
		typeAt = ids + dirEntry*n
	}
	for i, r := range res {
		entry := entryStart + dataEntry*i
		le.PutUint32(out[entry:], uint32(len(out)))
		le.PutUint32(out[entry+4:], uint32(len(r.data)))
		relocs = append(relocs, uint32(entry))
		out = append(out, r.data...)
		for len(out)%8 != 0 {
			out = append(out, 0)
		}
	}
	return out, relocs
}

// coff is an amd64 object with one .rsrc section, one symbol naming it and
// an ADDR32NB relocation per data address.
func coff(section []byte, relocs []uint32) []byte {
	const header, sectionHeader, relocSize, symbolSize = 20, 40, 10, 18
	const machineAMD64, relAMD64Addr32NB, classStatic = 0x8664, 3, 3
	le := binary.LittleEndian
	rawAt := header + sectionHeader
	relocAt := rawAt + len(section)
	symAt := relocAt + relocSize*len(relocs)

	out := make([]byte, rawAt, symAt+symbolSize+4)
	le.PutUint16(out[0:], machineAMD64)
	le.PutUint16(out[2:], 1)
	le.PutUint32(out[8:], uint32(symAt))
	le.PutUint32(out[12:], 1)
	s := out[header:]
	copy(s, ".rsrc")
	le.PutUint32(s[16:], uint32(len(section)))
	le.PutUint32(s[20:], uint32(rawAt))
	le.PutUint32(s[24:], uint32(relocAt))
	le.PutUint16(s[32:], uint16(len(relocs)))
	le.PutUint32(s[36:], 0x40000040) // initialised data, readable

	out = append(out, section...)
	for _, at := range relocs {
		out = le.AppendUint32(out, at)
		out = le.AppendUint32(out, 0) // symbol 0
		out = le.AppendUint16(out, relAMD64Addr32NB)
	}
	sym := make([]byte, symbolSize)
	copy(sym, ".rsrc")
	le.PutUint16(sym[12:], 1) // section number
	sym[16] = classStatic
	out = append(out, sym...)
	return le.AppendUint32(out, 4) // empty string table
}

func utf16z(s string) []byte {
	var out []byte
	for _, u := range append(utf16.Encode([]rune(s)), 0) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

func align4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// versionNode is one block of a VS_VERSIONINFO tree.
func versionNode(key string, valueLen, typ uint16, value []byte, children ...[]byte) []byte {
	out := make([]byte, 6)
	out = align4(append(out, utf16z(key)...))
	out = append(out, value...)
	for _, c := range children {
		out = append(align4(out), c...)
	}
	le := binary.LittleEndian
	le.PutUint16(out[0:], uint16(len(out)))
	le.PutUint16(out[2:], valueLen)
	le.PutUint16(out[4:], typ)
	return out
}

func versionInfo(version string) ([]byte, error) {
	q, err := quad(version)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	fixed := make([]byte, 52)
	le.PutUint32(fixed[0:], 0xfeef04bd)
	le.PutUint32(fixed[4:], 0x00010000)
	ms, ls := uint32(q[0])<<16|uint32(q[1]), uint32(q[2])<<16|uint32(q[3])
	for _, at := range []int{8, 16} {
		le.PutUint32(fixed[at:], ms)
		le.PutUint32(fixed[at+4:], ls)
	}
	le.PutUint32(fixed[24:], 0x3f)    // flags mask
	le.PutUint32(fixed[32:], 0x40004) // NT, Win32
	le.PutUint32(fixed[36:], 1)       // application

	var strings [][]byte
	for _, kv := range [][2]string{
		{"CompanyName", "Lumarack"},
		{"FileDescription", "Lumarack"},
		{"FileVersion", version},
		{"InternalName", "lumarack-desktop"},
		{"LegalCopyright", "AGPL-3.0-only"},
		{"OriginalFilename", "lumarack-desktop.exe"},
		{"ProductName", "Lumarack"},
		{"ProductVersion", version},
	} {
		v := utf16z(kv[1])
		strings = append(strings, versionNode(kv[0], uint16(len(v)/2), 1, v))
	}
	table := versionNode("040904B0", 0, 1, nil, strings...)
	translation := le.AppendUint32(nil, 0x04b0<<16|langEnUS)
	return versionNode("VS_VERSION_INFO", uint16(len(fixed)), 0, fixed,
		versionNode("StringFileInfo", 0, 1, nil, table),
		versionNode("VarFileInfo", 0, 1, nil, versionNode("Translation", uint16(len(translation)), 0, translation)),
	), nil
}
