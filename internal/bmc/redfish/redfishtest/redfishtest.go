// Package redfishtest is a fake Redfish service for tests: DMTF-shaped
// resources (ServiceRoot, ComputerSystem, Chassis, Thermal,
// ThermalSubsystem, ThermalMetrics, Fan, VirtualMedia, Manager) behind
// HTTP Basic auth, with per-path overrides for hostile answers. Resets,
// virtual media inserts and ejects and System PATCHes are recorded, and
// inserts and ejects change the slot they name. Serve it as a drivertest BMC's
// handler; it listens on nothing itself.
package redfishtest

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Paths of the iDRAC9-shaped fixture.
const (
	System    = "System.Embedded.1"
	SysPath   = "/redfish/v1/Systems/" + System
	ResetPath = SysPath + "/Actions/ComputerSystem.Reset"
	ChPath    = "/redfish/v1/Chassis/" + System
	// VMPath is the System's VirtualMedia collection: slot 1 (CD, DVD)
	// and slot 2 (USBStick).
	VMPath    = SysPath + "/VirtualMedia"
	CDPath    = VMPath + "/1"
	USBPath   = VMPath + "/2"
	InsertCD  = CDPath + "/Actions/VirtualMedia.InsertMedia"
	EjectCD   = CDPath + "/Actions/VirtualMedia.EjectMedia"
	InsertUSB = USBPath + "/Actions/VirtualMedia.InsertMedia"
	// MgrPath is the System's Manager, with its own VirtualMedia (older
	// iDRAC firmware has it there only).
	MgrPath   = "/redfish/v1/Managers/iDRAC.Embedded.1"
	MgrVMPath = MgrPath + "/VirtualMedia"
	MgrCDPath = MgrVMPath + "/CD"
)

// slotJSON is a VirtualMedia resource at path offering types, empty.
func slotJSON(path, types string) string {
	return `{"@odata.id":"` + path + `","Id":"` + path[strings.LastIndexByte(path, '/')+1:] + `","MediaTypes":[` + types +
		`],"Inserted":false,"Image":null,"WriteProtected":true,"Actions":{` +
		`"#VirtualMedia.InsertMedia":{"target":"` + path + `/Actions/VirtualMedia.InsertMedia"},` +
		`"#VirtualMedia.EjectMedia":{"target":"` + path + `/Actions/VirtualMedia.EjectMedia"}}}`
}

// Fixtures, shaped like an iDRAC9 on firmware 7.x. Chassis 2 has only
// ThermalSubsystem, as newer services do.
var fixtures = map[string]string{
	"/redfish/v1/": `{"@odata.id":"/redfish/v1","@odata.type":"#ServiceRoot.v1_15_0.ServiceRoot","Id":"RootService",
		"RedfishVersion":"1.17.0","Systems":{"@odata.id":"/redfish/v1/Systems"},"Chassis":{"@odata.id":"/redfish/v1/Chassis"},
		"Managers":{"@odata.id":"/redfish/v1/Managers"}}`,
	"/redfish/v1/Systems": `{"@odata.id":"/redfish/v1/Systems","@odata.type":"#ComputerSystemCollection.ComputerSystemCollection",
		"Members":[{"@odata.id":"` + SysPath + `"}],"Members@odata.count":1}`,
	SysPath: `{"@odata.id":"` + SysPath + `","@odata.type":"#ComputerSystem.v1_20_0.ComputerSystem","Id":"` + System + `",
		"PowerState":"On","SerialNumber":"SERIAL-NEVER-KEPT","UUID":"4c4c4544-0000-0000-0000-000000000000",
		"Status":{"State":"Enabled","Health":"Warning","HealthRollup":"Critical","Conditions":[
			{"MessageId":"PSU0003","Message":"The power input for power supply 2 is lost.","Severity":"Warning","Timestamp":"2026-12-01T10:00:00-06:00"}]},
		"Actions":{"#ComputerSystem.Reset":{"target":"` + ResetPath + `",
			"ResetType@Redfish.AllowableValues":["On","ForceOff","ForceRestart","GracefulRestart","GracefulShutdown","PushPowerButton","Nmi","PowerCycle"]}},
		"VirtualMedia":{"@odata.id":"` + VMPath + `"},"Links":{"ManagedBy":[{"@odata.id":"` + MgrPath + `"}]},
		"Boot":{"BootSourceOverrideEnabled":"Disabled","BootSourceOverrideTarget":"None",
			"BootSourceOverrideTarget@Redfish.AllowableValues":["None","Pxe","Cd","Hdd","BiosSetup"]}}`,
	VMPath:    `{"@odata.id":"` + VMPath + `","Members":[{"@odata.id":"` + CDPath + `"},{"@odata.id":"` + USBPath + `"}]}`,
	CDPath:    slotJSON(CDPath, `"CD","DVD"`),
	USBPath:   slotJSON(USBPath, `"USBStick"`),
	MgrPath:   `{"@odata.id":"` + MgrPath + `","VirtualMedia":{"@odata.id":"` + MgrVMPath + `"}}`,
	MgrVMPath: `{"@odata.id":"` + MgrVMPath + `","Members":[{"@odata.id":"` + MgrCDPath + `"}]}`,
	MgrCDPath: slotJSON(MgrCDPath, `"CD"`),
	"/redfish/v1/Chassis": `{"@odata.id":"/redfish/v1/Chassis","Members":[{"@odata.id":"` + ChPath + `"},
		{"@odata.id":"/redfish/v1/Chassis/Enclosure.2"}],"Members@odata.count":2}`,
	ChPath: `{"@odata.id":"` + ChPath + `","Id":"` + System + `","Status":{"State":"Enabled","Health":"OK","HealthRollup":"Warning"},
		"Thermal":{"@odata.id":"` + ChPath + `/Thermal"},"ThermalSubsystem":{"@odata.id":"` + ChPath + `/ThermalSubsystem"}}`,
	ChPath + "/Thermal": `{"@odata.id":"` + ChPath + `/Thermal","Temperatures":[
		{"@odata.id":"` + ChPath + `/Thermal#/Temperatures/0","Name":"System Board Inlet Temp","ReadingCelsius":21,"Status":{"State":"Enabled","Health":"OK"}},
		{"Name":"CPU1 Temp","ReadingCelsius":48.5,"Status":{"State":"Enabled","Health":"OK"}},
		{"Name":"CPU2 Temp","ReadingCelsius":null,"Status":{"State":"Absent"}}],
		"Fans":[{"Name":"System Board Fan1A","Reading":7560,"ReadingUnits":"RPM","Status":{"State":"Enabled","Health":"OK"}},
		{"FanName":"System Board Fan2A","Reading":0,"ReadingUnits":"RPM","Status":{"State":"Enabled","Health":"Critical"}}]}`,
	"/redfish/v1/Chassis/Enclosure.2": `{"@odata.id":"/redfish/v1/Chassis/Enclosure.2","Id":"Enclosure.2","Status":{"Health":"OK"},
		"ThermalSubsystem":{"@odata.id":"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem"}}`,
	"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem": `{"ThermalMetrics":{"@odata.id":"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/ThermalMetrics"},
		"Fans":{"@odata.id":"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans"}}`,
	"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/ThermalMetrics": `{"TemperatureReadingsCelsius":[
		{"DataSourceUri":"/redfish/v1/Chassis/Enclosure.2/Sensors/Inlet","DeviceName":"Inlet","Reading":24.0}]}`,
	"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans": `{"Members":[{"@odata.id":"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans/1"}]}`,
	"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans/1": `{"Id":"1","Name":"Fan 1","Status":{"State":"Enabled","Health":"OK"},
		"SpeedPercent":{"Reading":42,"SpeedRPM":5100}}`,
}

// Service is the fake. The zero value is not usable; use New.
type Service struct {
	user, password string

	mu        sync.Mutex
	resources map[string]string
	overrides map[string]http.HandlerFunc
	resets    []string
	actions   []Action
}

// Action is one virtual media action or System PATCH the fake got.
type Action struct {
	Method, Path string
	Body         map[string]any
}

// New returns a fake accepting user and password.
func New(user, password string) *Service {
	r := make(map[string]string, len(fixtures))
	for k, v := range fixtures {
		r[k] = v
	}
	return &Service{user: user, password: password, resources: r, overrides: map[string]http.HandlerFunc{}}
}

// Set replaces the JSON at path ("" removes it, answering 404).
func (s *Service) Set(path, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if body == "" {
		delete(s.resources, path)
		return
	}
	s.resources[path] = body
}

// Override answers path with h, before auth: a hostile BMC.
func (s *Service) Override(path string, h http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.overrides[path] = h
}

// Resets returns the ResetType of every reset posted.
func (s *Service) Resets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.resets...)
}

// Actions returns the virtual media actions and PATCHes received.
func (s *Service) Actions() []Action {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Action(nil), s.actions...)
}

// act records a media action or PATCH and updates the slot it names.
func (s *Service) act(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions = append(s.actions, Action{Method: r.Method, Path: r.URL.Path, Body: body})
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusOK)
		return
	}
	slot, action, _ := strings.Cut(r.URL.Path, "/Actions/")
	var res map[string]any
	if json.Unmarshal([]byte(s.resources[slot]), &res) == nil && res != nil {
		if action == "VirtualMedia.InsertMedia" {
			res["Inserted"], res["Image"] = true, body["Image"]
		} else {
			res["Inserted"], res["Image"] = false, nil
		}
		raw, _ := json.Marshal(res)
		s.resources[slot] = string(raw)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ServeHTTP implements http.Handler.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	h := s.overrides[r.URL.Path]
	body, found := s.resources[r.URL.Path]
	s.mu.Unlock()
	if h != nil {
		h(w, r)
		return
	}
	user, pass, ok := r.BasicAuth()
	if !ok || subtle.ConstantTimeCompare([]byte(user), []byte(s.user)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pass), []byte(s.password)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":"Base.1.12.GeneralError","message":"auth"}}`)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == ResetPath {
		var in struct{ ResetType string }
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.resets = append(s.resets, in.ResetType)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if (r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/Actions/VirtualMedia.InsertMedia") ||
		strings.HasSuffix(r.URL.Path, "/Actions/VirtualMedia.EjectMedia"))) ||
		(r.Method == http.MethodPatch && r.URL.Path == SysPath) {
		s.act(w, r)
		return
	}
	if r.Method != http.MethodGet || !found || strings.Contains(r.URL.RawQuery, "$") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("OData-Version", "4.0")
	_, _ = io.WriteString(w, body)
}
