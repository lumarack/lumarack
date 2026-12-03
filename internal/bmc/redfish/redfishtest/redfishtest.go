// Package redfishtest is a fake Redfish service for tests: DMTF-shaped
// resources (ServiceRoot, ComputerSystem, Chassis, Thermal,
// ThermalSubsystem, ThermalMetrics, Fan) behind HTTP Basic auth, with
// per-path overrides for hostile answers. Serve it as a drivertest BMC's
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
)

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
			"ResetType@Redfish.AllowableValues":["On","ForceOff","ForceRestart","GracefulRestart","GracefulShutdown","PushPowerButton","Nmi","PowerCycle"]}}}`,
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
	if r.Method != http.MethodGet || !found || strings.Contains(r.URL.RawQuery, "$") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("OData-Version", "4.0")
	_, _ = io.WriteString(w, body)
}
