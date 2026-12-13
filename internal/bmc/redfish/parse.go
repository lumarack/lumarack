package redfish

import (
	"encoding/json"
	"math"
	"strings"

	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// Bounds on what is kept (T30, T5.1 item 2).
const (
	maxMembers      = 64
	maxSystems      = 4
	maxChassis      = 4
	maxTemperatures = 128
	maxFans         = 64
	maxFanMembers   = 16
	maxConditions   = 32
	maxName         = 64
	maxMessage      = 256
)

// ValidSystemID reports whether s can name a System: the shape of its
// short ID, the last segment of its confined path, which power actions
// name.
func ValidSystemID(s string) bool { return rf.ValidSystemID(s) }

type link struct {
	ID string `json:"@odata.id"`
}

type collection struct {
	Members []json.RawMessage `json:"Members"`
}

type status struct {
	State        string            `json:"State"`
	Health       string            `json:"Health"`
	HealthRollup string            `json:"HealthRollup"`
	Conditions   []json.RawMessage `json:"Conditions"`
}

type condition struct {
	Severity  string `json:"Severity"`
	MessageID string `json:"MessageId"`
	Message   string `json:"Message"`
	Timestamp string `json:"Timestamp"`
}

type resetAction struct {
	Target  string   `json:"target"`
	Allowed []string `json:"ResetType@Redfish.AllowableValues"`
}

type system struct {
	PowerState string `json:"PowerState"`
	Status     status `json:"Status"`
	Actions    struct {
		Reset *resetAction `json:"#ComputerSystem.Reset"`
	} `json:"Actions"`
}

type chassis struct {
	Status           status `json:"Status"`
	Thermal          *link  `json:"Thermal"`
	ThermalSubsystem *link  `json:"ThermalSubsystem"`
}

type thermal struct {
	Temperatures []json.RawMessage `json:"Temperatures"`
	Fans         []json.RawMessage `json:"Fans"`
}

type temperature struct {
	Name           string   `json:"Name"`
	ReadingCelsius *float64 `json:"ReadingCelsius"`
	Status         status   `json:"Status"`
}

type fan struct {
	Name         string   `json:"Name"`
	FanName      string   `json:"FanName"`
	Reading      *float64 `json:"Reading"`
	ReadingUnits string   `json:"ReadingUnits"`
	Status       status   `json:"Status"`
	SpeedPercent *struct {
		Reading  *float64 `json:"Reading"`
		SpeedRPM *float64 `json:"SpeedRPM"`
	} `json:"SpeedPercent"`
}

type thermalSubsystem struct {
	ThermalMetrics *link `json:"ThermalMetrics"`
	Fans           *link `json:"Fans"`
}

type thermalMetrics struct {
	Readings []json.RawMessage `json:"TemperatureReadingsCelsius"`
}

type sensorExcerpt struct {
	DeviceName string   `json:"DeviceName"`
	Reading    *float64 `json:"Reading"`
}

// clean replaces every rune outside printable ASCII with '?' and cuts the
// result to n bytes.
func clean(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= n {
			break
		}
		if r < 0x20 || r > 0x7e {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// oneOf returns v if it is one of allowed, else rf.Unknown.
func oneOf(v string, allowed ...string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return rf.Unknown
}

func health(v string) string { return oneOf(v, rf.HealthOK, rf.HealthWarning, rf.HealthCritical) }

func powerState(v string) string {
	return oneOf(v, rf.PowerOn, rf.PowerOff, rf.PowerPoweringOn, rf.PowerPoweringOff, rf.PowerPaused)
}

// value keeps v when it is finite and within [lo, hi].
func value(v *float64, lo, hi float64) *float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < lo || *v > hi {
		return nil
	}
	x := *v
	return &x
}

// conditions decodes at most maxConditions alerts; dropped counts the rest
// and the unreadable ones.
func conditions(raw []json.RawMessage, dropped *int) []rf.Condition {
	out := []rf.Condition{}
	for i, r := range raw {
		var c condition
		if i >= maxConditions || json.Unmarshal(r, &c) != nil {
			*dropped++
			continue
		}
		out = append(out, rf.Condition{Severity: health(c.Severity), MessageID: clean(c.MessageID, maxName),
			Message: clean(c.Message, maxMessage), Timestamp: clean(c.Timestamp, maxName)})
	}
	return out
}

// absent reports a sensor the BMC lists but that is not installed.
func absent(s status) bool { return s.State == "Absent" }

// members returns the confined member paths of a collection read from
// parent, at most limit of them, each once; dropped and skipped count the
// rest. A member a hostile BMC lists twice is skipped the second time, so
// no two results, such as two virtual media slots, share an ID (T9.9c
// review L1).
func members(parent string, c collection, limit int, dropped, skipped *int) []string {
	var out []string
	seen := map[string]bool{}
	for i, r := range c.Members {
		if i >= maxMembers || len(out) >= limit {
			*dropped += len(c.Members) - i
			break
		}
		var l link
		if json.Unmarshal(r, &l) != nil {
			*dropped++
			continue
		}
		p, ok := confine(parent, l.ID, 1)
		if !ok || seen[p] {
			*skipped++
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// readings decodes Thermal temperatures and fans into ch.
func (t thermal) into(ch *rf.Chassis, dropped *int) {
	for i, r := range t.Temperatures {
		var x temperature
		if i >= maxTemperatures || json.Unmarshal(r, &x) != nil {
			*dropped++
			continue
		}
		if absent(x.Status) {
			continue
		}
		ch.Temperatures = append(ch.Temperatures, rf.Reading{Name: clean(x.Name, maxName),
			Value: value(x.ReadingCelsius, -60, 200), Units: "Cel", Health: health(x.Status.Health)})
	}
	for i, r := range t.Fans {
		var x fan
		if i >= maxFans || json.Unmarshal(r, &x) != nil {
			*dropped++
			continue
		}
		if absent(x.Status) {
			continue
		}
		ch.Fans = append(ch.Fans, x.reading())
	}
}

// reading is a fan's name, reading and units, from either schema.
func (x fan) reading() rf.Reading {
	name := x.Name
	if name == "" {
		name = x.FanName
	}
	v, units := x.Reading, oneOf(x.ReadingUnits, "RPM", "Percent")
	if sp := x.SpeedPercent; sp != nil {
		v, units = sp.Reading, "Percent"
		if v == nil {
			v, units = sp.SpeedRPM, "RPM"
		}
	}
	return rf.Reading{Name: clean(name, maxName), Value: value(v, 0, 100_000), Units: units, Health: health(x.Status.Health)}
}

// metrics decodes ThermalMetrics temperatures into ch.
func (m thermalMetrics) into(ch *rf.Chassis, dropped *int) {
	for i, r := range m.Readings {
		var x sensorExcerpt
		if i >= maxTemperatures || json.Unmarshal(r, &x) != nil {
			*dropped++
			continue
		}
		ch.Temperatures = append(ch.Temperatures, rf.Reading{Name: clean(x.DeviceName, maxName),
			Value: value(x.Reading, -60, 200), Units: "Cel"})
	}
}

// resetTypes returns those of rf.ResetTypes the BMC allows; with no list,
// all of them (T5.1 Decision 6).
func resetTypes(a *resetAction) []string {
	if a == nil {
		return []string{}
	}
	if a.Allowed == nil {
		return append([]string{}, rf.ResetTypes...)
	}
	out := []string{}
	for _, t := range rf.ResetTypes {
		for _, v := range a.Allowed {
			if v == t {
				out = append(out, t)
				break
			}
		}
	}
	return out
}
