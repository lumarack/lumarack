package cron

import (
	"errors"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // the zones, on any computer
)

func mustSchedule(t testing.TB, spec string) Schedule {
	t.Helper()
	s, err := ParseSchedule(spec)
	if err != nil {
		t.Fatalf("%q: %v", spec, err)
	}
	return s
}

func TestWords(t *testing.T) {
	t.Parallel()
	for spec, want := range map[string]string{
		"30 2 * * 1":              "Every Monday at 02:30",
		"30 2 * * *":              "Every day at 02:30",
		"* * * * *":               "Every minute",
		"*/1 * * * *":             "Every minute",
		"*/5 * * * *":             "Every 5 minutes",
		"0-59/15 * * * *":         "Every 15 minutes",
		"*/15 8-17 * * mon-fri":   "Every 15 minutes from 08:00 to 17:59, every day from Monday to Friday",
		"* 3 * * *":               "Every minute from 03:00 to 03:59",
		"0 * * * *":               "Every hour",
		"17 * * * *":              "Every hour at minute 17",
		"5,35 * * * *":            "At the minutes 5 and 35 of every hour",
		"15 */6 * * *":            "Every day at 00:15, 06:15, 12:15 and 18:15",
		"0 */2 * * *":             "Every 2 hours, starting at 00:00",
		"0 8-17 * * *":            "Every hour from 08:00 to 17:00",
		"0 2,14 * * *":            "Every day at 02:00 and 14:00",
		"0 0 1 * *":               "On day 1 of every month at 00:00",
		"0 0 1,15 * *":            "On the days 1 and 15 of every month at 00:00",
		"0 6 1-7 * *":             "On the days 1 to 7 of every month at 06:00",
		"0 0 1 1 *":               "Every year on 1 January at 00:00",
		"0 0 1 jan,jul *":         "On day 1 of January and July at 00:00",
		"0 0 * 6 *":               "Every day in June at 00:00",
		"0 0 13 * 5":              "On day 13 of every month, and also every Friday at 00:00",
		"0 0 */2 * 1":             "On the days 1, 3, 5, 7, … and 31 of every month, but only on a Monday at 00:00",
		"0 0 * * 0":               "Every Sunday at 00:00",
		"0 0 * * 7":               "Every Sunday at 00:00",
		"0 0 * * 6,0":             "Every Saturday and Sunday at 00:00",
		"0 0 * * 5-7":             "Every day from Friday to Sunday at 00:00",
		"0 0 * * tue-thu":         "Every day from Tuesday to Thursday at 00:00",
		"0 0 * * 1,3 ":            "Every Monday and Wednesday at 00:00",
		"0 0 1-31 * 1":            "Every day at 00:00",
		"0 0 31 2 *":              "Never: this date does not exist",
		"@reboot":                 "Each time the server starts",
		"@daily":                  "Every day at 00:00",
		"@Weekly":                 "Every Sunday at 00:00",
		"0 1,2,3,5,7,11,13 * * *": "At minute 0 of the hours 1, 2, 3, 5, 7, 11 and 13",
	} {
		if got := mustSchedule(t, spec).Words(); got != want {
			t.Errorf("%-24s %q, want %q", spec, got, want)
		}
	}
}

func TestScheduleErrors(t *testing.T) {
	t.Parallel()
	for spec, want := range map[string]string{
		"* * * *": "five parts", "60 * * * *": "from 0 to 59", "* 24 * * *": "from 0 to 23", "* * 0 * *": "from 1 to 31",
		"* * * 13 *": "from 1 to 12", "* * * * 8": "from 0 to 7", "5-1 * * * *": "backwards", "5/10 * * * *": "step without a range",
		"*/0 * * * *": "step", "*/x * * * *": "step", "a * * * *": "not understood", ", * * * *": "not understood",
		"@never": "not known", "0~30 * * * *": "random", "-1 * * * *": "not understood", "* * * foo *": "not understood",
		"1- * * * *": "not understood", "+5 * * * *": "not understood", "*/+5 * * * *": "step", "": "five parts",
	} {
		var se *SyntaxError
		if _, err := ParseSchedule(spec); !errors.As(err, &se) || !strings.Contains(se.Msg, want) {
			t.Errorf("%q: %v, want %q", spec, err, want)
		}
	}
}

func times(rs []Run) string {
	var w []string
	for _, r := range rs {
		s := r.At.Format("2006-01-02 15:04 MST")
		if r.Note != "" {
			s += " " + r.Note
		}
		w = append(w, s)
	}
	return strings.Join(w, "; ")
}

func TestNext(t *testing.T) {
	t.Parallel()
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	howe, err := time.LoadLocation("Australia/Lord_Howe") // half an hour of summer time
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		spec, now string
		loc       *time.Location
		n         int
		want      string
	}{
		"weekly":     {"30 2 * * 1", "2026-12-24 12:00", berlin, 2, "2026-12-28 02:30 CET; 2027-01-04 02:30 CET"},
		"now itself": {"0 12 * * *", "2026-12-24 12:00", berlin, 1, "2026-12-25 12:00 CET"},
		"leap day":   {"0 0 29 2 *", "2026-12-24 12:00", time.UTC, 2, "2028-02-29 00:00 UTC; 2032-02-29 00:00 UTC"},
		"over 2100":  {"0 0 29 2 *", "2096-03-01 00:00", time.UTC, 1, "2104-02-29 00:00 UTC"},
		"either day": {"0 0 13 * 5", "2026-12-24 12:00", time.UTC, 4, "2026-12-25 00:00 UTC; 2027-01-01 00:00 UTC; 2027-01-08 00:00 UTC; 2027-01-13 00:00 UTC"},
		"both days":  {"0 0 */2 * 1", "2026-12-24 12:00", time.UTC, 2, "2027-01-11 00:00 UTC; 2027-01-25 00:00 UTC"},
		"skipped":    {"30 2 * * *", "2027-03-27 12:00", berlin, 2, "2027-03-28 03:00 CEST skipped; 2027-03-29 02:30 CEST"},
		"first":      {"30 2 * * *", "2026-10-24 12:00", berlin, 2, "2026-10-25 02:30 CEST first; 2026-10-26 02:30 CET"},
		"wild gap":   {"30 * * * *", "2027-03-28 00:45", berlin, 2, "2027-03-28 01:30 CET; 2027-03-28 03:30 CEST"},
		"wild twice": {"30 * * * *", "2026-10-25 01:45", berlin, 3, "2026-10-25 02:30 CEST twice; 2026-10-25 02:30 CET twice; 2026-10-25 03:30 CET"},
		"half hour":  {"15 2 * * *", "2026-10-03 12:00", howe, 2, "2026-10-04 02:30 +11 skipped; 2026-10-05 02:15 +11"},
		"never":      {"0 0 30 2 *", "2026-12-24 12:00", time.UTC, 5, ""},
		"never 31":   {"0 0 31 4,6 *", "2026-12-24 12:00", time.UTC, 5, ""},
		"reboot":     {"@reboot", "2026-12-24 12:00", time.UTC, 5, ""},
	} {
		now, err := time.ParseInLocation("2006-01-02 15:04", tc.now, tc.loc)
		if err != nil {
			t.Fatal(err)
		}
		if got := times(mustSchedule(t, tc.spec).Next(now, tc.loc, tc.n)); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// TestNextAgainstMinutes compares Next with looking at every minute of 60
// days, over both clock changes.
func TestNextAgainstMinutes(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []string{"*/7 * * * *", "5 * * * *", "*/30 1-3 * * *", "* 2 8-14 3 *", "0 */5 * * 1,3", "15 * 13 * 5"} {
		s := mustSchedule(t, spec)
		for _, from := range []time.Time{time.Date(2027, 3, 1, 0, 0, 0, 0, loc), time.Date(2027, 10, 20, 0, 0, 0, 0, loc)} {
			got := s.Next(from.Add(-time.Second), loc, 400)
			i := 0
			for at := from; at.Before(from.AddDate(0, 0, 60)) && i < len(got); at = at.Add(time.Minute) {
				if s.Minute&(1<<uint(at.Minute())) == 0 || s.Hour&(1<<uint(at.Hour())) == 0 ||
					!s.matchesDay(int(at.Month()), at.Day(), int(at.Weekday())) {
					continue
				}
				if !got[i].At.Equal(at) {
					t.Fatalf("%s: run %d is %v, want %v", spec, i, got[i].At, at)
				}
				i++
			}
		}
	}
}

const sample = "# m h dom mon dow command\nSHELL=/bin/bash\nCRON_TZ = \"Europe/Berlin\"\n\n" +
	"30 2 * * 1\t/usr/local/bin/backup --all  \n# 0 5 * * 1 tar -zcf /var/backups/home.tgz /home/\n#*/5 * * * * /bin/true\n" +
	"@daily /bin/clean 100\\% && echo done%in%put\nnonsense here\n0 5 * * *\n0 5 * * * FOO=bar cmd\n"

func TestParse(t *testing.T) {
	t.Parallel()
	ls := Parse(sample, false)
	kinds := []Kind{Comment, Variable, Variable, Blank, Job, Off, Off, Job, Unknown, Unknown, Job}
	if len(ls) != len(kinds) {
		t.Fatalf("%d lines", len(ls))
	}
	for i, k := range kinds {
		if ls[i].Kind != k {
			t.Errorf("line %d is %s, want %s (%s)", i, ls[i].Kind, k, ls[i].Problem)
		}
	}
	if ls[2].Name != "CRON_TZ" || ls[2].Value != "Europe/Berlin" || EnvAt(ls, 4).Zone != "Europe/Berlin" || EnvAt(ls, 2).Zone != "" {
		t.Errorf("variable %+v", ls[2])
	}
	if ls[4].Spec != "30 2 * * 1" || ls[4].Command != "/usr/local/bin/backup --all  " {
		t.Errorf("job %+v", ls[4])
	}
	if cmd, input, has := SplitInput(ls[7].Command); cmd != "/bin/clean 100% && echo done" || input != "in\nput" || !has {
		t.Errorf("input: %q %q", cmd, input)
	}
	if ls[10].Command != "FOO=bar cmd" {
		t.Errorf("job with a variable: %+v", ls[10])
	}
	sys := Parse("17 *\t* * *\troot    cd / && run-parts /etc/cron.hourly\n5 0 * * * root\n", true)
	if sys[0].User != "root" || sys[0].Command != "cd / && run-parts /etc/cron.hourly" || sys[1].Kind != Unknown {
		t.Errorf("system lines %+v", sys)
	}
}

func TestApply(t *testing.T) {
	t.Parallel()
	old := "30 2 * * 1\t/usr/local/bin/backup --all  "
	for name, tc := range map[string]struct {
		text string
		e    Edit
		want string
		err  error
	}{
		"add":                              {sample, Edit{Op: Add, New: "0 1 * * * /bin/x"}, sample + "0 1 * * * /bin/x\n", nil},
		"add to nothing":                   {"", Edit{Op: Add, New: "0 1 * * * /bin/x"}, "0 1 * * * /bin/x\n", nil},
		"add after a line without its end": {"A=b", Edit{Op: Add, New: "0 1 * * * /bin/x"}, "A=b\n0 1 * * * /bin/x\n", nil},
		"replace":                          {sample, Edit{Op: Replace, Index: 4, Old: old, New: "0 1 * * * /bin/x"}, strings.Replace(sample, old, "0 1 * * * /bin/x", 1), nil},
		"off":                              {sample, Edit{Op: TurnOff, Index: 4, Old: old}, strings.Replace(sample, old, "# "+old, 1), nil},
		"on by hand":                       {sample, Edit{Op: TurnOn, Index: 6, Old: "#*/5 * * * * /bin/true"}, strings.Replace(sample, "#*/5", "*/5", 1), nil},
		"remove":                           {sample, Edit{Op: Remove, Index: 4, Old: old}, strings.Replace(sample, old+"\n", "", 1), nil},
		"another line":                     {sample, Edit{Op: Remove, Index: 5, Old: old}, "", ErrChanged},
		"outside":                          {sample, Edit{Op: Remove, Index: 99, Old: old}, "", ErrChanged},
		"negative":                         {sample, Edit{Op: Remove, Index: -1, Old: old}, "", ErrChanged},
		"a comment":                        {sample, Edit{Op: Remove, Index: 0, Old: "# m h dom mon dow command"}, "", ErrInvalidLine},
		"a variable":                       {sample, Edit{Op: Replace, Index: 1, Old: "SHELL=/bin/bash", New: "0 1 * * * /bin/x"}, "", ErrInvalidLine},
		"two lines":                        {sample, Edit{Op: Add, New: "0 1 * * * /bin/x\n* * * * * evil"}, "", ErrInvalidLine},
		"carriage return":                  {sample, Edit{Op: Add, New: "0 1 * * * /bin/x\r"}, "", ErrInvalidLine},
		"hidden character":                 {sample, Edit{Op: Add, New: "0 1 * * * /bin/\u202ex"}, "", ErrInvalidLine},
		"no job":                           {sample, Edit{Op: Add, New: "PATH=/evil"}, "", ErrInvalidLine},
		"too long":                         {sample, Edit{Op: Add, New: "0 1 * * * " + strings.Repeat("x", MaxLine)}, "", ErrInvalidLine},
		"a NUL in the text":                {"\x00", Edit{Op: Add, New: "0 1 * * * /bin/x"}, "", ErrNotEditable},
		"not UTF-8":                        {"\xff\n", Edit{Op: Add, New: "0 1 * * * /bin/x"}, "", ErrNotEditable},
	} {
		got, err := Apply(tc.text, tc.e)
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	// Off and on again gives the same bytes.
	off, err := Apply(sample, Edit{Op: TurnOff, Index: 4, Old: old})
	if err != nil {
		t.Fatal(err)
	}
	if on, err := Apply(off, Edit{Op: TurnOn, Index: 4, Old: "# " + old}); err != nil || on != sample {
		t.Errorf("off and on: %q, %v", on, err)
	}
}

func TestWarnings(t *testing.T) {
	t.Parallel()
	berlin, _ := time.LoadLocation("Europe/Berlin")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for line, want := range map[string]string{
		"30 4 * * 1 /bin/x":                   "",
		"* * * * * /bin/x":                    "every_minute",
		"* 3 * * * /bin/x":                    "every_minute",
		"0 0 13 * 5 /bin/x":                   "either_day",
		"0 0 30 2 * /bin/x":                   "never",
		"*/7 * * * * /bin/x":                  "uneven",
		"0 4 * * * /bin/x $(date +%F)":        "percent",
		"0 4 * * * /bin/x $(date +\\%F)":      "",
		"0 4 * * * ./x.sh":                    "relative",
		"0 4 * * * backup":                    "path",
		"0 4 * * * FOO=1 cd /srv && ./run.sh": "",
		"30 2 * * * /bin/x":                   "clock_change",
		"@reboot /bin/x":                      "",
		"0 4 * * * /bin/x\r":                  "cr",
		"0 0 30 2 * ./x %":                    "never percent relative",
		"# 0 4 * * * backup":                  "path",
	} {
		var codes []string
		for _, w := range ParseLine(line, false).Warnings(Env{}, berlin, now) {
			codes = append(codes, w.Code)
		}
		if got := strings.Join(codes, " "); got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	if w := ParseLine("0 4 * * * backup", false).Warnings(Env{Path: true}, berlin, now); len(w) != 0 {
		t.Errorf("with a PATH: %+v", w)
	}
}

func FuzzCrontab(f *testing.F) {
	f.Add(sample, 4, "0 1 * * * /bin/x")
	f.Add("0 0 29 2 *\t x", 0, "@reboot y")
	f.Add("#", 0, "* * * * * %")
	berlin, _ := time.LoadLocation("Europe/Berlin")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, text string, i int, line string) {
		if len(text) > 4096 || len(line) > 512 {
			return
		}
		ls := Parse(text, false)
		var back []string
		for _, l := range ls {
			back = append(back, l.Raw)
			if l.Kind != Job && l.Kind != Off {
				continue
			}
			if l.Schedule.Words() == "" {
				t.Fatalf("no words for %q", l.Raw)
			}
			l.Warnings(Env{}, berlin, now)
			last := now
			runs := l.Schedule.Next(now, berlin, 3)
			if len(runs) == 0 != (l.Schedule.Never() || l.Schedule.Reboot) {
				t.Fatalf("%q: %d runs, never %v", l.Raw, len(runs), l.Schedule.Never())
			}
			for _, r := range runs {
				if !r.At.After(last) {
					t.Fatalf("%q runs back in time", l.Raw)
				}
				last = r.At
			}
		}
		if text != "" && strings.Join(back, "\n") != strings.TrimSuffix(text, "\n") {
			t.Fatal("the lines do not make up the text")
		}
		if i < 0 || i >= len(ls) {
			return
		}
		for _, op := range []Op{Add, Replace, Remove, TurnOff, TurnOn} {
			got, err := Apply(text, Edit{Op: op, Index: i, Old: ls[i].Raw, New: line})
			if err != nil {
				continue
			}
			after := Parse(got, false)
			if !strings.HasSuffix(got, "\n") && got != "" {
				t.Fatal("no line feed at the end")
			}
			want := len(ls)
			switch op {
			case Add:
				want++
			case Remove:
				want--
			}
			if len(after) != want {
				t.Fatalf("%s: %d lines became %d", op, len(ls), len(after))
			}
			for j, l := range ls {
				k := j
				if op == Remove && j > i {
					k--
				}
				if (op == Add || j != i) && after[k].Raw != l.Raw {
					t.Fatalf("%s changed line %d", op, j)
				}
			}
		}
	})
}

func TestNames(t *testing.T) {
	t.Parallel()
	const text = "# Name: not a job's\n\n#comment\n# Name: Dump\n30 2 * * * /bin/dump\n# Name:  \n# 1 1 * * * /bin/off\n"
	lines := Parse(text, false)
	if lines[0].Kind != Comment || lines[3].Kind != NameLine || lines[4].Title != "Dump" || lines[5].Kind != Comment || lines[6].Title != "" {
		t.Fatalf("%+v", lines)
	}
	name := func(s string) *string { return &s }
	const job, off = "30 2 * * * /bin/dump", "# 1 1 * * * /bin/off"
	for what, tc := range map[string]struct {
		edit Edit
		want string
	}{
		"add":          {Edit{Op: Add, New: "0 1 * * * x", Name: name("Größe")}, text + "# Name: Größe\n0 1 * * * x\n"},
		"add unnamed":  {Edit{Op: Add, New: "0 1 * * * x", Name: name("")}, text + "0 1 * * * x\n"},
		"rename":       {Edit{Op: Replace, Index: 4, Old: job, New: job, Name: name("B")}, strings.Replace(text, "Name: Dump", "Name: B", 1)},
		"keep":         {Edit{Op: Replace, Index: 4, Old: job, New: "1 2 * * * y"}, strings.Replace(text, job, "1 2 * * * y", 1)},
		"unname":       {Edit{Op: Replace, Index: 4, Old: job, New: job, Name: name("")}, strings.Replace(text, "# Name: Dump\n", "", 1)},
		"remove":       {Edit{Op: Remove, Index: 4, Old: job}, strings.Replace(text, "# Name: Dump\n"+job+"\n", "", 1)},
		"remove other": {Edit{Op: Remove, Index: 6, Old: off}, strings.Replace(text, off+"\n", "", 1)},
		"turn off":     {Edit{Op: TurnOff, Index: 4, Old: job}, strings.Replace(text, job, "# "+job, 1)},
	} {
		if got, err := Apply(text, tc.edit); err != nil || got != tc.want {
			t.Errorf("%s: %q, %v", what, got, err)
		}
	}
	for _, bad := range []string{" x", "a\nb", "a\u202eb", strings.Repeat("x", MaxName+1), "a\x00", "\xff"} {
		if _, err := Apply(text, Edit{Op: Add, New: "0 1 * * * x", Name: name(bad)}); err == nil {
			t.Errorf("the name %q passed", bad)
		}
	}
	if _, err := Apply(text, Edit{Op: TurnOff, Index: 4, Old: job, Name: name("x")}); err == nil {
		t.Error("a name for turning off passed")
	}
}
