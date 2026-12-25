package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func give(j *rekeyJobs, job *rekeyJob, session string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	j.give(context.Background(), rec, job, session)
	return rec
}

// TestRekeyJob: a new data key that takes longer than a request still gives its
// recovery key, once, to the session that asked and to nobody else (T212).
func TestRekeyJob(t *testing.T) {
	t.Parallel()
	j := &rekeyJobs{wait: 5 * time.Millisecond}
	goOn := make(chan struct{})
	slow := func(w http.ResponseWriter) {
		<-goOn
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]string{"recoveryKey": "LRK1-SECRET"})
	}
	job := j.start("s1", slow)
	if rec := give(j, job, "s1"); rec.Code != http.StatusAccepted || strings.Contains(rec.Body.String(), "SECRET") {
		t.Fatalf("while it runs: %d %s", rec.Code, rec.Body)
	}
	if j.start("s1", slow) != nil {
		t.Error("a second one began beside it")
	}
	close(goOn)
	<-job.done
	for _, other := range []string{"s2", ""} {
		if rec := give(j, job, other); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "SECRET") {
			t.Errorf("session %q: %d %s", other, rec.Code, rec.Body)
		}
	}
	held := job.answer.body.Bytes()
	if rec := give(j, job, "s1"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "LRK1-SECRET") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("the answer: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(string(held), "SECRET") {
		t.Error("the answer stays in memory after it was given")
	}
	if rec := give(j, job, "s1"); rec.Code != http.StatusNotFound {
		t.Errorf("a second time: %d", rec.Code)
	}

	// The desktop locks: before it is done, and after.
	for name, before := range map[string]bool{"while it runs": true, "after it": false} {
		goOn := make(chan struct{})
		job := j.start("s1", func(w http.ResponseWriter) { <-goOn; writeJSON(w, http.StatusOK, "SECRET") })
		if job == nil {
			t.Fatalf("%s: the one before is in the way", name)
		}
		if before {
			j.drop()
		}
		close(goOn)
		<-job.done
		if !before {
			j.drop()
		}
		if rec := give(j, job, "s1"); rec.Code != http.StatusNotFound || strings.Contains(job.answer.body.String(), "SECRET") {
			t.Errorf("dropped %s: %d", name, rec.Code)
		}
	}

	job = j.start("s1", func(http.ResponseWriter) { panic("secret text") })
	if rec := give(j, job, "s1"); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret text") {
		t.Errorf("after a panic: %d %s", rec.Code, rec.Body)
	}
}
