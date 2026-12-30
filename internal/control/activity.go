package control

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/nebarg/sftpit/internal/activity"
)

const (
	defaultActivityLines = 500
	maxActivityLines     = 5000
)

// Activity is what clients did since the server started or was last reset, as
// lines.
type Activity struct {
	// Lines are the latest lines, oldest first.
	Lines []activity.Line `json:"lines"`

	// LastEvent is the ID of the latest event the lines include, which
	// changes whenever they may have.
	LastEvent uint64 `json:"last_event"`

	// Partial is set once there are more events than are kept, so the
	// earliest lines are gone and the first may lack its start.
	Partial bool `json:"partial"`
}

// activity answers with the server's activity: its latest lines, up to limit,
// 500 by default.
func (a *api) activity(w http.ResponseWriter, r *http.Request) {
	limit := defaultActivityLines
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxActivityLines {
			writeError(w, http.StatusBadRequest, fmt.Errorf("limit %q is not a number from 1 to %d", s, maxActivityLines))
			return
		}
		limit = n
	}
	page := a.srv.Events().Events()
	lines := activity.Lines(page.Events, a.srv.FaultNames())
	lines = lines[max(0, len(lines)-limit):]
	writeJSON(w, http.StatusOK, Activity{Lines: lines, LastEvent: page.Last, Partial: page.First > 1})
}
