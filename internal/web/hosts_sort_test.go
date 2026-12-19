package web

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHostsListSortKeys(t *testing.T) {
	w, s := newTestWeb(t)
	cookies := loginSession(t, w)
	seedHostWithGroups(t, s, nil)

	body := getHostsList(t, w, cookies)
	require.Contains(t, body, "<th>Actions</th>")
	require.Contains(t, body, `<td class="host-last-seen">—</td>`)

	// The displayed minute alone cannot order two hosts seen seconds apart.
	seen := time.Date(2026, 1, 2, 15, 4, 37, 0, time.UTC)
	require.NoError(t, s.UpdateHostLastSeen(t.Context(), "h-1", seen))
	require.Contains(t, getHostsList(t, w, cookies),
		fmt.Sprintf(`<td class="host-last-seen" data-sort="%d">2026-01-02 15:04</td>`, seen.UnixMilli()))
}
