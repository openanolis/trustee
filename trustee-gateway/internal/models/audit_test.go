package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLegacyAuditRowsDoNotExposeCredentials(t *testing.T) {
	for _, record := range []any{
		AttestationRecord{SessionID: "old-session", RequestBody: "old-evidence", Claims: "old-credential", Status: 200},
		ResourceRequest{SessionID: "old-session", Status: 200},
	} {
		data, err := json.Marshal(record)
		require.NoError(t, err)
		require.NotContains(t, string(data), "old-")
		require.Contains(t, string(data), `"status":200`)
	}
}
