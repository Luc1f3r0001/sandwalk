package scanner

import (
	"log"
	"time"

	"sandwalk/internal/localdb"
	"sandwalk/internal/types"
	"sandwalk/internal/uploader"
)

// Reconcile compares a file's freshly-scanned findings against the local db.
// Secrets that were open but are no longer found are sent as removed_active_hashes —
// the file changed but we can't confirm the secret is dead, so the user should rotate it.
// Everything goes through API Gateway → SQS → Lambda, no dashboard dependency.
func Reconcile(filePath string, current []types.Finding, client *uploader.Client, machine types.MachineInfo) {
	open := localdb.Get().OpenForFile(filePath)
	if len(open) == 0 {
		return
	}

	currentHashes := map[string]bool{}
	for _, f := range current {
		currentHashes[f.ValueHash] = true
	}

	var removedHashes []string
	for _, old := range open {
		if !currentHashes[old.ValueHash] {
			removedHashes = append(removedHashes, old.ValueHash)
		}
	}
	if len(removedHashes) == 0 {
		return
	}

	// Mark locally as rotated (best local approximation), then tell the remote
	// DB via removed_active_hashes — the secret left the file but may still be live.
	localdb.Get().MarkRotated(removedHashes)
	payload := types.ScanPayload{
		Machine:             machine,
		Scope:               "reconcile",
		ScannedAt:           time.Now().UTC().Format(time.RFC3339),
		RemovedActiveHashes: removedHashes,
		Findings:            []types.Finding{},
	}
	if err := client.Upload(payload); err != nil {
		log.Printf("reconcile %s: upload failed: %v", filePath, err)
	}
}
