package daemon

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"strings"

	"sandwalk/internal/types"
)

// Key-list inventory protocol (agent side).
//
// The old protocol uploaded every package on every run and let the server reap
// what was missing by comparing scan_id. That meant ~2,500 full rows per
// machine per run, and because scan_id and the timestamps change every time,
// EVERY row was rewritten even when nothing about the package had changed.
//
// The key list inverts it. The agent sends:
//
//	keys       — the id of every package it currently sees for ONE source
//	software   — full rows ONLY for ids the server has not been told about
//
// and the server reaps by set difference. An unchanged package therefore costs
// one id in a list (~33 bytes) instead of a full row plus a write.
//
// The server stays authoritative: it decides what is missing by comparing the
// key list against its own rows, so the agent never has to be trusted to
// remember correctly. A write that silently failed self-corrects on the next
// run rather than hiding a package forever — which is the failure mode a pure
// "send only the delta" design would have.
//
// KNOWN GAP: swID covers name, version, source and installed_path. A change to
// a field outside that set — extension_id, has_lifecycle_scripts — does not
// change the id, so the row is not resent. Those are effectively immutable per
// (name, version, path) in practice, and the periodic baseline still corrects
// them, but it is a real limitation rather than an oversight.

var uploadedIDsPath = "/var/db/sandwalk/inventory_ids.json"

const (
	// A key is a 32-char md5 plus JSON quoting and a comma.
	approxKeyBytes = 35
	// SQS hard-caps a message at 256 KB and API Gateway forwards the body
	// straight to it, so an oversized upload is rejected and retried forever.
	// 200 KB leaves room for the machine block and the changed rows that ride
	// in the same first batch. Largest key list observed in production is
	// npm_packages at ~3,533 keys (~121 KB).
	maxKeyListBytes = 200 * 1024
)

// swID must match the consumer Lambda byte for byte:
//
//	md5("<machine_id>|<name>|<version>|<source>|<installed_path>")
//
// If these ever diverge, the agent's key list would not match the server's ids
// and the reconcile would reap live packages. That is why the fields are
// trimmed here exactly as the server trims them.
func swID(machineID string, it types.SoftwareItem) string {
	s := machineID + "|" +
		strings.TrimSpace(it.Name) + "|" +
		strings.TrimSpace(it.Version) + "|" +
		strings.TrimSpace(it.Source) + "|" +
		strings.TrimSpace(it.InstalledPath)
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readUploadedIDs() map[string][]string {
	m := map[string][]string{}
	b, err := os.ReadFile(uploadedIDsPath)
	if err != nil {
		return m
	}
	_ = json.Unmarshal(b, &m)
	return m
}

func writeUploadedIDs(m map[string][]string) {
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	if err := os.WriteFile(uploadedIDsPath, b, 0o600); err != nil {
		log.Printf("inventory ids: could not persist: %v", err)
	}
}

// keylistPayload builds the key list and the subset of rows the server has not
// seen. Returns (allIDs, changedItems).
func keylistPayload(machineID string, items []types.SoftwareItem, known []string) ([]string, []types.SoftwareItem) {
	prev := make(map[string]struct{}, len(known))
	for _, k := range known {
		prev[k] = struct{}{}
	}
	ids := make([]string, 0, len(items))
	changed := make([]types.SoftwareItem, 0)
	seen := make(map[string]struct{}, len(items))
	for _, it := range items {
		id := swID(machineID, it)
		if _, dup := seen[id]; dup {
			// Two collected entries collapsing to one id would send the same key
			// twice; harmless server-side but it inflates the payload.
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
		if _, ok := prev[id]; !ok {
			changed = append(changed, it)
		}
	}
	return ids, changed
}
