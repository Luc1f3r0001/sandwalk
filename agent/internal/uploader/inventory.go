package uploader

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"

	"sandwalk/internal/types"
)

const inventoryBatchSize = 500

// UploadInventory POSTs a batch of software items to /sandwalk/inventory.
func (c *Client) UploadInventory(items []types.SoftwareItem, machine types.MachineInfo, scanID string) error {
	for i := 0; i < len(items); i += inventoryBatchSize {
		end := i + inventoryBatchSize
		if end > len(items) {
			end = len(items)
		}
		p := types.InventoryPayload{
			Machine:  machine,
			Software: items[i:end],
			ScanID:   scanID,
		}
		if err := c.sendInventory(p); err != nil {
			return fmt.Errorf("inventory batch %d: %w", i/inventoryBatchSize, err)
		}
	}
	return nil
}

// UploadInventoryKeylist sends one source using the key-list protocol: the full
// id list plus only the rows the server has not seen.
//
// The key list goes in the FIRST batch only. Splitting it across batches would
// give the server a partial view of what the machine has, and it reaps anything
// absent from that view — so a partial list would delete live packages.
func (c *Client) UploadInventoryKeylist(
	source string, keys []string, changed []types.SoftwareItem,
	machine types.MachineInfo, scanID string,
) error {
	if len(changed) == 0 {
		// Nothing new, but the key list still has to be sent so the server can
		// reap anything that disappeared.
		return c.sendInventory(types.InventoryPayload{
			Machine: machine, ScanID: scanID, KeySource: source, Keys: keys,
		})
	}
	for i := 0; i < len(changed); i += inventoryBatchSize {
		end := i + inventoryBatchSize
		if end > len(changed) {
			end = len(changed)
		}
		p := types.InventoryPayload{
			Machine:  machine,
			Software: changed[i:end],
			ScanID:   scanID,
		}
		if i == 0 {
			p.KeySource, p.Keys = source, keys
		}
		if err := c.sendInventory(p); err != nil {
			return fmt.Errorf("keylist batch %d: %w", i/inventoryBatchSize, err)
		}
	}
	return nil
}

// UploadInventoryChangedOnly uploads rows WITHOUT a key list.
//
// Used when the agent could not prove it enumerated a source completely, or
// when the key list would exceed the SQS message cap. The server keys reaping
// off the presence of `keys`, so omitting it means rows are inserted and
// resurrected as normal but nothing is ever marked removed — the correct
// behaviour when our view of the source is partial.
func (c *Client) UploadInventoryChangedOnly(
	changed []types.SoftwareItem, machine types.MachineInfo, scanID string,
) error {
	if len(changed) == 0 {
		return nil
	}
	for i := 0; i < len(changed); i += inventoryBatchSize {
		end := i + inventoryBatchSize
		if end > len(changed) {
			end = len(changed)
		}
		if err := c.sendInventory(types.InventoryPayload{
			Machine: machine, Software: changed[i:end], ScanID: scanID,
		}); err != nil {
			return fmt.Errorf("changed-only batch %d: %w", i/inventoryBatchSize, err)
		}
	}
	return nil
}

// UploadLaunchd POSTs launchd persistence items to /sandwalk/inventory.
func (c *Client) UploadLaunchd(items []types.LaunchdItem, machine types.MachineInfo) error {
	return c.sendInventory(types.InventoryPayload{Machine: machine, Launchd: items})
}

// ReconcileInventory signals the server to mark packages as removed if they
// were not seen in the current scan (identified by scanID).
func (c *Client) ReconcileInventory(machine types.MachineInfo, scanID string, completedSources []string) error {
	p := types.InventoryReconcilePayload{
		MachineID:        machine.MachineID,
		ScanID:           scanID,
		CompletedSources: completedSources,
		Action:           "reconcile",
	}
	body, _ := json.Marshal(p)
	return c.postInventory(body)
}

func (c *Client) sendInventory(p types.InventoryPayload) error {
	if p.Software == nil {
		p.Software = []types.SoftwareItem{}
	}
	body, _ := json.Marshal(p)
	return c.postInventory(body)
}

func (c *Client) postInventory(body []byte) error {
	req, err := http.NewRequest("POST", c.ServerURL+"/sandwalk/inventory", bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.headers(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("inventory rejected: HTTP %d", resp.StatusCode)
	}
	return nil
}
