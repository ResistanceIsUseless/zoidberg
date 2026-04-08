package pipeline

import (
	"context"
	"fmt"
	"log"

	"github.com/ResistanceIsUseless/zoidberg/internal/store/assetgraph"
)

// AssetRef is a lightweight reference to a graph node that needs processing.
type AssetRef struct {
	Label string // Neo4j node label (e.g. "Host", "Subdomain")
	Key   string // Property name used for MERGE key (e.g. "ip", "name")
	Value string // Property value (e.g. "203.0.113.45")
}

// StageTracker records which pipeline stages have been executed against which
// assets. Backed by the assetgraph store — completion is tracked via a
// completed_stages[] array property on each node.
//
// This is what prevents the agent from skipping stages: PendingAssets returns
// all assets that still need processing for a given stage, and the engine
// won't advance until coverage reaches 100%.
type StageTracker struct {
	graph  *assetgraph.Store
	spec   *Spec
	scanID string
}

// NewStageTracker creates a tracker backed by the given asset graph store.
func NewStageTracker(graph *assetgraph.Store, spec *Spec, scanID string) *StageTracker {
	return &StageTracker{
		graph:  graph,
		spec:   spec,
		scanID: scanID,
	}
}

// MarkComplete records that a pipeline stage has been executed against a
// specific asset node. Idempotent: calling twice with the same arguments
// is a no-op.
func (t *StageTracker) MarkComplete(ctx context.Context, stageID, nodeLabel, nodeKey, nodeValue string) error {
	if t.graph == nil {
		return nil
	}
	return t.graph.MarkStageComplete(ctx, nodeLabel, nodeKey, nodeValue, stageID)
}

// PendingAssets returns all assets that still need processing for a given
// pipeline stage. The stage definition determines which node types to check:
//
//   - seed: returns apex/root domain nodes without this stage completed
//   - subdomain: returns Subdomain nodes without this stage completed
//   - ip_host: returns Host nodes without this stage completed
//   - service: returns Port nodes without this stage completed
//   - tls: returns Host nodes with TLS ports but without this stage completed
//   - web_recon: returns URL nodes (or Host nodes with HTTP) without this stage
//   - web_vuln: returns URL nodes without this stage completed
//   - cloud_supply_chain: returns Repo/Bucket/Apex nodes without this stage
//   - triage: returns Finding nodes without this stage completed
//
// The mapping from stage → node type(s) is derived from the stage's inputs
// and the pipeline DAG structure.
func (t *StageTracker) PendingAssets(ctx context.Context, stageID string) ([]AssetRef, error) {
	if t.graph == nil {
		return nil, nil
	}

	stage := t.spec.StageByID(stageID)
	if stage == nil {
		return nil, fmt.Errorf("tracker: unknown stage %q", stageID)
	}

	// Map stage ID to the node label(s) that need processing.
	labelKeys := stageNodeTypes(stageID)
	if len(labelKeys) == 0 {
		log.Printf("[tracker] no node type mapping for stage %q, skipping", stageID)
		return nil, nil
	}

	var assets []AssetRef
	for _, lk := range labelKeys {
		refs, err := t.queryPending(ctx, stageID, lk.label, lk.key)
		if err != nil {
			return nil, fmt.Errorf("tracker: pending %s for %s: %w", lk.label, stageID, err)
		}
		assets = append(assets, refs...)
	}
	return assets, nil
}

// StageCoverage returns a map of stage ID → coverage fraction (0.0–1.0)
// for the current scan. A stage at 1.0 means every relevant asset has been
// processed.
func (t *StageTracker) StageCoverage(ctx context.Context) (map[string]float64, error) {
	if t.graph == nil {
		return nil, nil
	}

	coverage := make(map[string]float64, len(t.spec.stageOrder))

	for _, stageID := range t.spec.stageOrder {
		labelKeys := stageNodeTypes(stageID)
		if len(labelKeys) == 0 {
			coverage[stageID] = 1.0 // no trackable assets → considered complete
			continue
		}

		var total, completed int
		for _, lk := range labelKeys {
			t, c, err := t.countCoverage(ctx, stageID, lk.label, lk.key)
			if err != nil {
				return nil, fmt.Errorf("tracker: coverage %s/%s: %w", stageID, lk.label, err)
			}
			total += t
			completed += c
		}

		if total == 0 {
			// No assets of this type exist yet — stage is vacuously complete.
			// The engine should still run seed/early stages regardless.
			coverage[stageID] = 1.0
		} else {
			coverage[stageID] = float64(completed) / float64(total)
		}
	}

	return coverage, nil
}

// HasPendingWork returns true if any stage has pending assets.
func (t *StageTracker) HasPendingWork(ctx context.Context) (bool, error) {
	for _, stageID := range t.spec.stageOrder {
		pending, err := t.PendingAssets(ctx, stageID)
		if err != nil {
			return false, err
		}
		if len(pending) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// ── Internal queries ──────────────────────────────────────────────────────

// labelKey maps a node label to its unique key property name.
type labelKey struct {
	label string
	key   string
}

// stageNodeTypes maps a pipeline stage ID to the node types (label + key)
// that the stage operates on. This is the critical mapping that tells the
// tracker which assets are "pending" for each stage.
func stageNodeTypes(stageID string) []labelKey {
	switch stageID {
	case "seed":
		return []labelKey{
			{assetgraph.LabelApex, "name"},
		}
	case "subdomain":
		return []labelKey{
			{assetgraph.LabelSubdomain, "name"},
		}
	case "ip_host":
		return []labelKey{
			{assetgraph.LabelHost, "ip"},
		}
	case "service":
		return []labelKey{
			{assetgraph.LabelPort, "id"},
		}
	case "tls":
		return []labelKey{
			{assetgraph.LabelHost, "ip"},
		}
	case "web_recon":
		return []labelKey{
			{assetgraph.LabelURL, "full"},
			{assetgraph.LabelHost, "ip"},
		}
	case "web_vuln":
		return []labelKey{
			{assetgraph.LabelURL, "full"},
		}
	case "cloud_supply_chain":
		return []labelKey{
			{assetgraph.LabelRepo, "url"},
			{assetgraph.LabelBucket, "name"},
			{assetgraph.LabelApex, "name"},
		}
	case "triage":
		return []labelKey{
			{assetgraph.LabelFinding, "id"},
		}
	default:
		return nil
	}
}

// queryPending queries Neo4j for nodes of the given label that don't have
// stageID in their completed_stages array.
func (t *StageTracker) queryPending(ctx context.Context, stageID, label, key string) ([]AssetRef, error) {
	// Use the existing HostsWithoutStage for Host nodes as a fast path.
	if label == assetgraph.LabelHost && key == "ip" {
		ips, err := t.graph.HostsWithoutStage(ctx, stageID, t.scanID)
		if err != nil {
			return nil, err
		}
		refs := make([]AssetRef, len(ips))
		for i, ip := range ips {
			refs[i] = AssetRef{Label: label, Key: key, Value: ip}
		}
		return refs, nil
	}

	// Generic query for other node types.
	nodeRefs, err := t.graph.NodesWithoutStage(ctx, label, key, stageID, t.scanID)
	if err != nil {
		return nil, err
	}
	refs := make([]AssetRef, len(nodeRefs))
	for i, nr := range nodeRefs {
		refs[i] = AssetRef{Label: nr.Label, Key: nr.Key, Value: nr.Value}
	}
	return refs, nil
}

// countCoverage returns (total, completed) counts for a specific node type
// and stage combination.
func (t *StageTracker) countCoverage(ctx context.Context, stageID, label, key string) (int, int, error) {
	return t.graph.CountStageCoverage(ctx, label, key, stageID, t.scanID)
}
