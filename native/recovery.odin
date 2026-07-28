// Recovery is reachability-first: only the selected Head's manifest closure
// participates in open. Everything else remains operator-visible but cannot
// become data merely because it exists on disk.
package native

import "core:crypto/hash"
import "core:os"
import store_format "../format"

Unpublished_Status :: struct {
	Staging_Entries:              int,
	Unreferenced_Extent_Candidates: int,
}

// Retention_Report is a dry-run physical reachability inventory for one
// selected Head. Unreferenced entries are observations, not deletion approval:
// Generation-history policy, Snapshot pins, backup, and crash evidence must
// all be qualified before any later reclaimer can unlink a file.
Retention_Report :: struct {
	Selected_Generation:            u64,
	Local_Snapshot_Pins:             u32,
	Pinned_Closures:                 u64,
	Reachable_Files:                 u64,
	Reachable_Bytes:                 u64,
	Extent_Entries:                  u64,
	Reachable_Extents:               u64,
	Reachable_Extent_Bytes:          u64,
	Unreferenced_Extent_Candidates:  u64,
	Unreferenced_Extent_Bytes:       u64,
	Manifest_Entries:                u64,
	Unreferenced_Manifest_Candidates: u64,
	Unreferenced_Manifest_Bytes:     u64,
	Staging_Entries:                 u64,
	Staging_Regular_Bytes:           u64,
	Reclaim_Allowed:                 bool,
}

@(private) retention_named_bytes :: proc(root, name: string) -> (u64, Error) {
	path, path_error := join_path(root, name)
	if path_error != .None do return 0, path_error
	defer delete(path)
	info, stat_error := os.stat(path, context.allocator)
	if stat_error != nil do return 0, os_error(stat_error)
	defer os.file_info_delete(info, context.allocator)
	if info.type != .Regular || info.size < 0 do return 0, .Corruption
	return u64(info.size), .None
}

@(private) retention_extent_referenced :: proc(index: ^store_format.Manifest_Index, name: string) -> bool {
	if index == nil do return false
	for descriptor in index.Extents {
		filename := extent_filename(descriptor.ID)
		if name == string(filename[:]) do return true
	}
	for descriptor in index.Projections {
		filename := extent_filename(descriptor.Extent.ID)
		if name == string(filename[:]) do return true
	}
	for descriptor in index.Operational_Extents {
		filename := extent_filename(descriptor.ID)
		if name == string(filename[:]) do return true
	}
	for descriptor in index.Operational_Indexes {
		filename := extent_filename(descriptor.Extent.ID)
		if name == string(filename[:]) do return true
	}
	return false
}

// retention_status scans no authority values and never changes a directory.
// It reports only the selected closure, physical unreferenced candidates, and
// in-process reader pins visible to this Store instance.
retention_status :: proc(store: ^Store) -> (Retention_Report, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	manifest_name := manifest_filename(store.manifest_id)
	manifest_relative, manifest_relative_error := join_path("manifests", string(manifest_name[:]))
	if manifest_relative_error != .None do return {}, manifest_relative_error
	defer delete(manifest_relative)
	manifest_bytes, manifest_read_error := read_named(store.root, manifest_relative)
	if manifest_read_error != .None do return {}, manifest_read_error
	defer delete(manifest_bytes)
	manifest_index, manifest_index_error := store_format.parse_manifest_index(manifest_bytes[:])
	if manifest_index_error != .None do return {}, format_error(manifest_index_error)
	defer store_format.destroy_manifest_index(&manifest_index)
	if manifest_index.Info.Generation != store.generation || manifest_index.Has_Operational != store.operational_ledger do return {}, .Corruption

	report := Retention_Report{Selected_Generation = store.generation, Local_Snapshot_Pins = store.reader_pins, Pinned_Closures = active_closure_pin_count(store)}
	head_names := [3]string{"FORMAT", "HEAD.A", "HEAD.B"}
	for name in head_names {
		bytes, bytes_error := retention_named_bytes(store.root, name)
		if bytes_error != .None do return {}, bytes_error
		report.Reachable_Files += 1
		report.Reachable_Bytes += bytes
	}
	report.Reachable_Files += 1
	report.Reachable_Bytes += u64(len(manifest_bytes))

	extents_path, extents_path_error := join_path(store.root, "extents")
	if extents_path_error != .None do return {}, extents_path_error
	defer delete(extents_path)
	extent_entries, extents_error := os.read_all_directory_by_path(extents_path, context.allocator)
	if extents_error != nil do return {}, os_error(extents_error)
	defer os.file_info_slice_delete(extent_entries, context.allocator)
	for entry in extent_entries {
		report.Extent_Entries += 1
		if entry.type != .Regular || entry.size < 0 do return {}, .Corruption
		entry_bytes := u64(entry.size)
		if retention_extent_referenced(&manifest_index, entry.name) {
			report.Reachable_Extents += 1
			report.Reachable_Extent_Bytes += entry_bytes
			report.Reachable_Files += 1
			report.Reachable_Bytes += entry_bytes
		} else {
			report.Unreferenced_Extent_Candidates += 1
			report.Unreferenced_Extent_Bytes += entry_bytes
		}
	}

	manifests_path, manifests_path_error := join_path(store.root, "manifests")
	if manifests_path_error != .None do return {}, manifests_path_error
	defer delete(manifests_path)
	manifest_entries, manifests_error := os.read_all_directory_by_path(manifests_path, context.allocator)
	if manifests_error != nil do return {}, os_error(manifests_error)
	defer os.file_info_slice_delete(manifest_entries, context.allocator)
	for entry in manifest_entries {
		report.Manifest_Entries += 1
		if entry.type != .Regular || entry.size < 0 do return {}, .Corruption
		if entry.name != string(manifest_name[:]) {
			report.Unreferenced_Manifest_Candidates += 1
			report.Unreferenced_Manifest_Bytes += u64(entry.size)
		}
	}

	staging_path, staging_path_error := join_path(store.root, "staging")
	if staging_path_error != .None do return {}, staging_path_error
	defer delete(staging_path)
	staging_entries, staging_error := os.read_all_directory_by_path(staging_path, context.allocator)
	if staging_error != nil do return {}, os_error(staging_error)
	defer os.file_info_slice_delete(staging_entries, context.allocator)
	for entry in staging_entries {
		report.Staging_Entries += 1
		if entry.type == .Regular && entry.size > 0 do report.Staging_Regular_Bytes += u64(entry.size)
	}
	// A zero value is intentional and fixed for this slice. The report is not a
	// garbage collector and remains safe even when older Manifests are retained.
	report.Reclaim_Allowed = false
	return report, .None
}

// retention_report opens and independently verifies a selected Head before
// deriving the dry-run inventory. Command-line users receive zero local pins;
// embedded users call retention_status while their own Snapshots remain live.
retention_report :: proc(root: string) -> (Retention_Report, Error) {
	store, open_error := open(root)
	if open_error != .None do return {}, open_error
	defer close(&store)
	return retention_status(&store)
}

// Retention_Policy is deliberately explicit. Zero means retain only the
// selected Generation; it never implies that an unreferenced file is safe to
// delete. The policy is planning input for a later reclaimer, not a default
// garbage-collection setting.
Retention_Policy :: struct { Retain_Previous_Generations: u64 }

Retained_Closure :: struct {
	Generation:           u64,
	Manifest_ID:          [16]byte,
	Semantic_Extents:     u64,
	Projection_Extents:   u64,
	Operational_Extents:  u64,
	Operational_Indexes:  u64,
}

// Reclaim_Dry_Run_Plan is the writer-lock-held retained closure inventory. It
// has no deletion API and always reports Reclaim_Allowed=false in this slice.
Reclaim_Dry_Run_Plan :: struct {
	Policy:               Retention_Policy,
	Selected_Generation:  u64,
	Local_Snapshot_Pins:  u32,
	Retained:             [dynamic]Retained_Closure,
	Retained_Extents:     u64,
	Reclaim_Allowed:      bool,
}

destroy_reclaim_dry_run_plan :: proc(plan: ^Reclaim_Dry_Run_Plan) {
	if plan == nil do return
	delete(plan.Retained)
	plan^ = {}
}

@(private) Retention_Parent :: struct {
	has_parent:       bool,
	id:               [16]byte,
	digest:           [32]byte,
	generation:       u64,
}

@(private) reclaim_plan_has_manifest :: proc(plan: ^Reclaim_Dry_Run_Plan, id: [16]byte) -> bool {
	if plan == nil do return false
	for closure in plan.Retained do if id_equal(closure.Manifest_ID, id) do return true
	return false
}

// reclaim_plan_append_manifest checks one manifest's immutable identity and
// records the complete extent closure it names. It parses only metadata here;
// a future deletion path must independently verify every retained closure
// before it unlinks any file.
@(private) reclaim_plan_append_manifest :: proc(plan: ^Reclaim_Dry_Run_Plan, root: string, id: [16]byte, expected_generation: u64, expected_digest: [32]byte) -> (Retention_Parent, Error) {
	if plan == nil do return {}, .Invalid_Transaction
	if reclaim_plan_has_manifest(plan, id) do return {}, .Corruption
	filename := manifest_filename(id)
	relative, relative_error := join_path("manifests", string(filename[:]))
	if relative_error != .None do return {}, relative_error
	defer delete(relative)
	bytes, bytes_error := read_named(root, relative)
	if bytes_error != .None do return {}, bytes_error
	defer delete(bytes)
	actual_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, bytes[:], actual_digest[:])
	if !digest_equal(actual_digest, expected_digest) do return {}, .Corruption
	index, index_error := store_format.parse_manifest_index(bytes[:])
	if index_error != .None do return {}, format_error(index_error)
	defer store_format.destroy_manifest_index(&index)
	if !index.Has_Operational || index.Info.Generation != expected_generation || index.Operational.Generation != expected_generation do return {}, .Corruption
	closure := Retained_Closure{
		Generation = index.Info.Generation,
		Manifest_ID = id,
		Semantic_Extents = u64(len(index.Extents)),
		Projection_Extents = u64(len(index.Projections)),
		Operational_Extents = u64(len(index.Operational_Extents)),
		Operational_Indexes = u64(len(index.Operational_Indexes)),
	}
	if _, append_error := append(&plan.Retained, closure); append_error != nil do return {}, .Out_Of_Memory
	plan.Retained_Extents += closure.Semantic_Extents + closure.Projection_Extents + closure.Operational_Extents + closure.Operational_Indexes
	if index.Info.Generation == 0 do return {}, .None
	return {has_parent = true, id = index.Info.Parent_ID, digest = index.Info.Parent_Digest, generation = index.Info.Generation - 1}, .None
}

// retained_closure_inventory requires the serial writer lock to be held. It
// combines the caller's selected Generation ancestry with each local Snapshot
// closure, giving a future reclaimer one conservative candidate boundary.
retained_closure_inventory :: proc(store: ^Store, policy: Retention_Policy) -> (Reclaim_Dry_Run_Plan, Error) {
	if store == nil || !store.valid || !store.operational_ledger || !store.writer_active do return {}, .Invalid_Transaction
	if policy.Retain_Previous_Generations > 1_000_000 do return {}, .Invalid_Transaction
	plan := Reclaim_Dry_Run_Plan{Policy = policy, Selected_Generation = store.generation, Local_Snapshot_Pins = store.reader_pins, Retained = make([dynamic]Retained_Closure)}
	current_id, current_digest, current_generation := store.manifest_id, store.manifest_digest, store.generation
	for distance: u64 = 0; ; distance += 1 {
		parent, append_error := reclaim_plan_append_manifest(&plan, store.root, current_id, current_generation, current_digest)
		if append_error != .None { destroy_reclaim_dry_run_plan(&plan); return {}, append_error }
		if distance == policy.Retain_Previous_Generations || !parent.has_parent do break
		current_id, current_digest, current_generation = parent.id, parent.digest, parent.generation
	}
	for pin in store.pinned_closures {
		if pin.references == 0 || reclaim_plan_has_manifest(&plan, pin.manifest_id) do continue
		_, append_error := reclaim_plan_append_manifest(&plan, store.root, pin.manifest_id, pin.generation, pin.manifest_digest)
		if append_error != .None { destroy_reclaim_dry_run_plan(&plan); return {}, append_error }
	}
	plan.Reclaim_Allowed = false
	return plan, .None
}

// reclaim_dry_run_plan acquires the ordinary S6 writer lock only to freeze the
// inventory calculation. It commits nothing and releases that lock before the
// plan returns to the caller.
reclaim_dry_run_plan :: proc(root: string, policy: Retention_Policy) -> (Reclaim_Dry_Run_Plan, Error) {
	store, open_error := open(root)
	if open_error != .None do return {}, open_error
	defer close(&store)
	tx, begin_error := begin_operational(&store)
	if begin_error != .None do return {}, begin_error
	defer abort(&tx)
	return retained_closure_inventory(&store, policy)
}

// unpublished_status performs no cleanup. It exposes the amount of ignored
// work so an operator can decide whether to inspect/quarantine it. With no
// reclaimer in this increment, active Snapshots are inherently safe: nothing
// is unlinked while their immutable closure is pinned.
unpublished_status :: proc(store: ^Store) -> (Unpublished_Status, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	staging_path, staging_path_error := join_path(store.root, "staging")
	if staging_path_error != .None do return {}, staging_path_error
	defer delete(staging_path)
	staging_entries, staging_error := os.read_all_directory_by_path(staging_path, context.allocator)
	if staging_error != nil do return {}, os_error(staging_error)
	defer os.file_info_slice_delete(staging_entries, context.allocator)
	extents_path, extents_path_error := join_path(store.root, "extents")
	if extents_path_error != .None do return {}, extents_path_error
	defer delete(extents_path)
	extent_entries, extents_error := os.read_all_directory_by_path(extents_path, context.allocator)
	if extents_error != nil do return {}, os_error(extents_error)
	defer os.file_info_slice_delete(extent_entries, context.allocator)
	referenced := len(store.extents)
	if store.has_projections do referenced += 4
	if store.operational_ledger do referenced += len(store.operational_extents) + len(store.operational_indexes)
	candidates := len(extent_entries) - referenced
	if candidates < 0 do return {}, .Corruption
	return {Staging_Entries = len(staging_entries), Unreferenced_Extent_Candidates = candidates}, .None
}
