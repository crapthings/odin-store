// Conservative physical reclaim for S6's immutable full-checkpoint writer.
// It consumes an explicit, writer-lock-held retention plan and can only remove
// recognized files outside every retained closure. It never rewrites authority,
// touches staging, or follows caller-owned source locators.
package native

import "core:os"
import store_format "../format"

Reclaim_Report :: struct {
	Generation:             u64,
	Dataset_Digest:         [32]byte,
	Ledger_Digest:          [32]byte,
	Operational_Digest:     [32]byte,
	Retained_Closures:      u64,
	Extent_Candidates:      u64,
	Manifest_Candidates:    u64,
	Extents_Removed:        u64,
	Manifests_Removed:      u64,
	Bytes_Removed:          u64,
	Unknown_Entries_Skipped:u64,
}

@(private) Reclaim_Protected_Set :: struct {
	manifests: [dynamic][16]byte,
	extents:   [dynamic][16]byte,
}

@(private) destroy_reclaim_protected_set :: proc(set: ^Reclaim_Protected_Set) {
	if set == nil do return
	delete(set.manifests)
	delete(set.extents)
	set^ = {}
}

@(private) reclaim_id_contains :: proc(values: [dynamic][16]byte, id: [16]byte) -> bool {
	for value in values do if id_equal(value, id) do return true
	return false
}

@(private) reclaim_append_id :: proc(values: ^[dynamic][16]byte, id: [16]byte) -> Error {
	if reclaim_id_contains(values^, id) do return .None
	if _, append_error := append(values, id); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) reclaim_protect_manifest_closure :: proc(set: ^Reclaim_Protected_Set, root: string, closure: Retained_Closure) -> Error {
	if set == nil do return .Invalid_Transaction
	if append_error := reclaim_append_id(&set.manifests, closure.Manifest_ID); append_error != .None do return append_error
	filename := manifest_filename(closure.Manifest_ID)
	relative, relative_error := join_path("manifests", string(filename[:]))
	if relative_error != .None do return relative_error
	defer delete(relative)
	bytes, bytes_error := read_named(root, relative)
	if bytes_error != .None do return bytes_error
	defer delete(bytes)
	index, index_error := store_format.parse_manifest_index(bytes[:])
	if index_error != .None do return format_error(index_error)
	defer store_format.destroy_manifest_index(&index)
	if !index.Has_Operational || index.Info.Generation != closure.Generation || index.Operational.Generation != closure.Generation do return .Corruption
	for descriptor in index.Extents {
		if append_error := reclaim_append_id(&set.extents, descriptor.ID); append_error != .None do return append_error
	}
	for descriptor in index.Projections {
		if append_error := reclaim_append_id(&set.extents, descriptor.Extent.ID); append_error != .None do return append_error
	}
	for descriptor in index.Operational_Extents {
		if append_error := reclaim_append_id(&set.extents, descriptor.ID); append_error != .None do return append_error
	}
	for descriptor in index.Operational_Indexes {
		if append_error := reclaim_append_id(&set.extents, descriptor.Extent.ID); append_error != .None do return append_error
	}
	return .None
}

@(private) reclaim_hex_name :: proc(name, suffix: string) -> bool {
	if len(name) != 36 || len(suffix) != 4 || name[32:] != suffix do return false
	for part in name[:32] {
		if !(part >= '0' && part <= '9') && !(part >= 'a' && part <= 'f') do return false
	}
	return true
}

@(private) reclaim_known_extent :: proc(directory, name: string) -> (id: [16]byte, bytes: u64, known: bool, error: Error) {
	if !reclaim_hex_name(name, ".ode") do return {}, 0, false, .None
	path, path_error := join_path(directory, name)
	if path_error != .None do return {}, 0, false, path_error
	defer delete(path)
	info, stat_error := os.stat(path, context.allocator)
	if stat_error != nil do return {}, 0, false, os_error(stat_error)
	defer os.file_info_delete(info, context.allocator)
	if info.type != .Regular || info.size < 0 do return {}, 0, false, .None
	data, read_error := os.read_entire_file(path, context.allocator)
	if read_error != nil do return {}, 0, false, os_error(read_error)
	defer delete(data)
	object, parse_error := store_format.parse_extent(data[:])
	if parse_error != .None do return {}, 0, false, .None
	expected := extent_filename(object.object_id)
	if name != string(expected[:]) do return {}, 0, false, .None
	return object.object_id, u64(info.size), true, .None
}

@(private) reclaim_known_manifest :: proc(directory, name: string) -> (id: [16]byte, bytes: u64, known: bool, error: Error) {
	if !reclaim_hex_name(name, ".odm") do return {}, 0, false, .None
	path, path_error := join_path(directory, name)
	if path_error != .None do return {}, 0, false, path_error
	defer delete(path)
	info, stat_error := os.stat(path, context.allocator)
	if stat_error != nil do return {}, 0, false, os_error(stat_error)
	defer os.file_info_delete(info, context.allocator)
	if info.type != .Regular || info.size < 0 do return {}, 0, false, .None
	data, read_error := os.read_entire_file(path, context.allocator)
	if read_error != nil do return {}, 0, false, os_error(read_error)
	defer delete(data)
	object, parse_error := store_format.parse_manifest(data[:])
	if parse_error != .None do return {}, 0, false, .None
	expected := manifest_filename(object.object_id)
	if name != string(expected[:]) do return {}, 0, false, .None
	return object.object_id, u64(info.size), true, .None
}

@(private) reclaim_remove_file :: proc(directory, name: string, fault: Reclaim_Fault_Point) -> Error {
	terminate_at(.S7_Before_Reclaim_Delete)
	if fault == .Before_Remove do return .Io
	path, path_error := join_path(directory, name)
	if path_error != .None do return path_error
	defer delete(path)
	if remove_error := os.remove(path); remove_error != nil do return os_error(remove_error)
	terminate_at(.S7_After_Reclaim_Delete)
	if fault == .Before_Directory_Sync do return .Durability
	if sync_error := sync_directory(directory); sync_error != .None do return sync_error
	terminate_at(.S7_After_Reclaim_Directory_Sync)
	return .None
}

@(private) reclaim_extents :: proc(directory: string, protected: ^Reclaim_Protected_Set, report: ^Reclaim_Report, fault: Reclaim_Fault_Point) -> Error {
	if protected == nil || report == nil do return .Invalid_Transaction
	entries, entries_error := os.read_all_directory_by_path(directory, context.allocator)
	if entries_error != nil do return os_error(entries_error)
	defer os.file_info_slice_delete(entries, context.allocator)
	for entry in entries {
		id, bytes, known, known_error := reclaim_known_extent(directory, entry.name)
		if known_error != .None do return known_error
		if !known { report.Unknown_Entries_Skipped += 1; continue }
		if reclaim_id_contains(protected.extents, id) do continue
		report.Extent_Candidates += 1
		if remove_error := reclaim_remove_file(directory, entry.name, fault); remove_error != .None do return remove_error
		report.Extents_Removed += 1
		report.Bytes_Removed += bytes
	}
	return .None
}

@(private) reclaim_manifests :: proc(directory: string, protected: ^Reclaim_Protected_Set, report: ^Reclaim_Report, fault: Reclaim_Fault_Point) -> Error {
	if protected == nil || report == nil do return .Invalid_Transaction
	entries, entries_error := os.read_all_directory_by_path(directory, context.allocator)
	if entries_error != nil do return os_error(entries_error)
	defer os.file_info_slice_delete(entries, context.allocator)
	for entry in entries {
		id, bytes, known, known_error := reclaim_known_manifest(directory, entry.name)
		if known_error != .None do return known_error
		if !known { report.Unknown_Entries_Skipped += 1; continue }
		if reclaim_id_contains(protected.manifests, id) do continue
		report.Manifest_Candidates += 1
		if remove_error := reclaim_remove_file(directory, entry.name, fault); remove_error != .None do return remove_error
		report.Manifests_Removed += 1
		report.Bytes_Removed += bytes
	}
	return .None
}

// reclaim_store accepts only an explicit retention policy. It must receive the
// live Store object so its local Snapshot registry can reject unsafe reclaim.
// A crash can leave garbage behind but cannot change the selected Head or
// remove a protected closure member.
@(private) reclaim_store_with_fault :: proc(store: ^Store, policy: Retention_Policy, fault: Reclaim_Fault_Point) -> (Reclaim_Report, Error) {
	if store == nil || !store.valid || !store.operational_ledger do return {}, .Invalid_Transaction
	tx, begin_error := begin_operational(store)
	if begin_error != .None do return {}, begin_error
	defer abort(&tx)
	if store.reader_pins != 0 do return {}, .Readers_Pinned
	plan, plan_error := retained_closure_inventory(store, policy)
	if plan_error != .None do return {}, plan_error
	defer destroy_reclaim_dry_run_plan(&plan)
	protected := Reclaim_Protected_Set{manifests = make([dynamic][16]byte), extents = make([dynamic][16]byte)}
	defer destroy_reclaim_protected_set(&protected)
	for closure in plan.Retained {
		if protect_error := reclaim_protect_manifest_closure(&protected, store.root, closure); protect_error != .None do return {}, protect_error
	}
	extents_directory, extents_directory_error := join_path(store.root, "extents")
	if extents_directory_error != .None do return {}, extents_directory_error
	defer delete(extents_directory)
	manifests_directory, manifests_directory_error := join_path(store.root, "manifests")
	if manifests_directory_error != .None do return {}, manifests_directory_error
	defer delete(manifests_directory)
	report := Reclaim_Report{
		Generation = store.generation,
		Dataset_Digest = store.dataset_digest,
		Ledger_Digest = store.ledger_digest,
		Operational_Digest = store.operational_digest,
		Retained_Closures = u64(len(plan.Retained)),
	}
	if reclaim_error := reclaim_extents(extents_directory, &protected, &report, fault); reclaim_error != .None do return {}, reclaim_error
	if reclaim_error := reclaim_manifests(manifests_directory, &protected, &report, fault); reclaim_error != .None do return {}, reclaim_error
	return report, .None
}

// reclaim_store snapshots the command harness fault once at operation start.
// Production callers normally receive .None; command-process fault injection
// keeps its existing behavior without leaking a mutable global decision into
// later unlink calls.
reclaim_store :: proc(store: ^Store, policy: Retention_Policy) -> (Reclaim_Report, Error) {
	return reclaim_store_with_fault(store, policy, harness_reclaim_fault)
}

// reclaim is the command-oriented wrapper. It opens and verifies one Store in
// this process, so it has no caller-held Snapshot pins; embedded callers that
// need pin protection must use reclaim_store on their existing Store object.
reclaim :: proc(root: string, policy: Retention_Policy) -> (Reclaim_Report, Error) {
	store, open_error := open(root)
	if open_error != .None do return {}, open_error
	defer close(&store)
	return reclaim_store(&store, policy)
}

// Test-only deterministic injection avoids the process-global command harness
// when Odin's test runner executes independent reclaim cases concurrently.
@(private) reclaim_with_fault :: proc(root: string, policy: Retention_Policy, fault: Reclaim_Fault_Point) -> (Reclaim_Report, Error) {
	store, open_error := open(root)
	if open_error != .None do return {}, open_error
	defer close(&store)
	return reclaim_store_with_fault(&store, policy, fault)
}
