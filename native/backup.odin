// Snapshot-pinned, manifest-closure backup for S6 stores. It deliberately
// copies one verified immutable closure rather than recursively copying a live
// directory: unpublished staging, unreachable extents, and caller-owned source
// bytes are not backup authority.
package native

import "core:crypto/hash"
import "core:os"
import store_format "../format"

Backup_Report :: struct {
	Generation:         u64,
	Dataset_Digest:     [32]byte,
	Ledger_Digest:      [32]byte,
	Operational_Digest: [32]byte,
	Files:              u64,
	Bytes:              u64,
}

// Restore_Report describes a verified restore candidate. It intentionally
// contains no "active" flag: selecting a candidate as an application's live
// directory is an explicit operator filesystem action, never a side effect of
// restoring bytes from a backup.
Restore_Report :: struct {
	Generation:         u64,
	Dataset_Digest:     [32]byte,
	Ledger_Digest:      [32]byte,
	Operational_Digest: [32]byte,
	Files:              u64,
	Bytes:              u64,
}

@(private) backup_create_layout :: proc(root: string) -> Error {
	if len(root) == 0 do return .Invalid_Path
	if os.exists(root) do return .Already_Exists
	if make_error := os.make_directory(root); make_error != nil do return os_error(make_error)
	parent, _ := os.split_path(root)
	if len(parent) == 0 do parent = "."
	if parent_sync_error := sync_directory(parent); parent_sync_error != .None do return parent_sync_error
	directories := [4]string{"manifests", "extents", "staging", "lost+found"}
	for name in directories {
		if directory_error := make_child_directory(root, name); directory_error != .None do return directory_error
	}
	return sync_directory(root)
}

// backup_copy_named verifies a byte-for-byte copy with SHA-256 after durable
// publication in the destination. Object/manifest framing receives an
// additional independent verification when backup opens the finished closure.
@(private) backup_copy_named :: proc(source_root, source_name, staging_directory, destination_directory, destination_name: string, files, bytes: ^u64) -> Error {
	source, source_error := read_named(source_root, source_name)
	if source_error != .None do return source_error
	defer delete(source)
	source_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, source[:], source_digest[:])
	if write_error := write_staged(staging_directory, "backup-copy", destination_directory, destination_name, source[:]); write_error != .None do return write_error
	destination_path, path_error := join_path(destination_directory, destination_name)
	if path_error != .None do return path_error
	defer delete(destination_path)
	destination, destination_error := os.read_entire_file(destination_path, context.allocator)
	if destination_error != nil do return os_error(destination_error)
	defer delete(destination)
	destination_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, destination, destination_digest[:])
	if !digest_equal(source_digest, destination_digest) do return .Corruption
	files^ += 1
	bytes^ += u64(len(source))
	return .None
}

@(private) backup_copy_extent :: proc(source_root, staging_directory, extents_directory: string, descriptor: store_format.Extent_Descriptor, files, bytes: ^u64) -> Error {
	filename := extent_filename(descriptor.ID)
	relative, relative_error := join_path("extents", string(filename[:]))
	if relative_error != .None do return relative_error
	defer delete(relative)
	return backup_copy_named(source_root, relative, staging_directory, extents_directory, string(filename[:]), files, bytes)
}

// backup creates a new verified S6 container at destination_root. The source
// Snapshot is pinned for the complete copy, so later local retention/reclaim
// work must keep its selected closure reachable. Destination must not exist;
// failures deliberately leave any partial directory unselected and require
// operator inspection rather than automatic destructive cleanup.
backup :: proc(source_root, destination_root: string) -> (Backup_Report, Error) {
	if len(source_root) == 0 || len(destination_root) == 0 do return {}, .Invalid_Path
	source, source_open_error := open(source_root)
	if source_open_error != .None do return {}, source_open_error
	defer close(&source)
	view, snapshot_error := snapshot(&source)
	if snapshot_error != .None do return {}, snapshot_error
	defer destroy_snapshot(&view)
	if !view.operational_ledger do return {}, .Unsupported_Format

	manifest_name := manifest_filename(source.manifest_id)
	manifest_relative, manifest_relative_error := join_path("manifests", string(manifest_name[:]))
	if manifest_relative_error != .None do return {}, manifest_relative_error
	defer delete(manifest_relative)
	manifest_bytes, manifest_read_error := read_named(source_root, manifest_relative)
	if manifest_read_error != .None do return {}, manifest_read_error
	defer delete(manifest_bytes)
	manifest_index, manifest_index_error := store_format.parse_manifest_index(manifest_bytes[:])
	if manifest_index_error != .None do return {}, format_error(manifest_index_error)
	defer store_format.destroy_manifest_index(&manifest_index)
	if !manifest_index.Has_Operational || manifest_index.Info.Generation != view.generation || manifest_index.Operational.Generation != view.generation ||
		!digest_equal(manifest_index.Info.Dataset_Digest, view.dataset_digest) || !digest_equal(manifest_index.Info.Ledger_Digest, view.ledger_digest) ||
		!digest_equal(manifest_index.Operational.Operational_Digest, view.operational_digest) {
		return {}, .Corruption
	}

	if layout_error := backup_create_layout(destination_root); layout_error != .None do return {}, layout_error
	staging_directory, staging_error := make_transaction_staging(destination_root, new_id())
	if staging_error != .None do return {}, staging_error
	defer delete(staging_directory)
	manifests_directory, manifests_directory_error := join_path(destination_root, "manifests")
	if manifests_directory_error != .None do return {}, manifests_directory_error
	defer delete(manifests_directory)
	extents_directory, extents_directory_error := join_path(destination_root, "extents")
	if extents_directory_error != .None do return {}, extents_directory_error
	defer delete(extents_directory)

	files, bytes: u64
	if copy_error := backup_copy_named(source_root, "FORMAT", staging_directory, destination_root, "FORMAT", &files, &bytes); copy_error != .None do return {}, copy_error
	if copy_error := backup_copy_named(source_root, "writer.lock", staging_directory, destination_root, "writer.lock", &files, &bytes); copy_error != .None do return {}, copy_error
	for descriptor in manifest_index.Extents {
		if copy_error := backup_copy_extent(source_root, staging_directory, extents_directory, descriptor, &files, &bytes); copy_error != .None do return {}, copy_error
	}
	for descriptor in manifest_index.Projections {
		if copy_error := backup_copy_extent(source_root, staging_directory, extents_directory, descriptor.Extent, &files, &bytes); copy_error != .None do return {}, copy_error
	}
	for descriptor in manifest_index.Operational_Extents {
		if copy_error := backup_copy_extent(source_root, staging_directory, extents_directory, descriptor, &files, &bytes); copy_error != .None do return {}, copy_error
	}
	for descriptor in manifest_index.Operational_Indexes {
		if copy_error := backup_copy_extent(source_root, staging_directory, extents_directory, descriptor.Extent, &files, &bytes); copy_error != .None do return {}, copy_error
	}
	if copy_error := backup_copy_named(source_root, manifest_relative, staging_directory, manifests_directory, string(manifest_name[:]), &files, &bytes); copy_error != .None do return {}, copy_error

	// New Head slots select precisely the copied closure. Keeping the source
	// container and manifest IDs preserves all on-disk cross references; epoch
	// one is a fresh destination-local publication history, not a new Generation.
	backup_head := make_head(source.container_id, source.manifest_id, 1, view.generation, source.manifest_digest, view.dataset_digest, view.ledger_digest, view.operational_digest)
	defer delete(backup_head)
	// Both slots are valid and equal. Either may be selected after an interrupted
	// destination write; their equality prevents an unreferenced older Head from
	// making this closure depend on a manifest that was deliberately excluded.
	if write_error := write_staged(staging_directory, "backup-head-b", destination_root, "HEAD.B", backup_head[:]); write_error != .None do return {}, write_error
	if write_error := write_staged(staging_directory, "backup-head-a", destination_root, "HEAD.A", backup_head[:]); write_error != .None do return {}, write_error
	files += 2
	bytes += u64(len(backup_head) * 2)
	if remove_error := os.remove(staging_directory); remove_error == nil {
		staging_root, staging_root_error := join_path(destination_root, "staging")
		if staging_root_error == .None {
			_ = sync_directory(staging_root)
			delete(staging_root)
		}
	}

	// A directory is a successful backup only once a fresh open replays and
	// independently verifies its copied closure. This is intentionally not a
	// restore operation: P5.3 will add operator-controlled target replacement.
	verified, verified_open_error := open(destination_root)
	if verified_open_error != .None do return {}, verified_open_error
	defer close(&verified)
	if verified.generation != view.generation || !verified.operational_ledger ||
		!digest_equal(verified.dataset_digest, view.dataset_digest) || !digest_equal(verified.ledger_digest, view.ledger_digest) ||
		!digest_equal(verified.operational_digest, view.operational_digest) {
		return {}, .Corruption
	}
	return {Generation = view.generation, Dataset_Digest = view.dataset_digest, Ledger_Digest = view.ledger_digest, Operational_Digest = view.operational_digest, Files = files, Bytes = bytes}, .None
}

// restore materializes backup_root as a newly verified candidate_root. The
// implementation deliberately reuses the exact snapshot-pinned closure copier
// and its byte-hash/fresh-open checks; a backup is therefore restored as data,
// not trusted merely because it is called a backup. candidate_root must not
// exist, so this operation cannot overwrite a live Store.
restore :: proc(backup_root, candidate_root: string) -> (Restore_Report, Error) {
	backup_report, backup_error := backup(backup_root, candidate_root)
	if backup_error != .None do return {}, backup_error
	candidate, check_error := check(candidate_root)
	if check_error != .None do return {}, check_error
	if !candidate.Operational_Ledger || candidate.Generation != backup_report.Generation ||
		!digest_equal(candidate.Dataset_Digest, backup_report.Dataset_Digest) || !digest_equal(candidate.Ledger_Digest, backup_report.Ledger_Digest) ||
		!digest_equal(candidate.Operational_Digest, backup_report.Operational_Digest) {
		return {}, .Corruption
	}
	return {
		Generation = backup_report.Generation,
		Dataset_Digest = backup_report.Dataset_Digest,
		Ledger_Digest = backup_report.Ledger_Digest,
		Operational_Digest = backup_report.Operational_Digest,
		Files = backup_report.Files,
		Bytes = backup_report.Bytes,
	}, .None
}
