// Crash injection is deliberately confined to this local lab. The command
// harness configures exactly one point and exits the process without running
// defers, so lock release and recovery are exercised as they are after an
// actual process loss rather than as an ordinary returned write error.
package native

import "core:os"

Crash_Point :: enum {
	None,
	Before_Extent_Write,
	After_Extent_Write,
	After_Extent_File_Sync,
	After_Extent_Rename,
	After_Extent_Directory_Sync,
	Before_Projection_Write,
	After_Projection_Write,
	After_Projection_File_Sync,
	After_Projection_Rename,
	After_Projection_Directory_Sync,
	Before_Manifest_Write,
	After_Manifest_Write,
	After_Manifest_File_Sync,
	After_Manifest_Rename,
	After_Manifest_Directory_Sync,
	Before_Head_Write,
	After_Head_Write,
	After_Head_File_Sync,
	After_Head_Rename,
	After_Head_Directory_Sync,
	// These four names map Garden W8's logical publication contract onto S6's
	// actual durable boundaries. They are intentionally separate from the
	// byte-level S2 matrix above, so the workload gate remains readable even
	// if the individual extent layout evolves.
	S6_After_Content_Blob_Staged,
	S6_After_Ledger_Prepared,
	S6_After_Quad_And_Index_Staged,
	S6_After_Commit_Record_Durable,
	S7_Before_Reclaim_Delete,
	S7_After_Reclaim_Delete,
	S7_After_Reclaim_Directory_Sync,
}

@(private) Publish_Kind :: enum { None, Extent, Projection, Manifest, Head }
@(private) Publish_Phase :: enum { After_Write, After_File_Sync, After_Rename, After_Directory_Sync }

@(private) harness_crash_point: Crash_Point

// Reclaim fault injection returns a bounded ordinary error instead of killing
// the process. It exists only to prove the postcondition of a failed unlink or
// directory sync; it is not a production filesystem abstraction.
@(private) Reclaim_Fault_Point :: enum {
	None,
	Before_Remove,
	Before_Directory_Sync,
}

@(private) harness_reclaim_fault: Reclaim_Fault_Point

// set_harness_crash_point recognizes the stable command names used by the
// local process-kill matrix. It is not part of a future public Store API.
set_harness_crash_point :: proc(name: string) -> Error {
	switch name {
	case "extent-before-write": harness_crash_point = .Before_Extent_Write
	case "extent-after-write": harness_crash_point = .After_Extent_Write
	case "extent-after-file-sync": harness_crash_point = .After_Extent_File_Sync
	case "extent-after-rename": harness_crash_point = .After_Extent_Rename
	case "extent-after-directory-sync": harness_crash_point = .After_Extent_Directory_Sync
	case "projection-before-write": harness_crash_point = .Before_Projection_Write
	case "projection-after-write": harness_crash_point = .After_Projection_Write
	case "projection-after-file-sync": harness_crash_point = .After_Projection_File_Sync
	case "projection-after-rename": harness_crash_point = .After_Projection_Rename
	case "projection-after-directory-sync": harness_crash_point = .After_Projection_Directory_Sync
	case "manifest-before-write": harness_crash_point = .Before_Manifest_Write
	case "manifest-after-write": harness_crash_point = .After_Manifest_Write
	case "manifest-after-file-sync": harness_crash_point = .After_Manifest_File_Sync
	case "manifest-after-rename": harness_crash_point = .After_Manifest_Rename
	case "manifest-after-directory-sync": harness_crash_point = .After_Manifest_Directory_Sync
	case "head-before-write": harness_crash_point = .Before_Head_Write
	case "head-after-write": harness_crash_point = .After_Head_Write
	case "head-after-file-sync": harness_crash_point = .After_Head_File_Sync
	case "head-after-rename": harness_crash_point = .After_Head_Rename
	case "head-after-directory-sync": harness_crash_point = .After_Head_Directory_Sync
	case "s6-after-content-blob-staged": harness_crash_point = .S6_After_Content_Blob_Staged
	case "s6-after-ledger-prepared": harness_crash_point = .S6_After_Ledger_Prepared
	case "s6-after-quad-and-index-staged": harness_crash_point = .S6_After_Quad_And_Index_Staged
	case "s6-after-commit-record-durable": harness_crash_point = .S6_After_Commit_Record_Durable
	case "s7-before-reclaim-delete": harness_crash_point = .S7_Before_Reclaim_Delete
	case "s7-after-reclaim-delete": harness_crash_point = .S7_After_Reclaim_Delete
	case "s7-after-reclaim-directory-sync": harness_crash_point = .S7_After_Reclaim_Directory_Sync
	case: return .Invalid_Transaction
	}
	return .None
}

set_harness_reclaim_fault :: proc(name: string) -> Error {
	switch name {
	case "none": harness_reclaim_fault = .None
	case "s7-reclaim-remove-failure": harness_reclaim_fault = .Before_Remove
	case "s7-reclaim-directory-sync-failure": harness_reclaim_fault = .Before_Directory_Sync
	case: return .Invalid_Transaction
	}
	return .None
}

@(private) publish_crash_point :: proc(kind: Publish_Kind, phase: Publish_Phase) -> Crash_Point {
	switch kind {
	case .Extent:
		switch phase {
		case .After_Write: return .After_Extent_Write
		case .After_File_Sync: return .After_Extent_File_Sync
		case .After_Rename: return .After_Extent_Rename
		case .After_Directory_Sync: return .After_Extent_Directory_Sync
		}
	case .Projection:
		switch phase {
		case .After_Write: return .After_Projection_Write
		case .After_File_Sync: return .After_Projection_File_Sync
		case .After_Rename: return .After_Projection_Rename
		case .After_Directory_Sync: return .After_Projection_Directory_Sync
		}
	case .Manifest:
		switch phase {
		case .After_Write: return .After_Manifest_Write
		case .After_File_Sync: return .After_Manifest_File_Sync
		case .After_Rename: return .After_Manifest_Rename
		case .After_Directory_Sync: return .After_Manifest_Directory_Sync
		}
	case .Head:
		switch phase {
		case .After_Write: return .After_Head_Write
		case .After_File_Sync: return .After_Head_File_Sync
		case .After_Rename: return .After_Head_Rename
		case .After_Directory_Sync: return .After_Head_Directory_Sync
		}
	case .None:
	}
	return .None
}

@(private) terminate_at :: proc(point: Crash_Point) {
	if point != .None && harness_crash_point == point do os.exit(86)
}
