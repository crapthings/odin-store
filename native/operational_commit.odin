// Atomic publication for an S6 transaction. This first writer increment
// intentionally checkpoints both authority planes each Generation. It keeps
// the verifier/publisher invariant simple while S6.5 establishes workload and
// compaction evidence for introducing deltas.
package native

import "core:crypto/hash"
import "core:os"
import store_format "../format"

@(private) operational_projection_stage_name :: proc(kind: store_format.Projection_Kind) -> string {
	switch kind {
	case .GSPO: return "operational-projection-gspo"
	case .GOSP: return "operational-projection-gosp"
	case .GPOS: return "operational-projection-gpos"
	case .POSG: return "operational-projection-posg"
	}
	return "operational-projection-invalid"
}

// commit_operational serializes the complete staged semantic and operational
// closures, rebuilds all derived structures, verifies the exact proposed Head,
// and only then publishes immutable files followed by the alternate Head.
// Nothing visible is modified until that final Head rename succeeds.
@(private) commit_operational :: proc(transaction: ^Transaction) -> (u64, Error) {
	if transaction == nil || !transaction.active || transaction.base == nil || !transaction.operational_ledger do return 0, .Invalid_Transaction
	if !transaction.changed {
		generation := transaction.base.generation
		abort(transaction)
		return generation, .None
	}
	base := transaction.base
	if !base.operational_ledger || transaction.next == 0 || transaction.next <= base.generation do return 0, .Invalid_Transaction
	generation := transaction.next

	semantic_bytes, semantic_descriptor, semantic_error := make_checkpoint(&transaction.state, generation, new_id())
	if semantic_error != .None do return 0, semantic_error
	defer delete(semantic_bytes)
	semantic_inputs := [1]store_format.Extent_Input{{bytes = semantic_bytes[:]}}
	semantic_highs := semantic_high_waters(&transaction.state)
	dataset_digest, ledger_digest, digest_error := store_format.semantic_digests_from_extents(semantic_inputs[:], generation, semantic_highs)
	if digest_error != .None do return 0, format_error(digest_error)

	candidate_view := Snapshot{generation = generation, dataset_digest = dataset_digest, state = transaction.state, valid = true}
	projection_set, projection_set_error := rebuild_projection_set(&candidate_view)
	if projection_set_error != .None do return 0, projection_set_error
	defer destroy_projection_set(&projection_set)
	projection_objects, projection_object_error := make_projection_objects(&projection_set, generation, dataset_digest)
	if projection_object_error != .None do return 0, projection_object_error
	defer destroy_projection_objects(&projection_objects)
	projection_descriptors := make([dynamic]store_format.Projection_Descriptor)
	defer delete(projection_descriptors)
	projection_inputs := make([dynamic]store_format.Extent_Input)
	defer delete(projection_inputs)
	for object in projection_objects {
		if _, append_error := append(&projection_descriptors, object.Descriptor); append_error != nil do return 0, .Out_Of_Memory
		if _, append_error := append(&projection_inputs, store_format.Extent_Input{bytes = object.Bytes[:]}); append_error != nil do return 0, .Out_Of_Memory
	}

	operational_bytes, operational_descriptor, operational_checkpoint_error := make_operational_checkpoint(&transaction.operational_state, generation, new_id())
	if operational_checkpoint_error != .None do return 0, operational_checkpoint_error
	defer delete(operational_bytes)
	operational_inputs := [1]store_format.Extent_Input{{bytes = operational_bytes[:]}}
	operational_highs := operational_high_waters(&transaction.operational_state)
	operational_digest, operational_digest_error := store_format.operational_digests_from_extents(semantic_inputs[:], operational_inputs[:], generation, semantic_highs, operational_highs)
	if operational_digest_error != .None do return 0, format_error(operational_digest_error)
	index_objects, index_object_error := make_operational_index_objects(&transaction.state, &transaction.operational_state, generation, operational_digest)
	if index_object_error != .None do return 0, index_object_error
	defer destroy_operational_index_objects(&index_objects)
	operational_indexes := make([dynamic]store_format.Operational_Index_Descriptor)
	defer delete(operational_indexes)
	index_inputs := make([dynamic]store_format.Extent_Input)
	defer delete(index_inputs)
	for object in index_objects {
		if _, append_error := append(&operational_indexes, object.descriptor); append_error != nil do return 0, .Out_Of_Memory
		if _, append_error := append(&index_inputs, store_format.Extent_Input{bytes = object.bytes[:]}); append_error != nil do return 0, .Out_Of_Memory
	}
	semantic_references := make([dynamic]store_format.Extent_Descriptor)
	defer delete(semantic_references)
	if _, append_error := append(&semantic_references, semantic_descriptor); append_error != nil do return 0, .Out_Of_Memory
	operational_references := make([dynamic]store_format.Extent_Descriptor)
	defer delete(operational_references)
	if _, append_error := append(&operational_references, operational_descriptor); append_error != nil do return 0, .Out_Of_Memory
	manifest_id := new_id()
	manifest, manifest_error := make_generation_operational_manifest(manifest_id, generation, base.manifest_id, base.manifest_digest, semantic_descriptor, semantic_references[:], projection_descriptors[:], operational_references[:], operational_indexes[:], semantic_highs, operational_highs, dataset_digest, ledger_digest, operational_digest)
	if manifest_error != .None do return 0, manifest_error
	defer delete(manifest)
	manifest_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, manifest[:], manifest_digest[:])
	new_head := make_head(base.container_id, manifest_id, base.head_epoch + 1, generation, manifest_digest, dataset_digest, ledger_digest, operational_digest)
	defer delete(new_head)

	format_bytes, format_read_error := read_named(base.root, "FORMAT")
	if format_read_error != .None do return 0, format_read_error
	defer delete(format_bytes)
	head_a, head_a_read_error := read_named(base.root, "HEAD.A")
	if head_a_read_error != .None do return 0, head_a_read_error
	defer delete(head_a)
	head_b, head_b_read_error := read_named(base.root, "HEAD.B")
	if head_b_read_error != .None do return 0, head_b_read_error
	defer delete(head_b)
	if base.active_head_a {
		if verify_error := store_format.verify_operational_container(format_bytes[:], head_a[:], new_head[:], manifest[:], semantic_inputs[:], projection_inputs[:], operational_inputs[:], index_inputs[:]); verify_error != .None do return 0, format_error(verify_error)
	} else {
		if verify_error := store_format.verify_operational_container(format_bytes[:], new_head[:], head_b[:], manifest[:], semantic_inputs[:], projection_inputs[:], operational_inputs[:], index_inputs[:]); verify_error != .None do return 0, format_error(verify_error)
	}
	// Retain a decoded view of the exact Q6/Q7 bytes that passed the proposed
	// Head verification.  This is transferred only after the new Head is
	// durable, keeping in-memory Snapshot queries aligned with publication.
	query_indexes: Operational_Query_Indexes
	if query_index_error := load_operational_query_indexes(&query_indexes, &transaction.state, &transaction.operational_state, operational_indexes[:], index_inputs[:], generation, operational_digest); query_index_error != .None do return 0, query_index_error
	defer destroy_operational_query_indexes(&query_indexes)

	transaction_directory, staging_error := make_transaction_staging(base.root, new_id())
	if staging_error != .None do return 0, staging_error
	defer delete(transaction_directory)
	extents_directory, extents_directory_error := join_path(base.root, "extents")
	if extents_directory_error != .None do return 0, extents_directory_error
	defer delete(extents_directory)
	semantic_name := extent_filename(semantic_descriptor.ID)
	// Garden calls this phase "after_content_blob_staged". S6 deliberately
	// does not own source blobs: callers retain bytes and pass their immutable
	// digest/chunk records here. At this point the complete S6 closure has been
	// encoded and independently verified, but no authority extent is visible.
	terminate_at(.S6_After_Content_Blob_Staged)
	terminate_at(.Before_Extent_Write)
	if write_error := write_staged(transaction_directory, "operational-semantic", extents_directory, string(semantic_name[:]), semantic_bytes[:], .Extent); write_error != .None do return 0, write_error
	for object in projection_objects {
		projection_name := extent_filename(object.Descriptor.Extent.ID)
		terminate_at(.Before_Projection_Write)
		if write_error := write_staged(transaction_directory, operational_projection_stage_name(object.Kind), extents_directory, string(projection_name[:]), object.Bytes[:], .Projection); write_error != .None do return 0, write_error
	}
	operational_name := extent_filename(operational_descriptor.ID)
	terminate_at(.Before_Extent_Write)
	if write_error := write_staged(transaction_directory, "operational-ledger", extents_directory, string(operational_name[:]), operational_bytes[:], .Extent); write_error != .None do return 0, write_error
	// The ledger is durable but cannot be selected until the new Head is
	// durable. A restart must therefore still resolve the old complete closure.
	terminate_at(.S6_After_Ledger_Prepared)
	for object, index in index_objects {
		index_name := extent_filename(object.descriptor.Extent.ID)
		stage_name := index == 0 ? "operational-q6" : "operational-q7"
		terminate_at(.Before_Extent_Write)
		if write_error := write_staged(transaction_directory, stage_name, extents_directory, string(index_name[:]), object.bytes[:], .Extent); write_error != .None do return 0, write_error
	}
	// Semantic quads/projections, ledger, and both Q6/Q7 indexes are all staged
	// durably. The manifest and Head have not been published, so they remain
	// unreachable authority after process loss.
	terminate_at(.S6_After_Quad_And_Index_Staged)
	manifests_directory, manifests_directory_error := join_path(base.root, "manifests")
	if manifests_directory_error != .None do return 0, manifests_directory_error
	defer delete(manifests_directory)
	manifest_name := manifest_filename(manifest_id)
	terminate_at(.Before_Manifest_Write)
	if write_error := write_staged(transaction_directory, "operational-manifest", manifests_directory, string(manifest_name[:]), manifest[:], .Manifest); write_error != .None do return 0, write_error
	target_head := base.active_head_a ? "HEAD.B" : "HEAD.A"
	terminate_at(.Before_Head_Write)
	if write_error := write_staged(transaction_directory, "operational-head", base.root, target_head, new_head[:], .Head); write_error != .None do return 0, write_error
	// The alternate Head is the commit record. Its completed staged write
	// includes its directory sync, so restart must choose the full new closure.
	terminate_at(.S6_After_Commit_Record_Durable)
	if remove_error := os.remove(transaction_directory); remove_error == nil {
		staging_root, staging_root_error := join_path(base.root, "staging")
		if staging_root_error == .None {
			_ = sync_directory(staging_root)
			delete(staging_root)
		}
	}

	destroy_semantic_state(&base.state)
	destroy_operational_state(&base.operational_state)
	destroy_operational_query_indexes(&base.operational_query_indexes)
	delete(base.extents)
	destroy_projection_set(&base.projections)
	delete(base.operational_extents)
	delete(base.operational_indexes)
	base.state = transaction.state
	base.operational_state = transaction.operational_state
	base.operational_query_indexes = query_indexes
	base.extents = semantic_references
	base.projections = projection_set
	base.has_projections = true
	base.operational_extents = operational_references
	base.operational_indexes = operational_indexes
	transaction.state, transaction.operational_state = {}, {}
	semantic_references, operational_references, projection_set, operational_indexes, query_indexes = {}, {}, {}, {}, {}
	base.manifest_id = manifest_id
	base.manifest_digest = manifest_digest
	base.head_epoch += 1
	base.active_head_a = !base.active_head_a
	base.generation = generation
	base.dataset_digest = dataset_digest
	base.ledger_digest = ledger_digest
	base.operational_digest = operational_digest
	base.writer_active = false
	release_writer_lock(&transaction.lock)
	destroy_transaction_indexes(transaction)
	transaction^ = {}
	return generation, .None
}
