package native

import "core:crypto/hash"
import "core:os"
import "core:strings"
import "core:testing"
import rdf "odin-rdf:rdf"
import canon "odin-rdf:rdf/canon"
import sparql "odin-sparql:sparql"
import sparql_dataset "odin-sparql:sparql/dataset"
import sparql_engine "odin-sparql:sparql/engine"
import store_format "../format"
import reference "../reference"

INCREMENTAL_FIXTURE_DIR :: "fixtures/incremental-evidence-ledger"

@(private) test_path :: proc(root, name: string) -> string {
	path, join_error := os.join_path({root, name}, context.allocator)
	if join_error != nil do panic("test path allocation failed")
	return path
}

@(private) make_test_workspace :: proc(t: ^testing.T) -> string {
	path, make_error := os.make_directory_temp("/private/tmp", "odin-store-native-s4-", context.allocator)
	testing.expect(t, make_error == nil)
	return path
}

@(private) hex_digest :: proc(value: [32]byte) -> [64]byte {
	result: [64]byte
	hex := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = hex[byte_value >> 4]
		result[index * 2 + 1] = hex[byte_value & 0x0f]
	}
	return result
}

@(private) fixture_digest :: proc(value: string) -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, value, result[:])
	return result
}

@(private) semantic_states_equal :: proc(left, right: ^Semantic_State) -> bool {
	if left == nil || right == nil || len(left.scopes) != len(right.scopes) || len(left.terms) != len(right.terms) ||
		len(left.triples) != len(right.triples) || len(left.memberships) != len(right.memberships) || len(left.evidence) != len(right.evidence) {
		return false
	}
	for value, index in left.scopes do if value.id != right.scopes[index].id || value.key != right.scopes[index].key do return false
	for value, index in left.terms do if !term_equal(value, right.terms[index]) do return false
	for value, index in left.triples {
		other := right.triples[index]
		if value.id != other.id || value.subject != other.subject || value.predicate != other.predicate || value.object != other.object do return false
	}
	for value, index in left.memberships {
		other := right.memberships[index]
		if value.id != other.id || value.graph != other.graph || value.triple != other.triple || value.from != other.from || value.until != other.until do return false
	}
	for value, index in left.evidence {
		other := right.evidence[index]
		if value.id != other.id || value.membership != other.membership || value.source != other.source || value.locator != other.locator || value.from != other.from do return false
	}
	return true
}

@(private) operational_states_equal :: proc(left, right: ^Operational_State) -> bool {
	if left == nil || right == nil || len(left.documents) != len(right.documents) || len(left.locators) != len(right.locators) ||
		len(left.chunks) != len(right.chunks) || len(left.attempts) != len(right.attempts) || len(left.evidence_links) != len(right.evidence_links) ||
		len(left.reviews) != len(right.reviews) || len(left.review_members) != len(right.review_members) ||
		len(left.review_evidence) != len(right.review_evidence) || len(left.review_canonical) != len(right.review_canonical) {
		return false
	}
	for value, index in left.documents {
		other := right.documents[index]
		if value.id != other.id || !digest_equal(value.digest, other.digest) || value.byte_count != other.byte_count || value.from != other.from do return false
	}
	for value, index in left.locators {
		other := right.locators[index]
		if value.id != other.id || value.document != other.document || value.from != other.from || value.locator != other.locator do return false
	}
	for value, index in left.chunks {
		other := right.chunks[index]
		if value.id != other.id || value.document != other.document || value.ordinal != other.ordinal || !digest_equal(value.digest, other.digest) || value.start != other.start || value.end != other.end || value.from != other.from do return false
	}
	for value, index in left.attempts {
		other := right.attempts[index]
		if value.id != other.id || value.chunk != other.chunk || value.profile != other.profile || !digest_equal(value.config_digest, other.config_digest) || value.candidate_graph != other.candidate_graph || value.from != other.from do return false
	}
	for value, index in left.evidence_links {
		other := right.evidence_links[index]
		if value.id != other.id || value.evidence != other.evidence || value.membership != other.membership || value.document != other.document || value.locator != other.locator || value.chunk != other.chunk || value.attempt != other.attempt || value.from != other.from do return false
	}
	for value, index in left.reviews {
		other := right.reviews[index]
		if value.id != other.id || value.key != other.key || value.candidate_graph != other.candidate_graph || value.canonical_graph != other.canonical_graph || value.action != other.action || value.reviewed_at != other.reviewed_at || value.from != other.from do return false
	}
	for value, index in left.review_members do if value.review != right.review_members[index].review || value.membership != right.review_members[index].membership do return false
	for value, index in left.review_evidence do if value.review != right.review_evidence[index].review || value.evidence_link != right.review_evidence[index].evidence_link do return false
	for value, index in left.review_canonical do if value.review != right.review_canonical[index].review || value.membership != right.review_canonical[index].membership do return false
	return true
}

// The P6.4i differential is intentionally byte-layout independent: it
// compares the four native arrays row-for-row after one path has decoded raw
// extents and the other has received format-validated value copies.
@(private) projection_sets_equal :: proc(left, right: ^Projection_Set) -> bool {
	if left == nil || right == nil || left.valid != right.valid ||
		left.gspo.valid != right.gspo.valid || left.gosp.valid != right.gosp.valid ||
		left.gpos.valid != right.gpos.valid || left.posg.valid != right.posg.valid ||
		left.gspo.generation != right.gspo.generation || left.gosp.generation != right.gosp.generation ||
		left.gpos.generation != right.gpos.generation || left.posg.generation != right.posg.generation ||
		!digest_equal(left.gspo.dataset_digest, right.gspo.dataset_digest) || !digest_equal(left.gosp.dataset_digest, right.gosp.dataset_digest) ||
		!digest_equal(left.gpos.dataset_digest, right.gpos.dataset_digest) || !digest_equal(left.posg.dataset_digest, right.posg.dataset_digest) ||
		len(left.gspo.entries) != len(right.gspo.entries) || len(left.gosp.entries) != len(right.gosp.entries) ||
		len(left.gpos.entries) != len(right.gpos.entries) || len(left.posg.entries) != len(right.posg.entries) {
		return false
	}
	for entry, index in left.gspo.entries {
		other := right.gspo.entries[index]
		if entry.membership != other.membership || entry.graph != other.graph || entry.subject != other.subject || entry.predicate != other.predicate || entry.object != other.object do return false
	}
	for entry, index in left.gosp.entries {
		other := right.gosp.entries[index]
		if entry.membership != other.membership || entry.graph != other.graph || entry.object != other.object || entry.subject != other.subject || entry.predicate != other.predicate do return false
	}
	for entry, index in left.gpos.entries {
		other := right.gpos.entries[index]
		if entry.membership != other.membership || entry.graph != other.graph || entry.predicate != other.predicate || entry.object != other.object || entry.subject != other.subject do return false
	}
	for entry, index in left.posg.entries {
		other := right.posg.entries[index]
		if entry.membership != other.membership || entry.predicate != other.predicate || entry.object != other.object || entry.subject != other.subject || entry.graph != other.graph do return false
	}
	return true
}

@(private) operational_attempt_results_equal :: proc(left, right: []Operational_Document_Attempt) -> bool {
	if len(left) != len(right) do return false
	for value, index in left {
		other := right[index]
		if value.Document != other.Document || value.Chunk != other.Chunk || value.Chunk_Ordinal != other.Chunk_Ordinal || value.Attempt != other.Attempt do return false
	}
	return true
}

// Q1–Q5 exercise the five automatic RDF routes; Q6/Q7 exercise the two
// operational indexes carried by the same complete verified closure. The two
// views differ only in the source of their Projection_Set values.
@(private) projection_handoff_queries_match :: proc(raw, staged: ^Snapshot, candidate_graph: rdf.Term, fact: rdf.Triple, document_digest, config_digest: [32]byte) -> Error {
	if raw == nil || staged == nil do return .Corruption
	raw_adapter, staged_adapter: Sparql_Adapter
	if raw_adapter_error := init_sparql_auto_set(&raw_adapter, raw, &raw.projections); raw_adapter_error != .None do return raw_adapter_error
	defer destroy_sparql_adapter(&raw_adapter)
	if staged_adapter_error := init_sparql_auto_set(&staged_adapter, staged, &staged.projections); staged_adapter_error != .None do return staged_adapter_error
	defer destroy_sparql_adapter(&staged_adapter)
	raw_dataset, raw_view_error := as_sparql_view(&raw_adapter)
	if raw_view_error != .None do return raw_view_error
	staged_dataset, staged_view_error := as_sparql_view(&staged_adapter)
	if staged_view_error != .None do return staged_view_error
	patterns := [5]sparql_dataset.Quad_Pattern{
		{Graph_Mode = .Named, Graph = candidate_graph, Has_Subject = true, Subject = fact.subject, Has_Predicate = true, Predicate = fact.predicate, Has_Object = true, Object = fact.object},
		{Graph_Mode = .Named, Graph = candidate_graph, Has_Object = true, Object = fact.object},
		{Graph_Mode = .Named, Graph = candidate_graph, Has_Predicate = true, Predicate = fact.predicate},
		{Graph_Mode = .Named, Graph = candidate_graph},
		{Graph_Mode = .Any_Named, Has_Predicate = true, Predicate = fact.predicate, Has_Object = true, Object = fact.object},
	}
	for pattern in patterns {
		raw_rows := Quad_Collector{quads = make([dynamic]rdf.Quad)}
		defer destroy_quad_collector(&raw_rows)
		staged_rows := Quad_Collector{quads = make([dynamic]rdf.Quad)}
		defer destroy_quad_collector(&staged_rows)
		if raw_scan_error := sparql_dataset.scan(raw_dataset, pattern, collect_quad, &raw_rows); raw_scan_error != .None do return .Corruption
		if staged_scan_error := sparql_dataset.scan(staged_dataset, pattern, collect_quad, &staged_rows); staged_scan_error != .None do return .Corruption
		if !same_quad_set(raw_rows.quads[:], staged_rows.quads[:]) do return .Corruption
	}
	raw_q6 := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer destroy_operational_attempt_collector(&raw_q6)
	staged_q6 := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer destroy_operational_attempt_collector(&staged_q6)
	raw_q6_stats, raw_q6_error := q6_document_attempts(raw, document_digest, collect_operational_attempt, &raw_q6)
	staged_q6_stats, staged_q6_error := q6_document_attempts(staged, document_digest, collect_operational_attempt, &staged_q6)
	if raw_q6_error != .None || staged_q6_error != .None || raw_q6_stats != staged_q6_stats || !operational_attempt_results_equal(raw_q6.values[:], staged_q6.values[:]) do return .Corruption
	if len(raw_q6.values) == 0 do return .Corruption
	raw_attempt, raw_found, raw_q7_error := q7_attempt(raw, raw_q6.values[0].Chunk, "s6-fixture-v1", config_digest)
	staged_attempt, staged_found, staged_q7_error := q7_attempt(staged, staged_q6.values[0].Chunk, "s6-fixture-v1", config_digest)
	if raw_q7_error != .None || staged_q7_error != .None || raw_found != staged_found || raw_attempt != staged_attempt do return .Corruption
	return .None
}

// publish_nonempty_operational_fixture deliberately uses the production
// encoders and durable publication helper, but is test-only because it
// constructs a fixed authored record set directly.  S6.3 will replace this
// scaffolding with caller-facing transactional admission APIs.
@(private) publish_nonempty_operational_fixture :: proc(root: string) -> Error {
	base, create_error := create_operational(root)
	if create_error != .None do return create_error
	if !base.operational_ledger || base.generation != 0 || !base.active_head_a {
		close(&base)
		return .Corruption
	}
	container_id, parent_id, parent_digest, parent_epoch := base.container_id, base.manifest_id, base.manifest_digest, base.head_epoch
	close(&base)

	semantic: Semantic_State
	if state_error := init_semantic_state(&semantic); state_error != .None do return state_error
	defer destroy_semantic_state(&semantic)
	candidate_graph, _, candidate_error := intern_term(&semantic, rdf.iri("urn:s6:fixture:candidate"))
	if candidate_error != .None do return candidate_error
	canonical_graph, _, canonical_error := intern_term(&semantic, rdf.iri("urn:s6:fixture:canonical"))
	if canonical_error != .None do return canonical_error
	triple, _, triple_error := intern_triple(&semantic, {subject = rdf.iri("urn:s6:fixture:concept"), predicate = rdf.iri("urn:s6:fixture:label"), object = rdf.literal("Fixture concept")})
	if triple_error != .None do return triple_error
	if _, append_error := append(&semantic.memberships, Membership_Entry{id = 1, graph = candidate_graph, triple = triple, from = 1}); append_error != nil do return .Out_Of_Memory
	if _, append_error := append(&semantic.memberships, Membership_Entry{id = 2, graph = canonical_graph, triple = triple, from = 1}); append_error != nil do return .Out_Of_Memory
	source, source_error := own_string(&semantic, "sha256:fixture-document")
	if source_error != .None do return source_error
	locator_text, locator_error := own_string(&semantic, "file:///fixture.txt#chunk=0")
	if locator_error != .None do return locator_error
	if _, append_error := append(&semantic.evidence, Evidence_Entry{id = 1, membership = 1, source = source, locator = locator_text, from = 1}); append_error != nil do return .Out_Of_Memory
	semantic_highs := semantic_high_waters(&semantic)

	semantic_bytes, semantic_descriptor, checkpoint_error := make_checkpoint(&semantic, 1, new_id())
	if checkpoint_error != .None do return checkpoint_error
	defer delete(semantic_bytes)
	semantic_inputs := [1]store_format.Extent_Input{{bytes = semantic_bytes[:]}}
	dataset_digest, ledger_digest, semantic_digest_error := store_format.semantic_digests_from_extents(semantic_inputs[:], 1, semantic_highs)
	if semantic_digest_error != .None do return format_error(semantic_digest_error)
	// P6.4g: compare legacy, decomposed, and struct-owned cached validation
	// paths over this complete S6 semantic closure. The format probe also checks
	// that none of them mutates its replayed state.
	dual_path, dual_path_error := store_format.dataset_validation_factor_dual_path_for_test(semantic_inputs[:], 1, semantic_highs)
	if dual_path_error != .None do return format_error(dual_path_error)
	if dual_path.Canonical_Bytes == 0 || !digest_equal(dual_path.Legacy_Dataset_Digest, dataset_digest) ||
		!digest_equal(dual_path.Legacy_Dataset_Digest, dual_path.Decomposed_Dataset_Digest) ||
		!digest_equal(dual_path.Legacy_Dataset_Digest, dual_path.Factored_Dataset_Digest) ||
		!digest_equal(dual_path.Ledger_Before, dual_path.Ledger_After) {
		return .Corruption
	}

	semantic_view := Snapshot{generation = 1, dataset_digest = dataset_digest, state = semantic, valid = true}
	projections, projection_error := rebuild_projection_set(&semantic_view)
	if projection_error != .None do return projection_error
	defer destroy_projection_set(&projections)
	projection_objects, projection_object_error := make_projection_objects(&projections, 1, dataset_digest)
	if projection_object_error != .None do return projection_object_error
	defer destroy_projection_objects(&projection_objects)
	projection_descriptors := make([dynamic]store_format.Projection_Descriptor)
	defer delete(projection_descriptors)
	projection_inputs := make([dynamic]store_format.Extent_Input)
	defer delete(projection_inputs)
	for object in projection_objects {
		if _, append_error := append(&projection_descriptors, object.Descriptor); append_error != nil do return .Out_Of_Memory
		if _, append_error := append(&projection_inputs, store_format.Extent_Input{bytes = object.Bytes[:]}); append_error != nil do return .Out_Of_Memory
	}

	operational: Operational_State
	if operational_state_error := init_operational_state(&operational); operational_state_error != .None do return operational_state_error
	defer destroy_operational_state(&operational)
	document_digest := fixture_digest("S6 fixture document bytes")
	chunk_digest := fixture_digest("S6 fixture chunk bytes")
	config_digest := fixture_digest("S6 fixture extractor configuration")
	if _, append_error := append(&operational.documents, Operational_Document_Entry{id = 1, digest = document_digest, byte_count = 24, from = 1}); append_error != nil do return .Out_Of_Memory
	operational_locator, operational_locator_error := own_operational_string(&operational, "file:///fixture.txt")
	if operational_locator_error != .None do return operational_locator_error
	if _, append_error := append(&operational.locators, Operational_Locator_Entry{id = 1, document = 1, locator = operational_locator, from = 1}); append_error != nil do return .Out_Of_Memory
	if _, append_error := append(&operational.chunks, Operational_Chunk_Entry{id = 1, document = 1, ordinal = 0, digest = chunk_digest, start = 0, end = 24, from = 1}); append_error != nil do return .Out_Of_Memory
	profile, profile_error := own_operational_string(&operational, "s6-fixture-v1")
	if profile_error != .None do return profile_error
	if _, append_error := append(&operational.attempts, Operational_Attempt_Entry{id = 1, chunk = 1, profile = profile, config_digest = config_digest, candidate_graph = candidate_graph, from = 1}); append_error != nil do return .Out_Of_Memory
	if _, append_error := append(&operational.evidence_links, Operational_Evidence_Link_Entry{id = 1, evidence = 1, membership = 1, document = 1, locator = 1, chunk = 1, attempt = 1, from = 1}); append_error != nil do return .Out_Of_Memory
	review_key, review_key_error := own_operational_string(&operational, "fixture-review-1")
	if review_key_error != .None do return review_key_error
	reviewed_at, reviewed_at_error := own_operational_string(&operational, "2026-07-27T00:00:00Z")
	if reviewed_at_error != .None do return reviewed_at_error
	if _, append_error := append(&operational.reviews, Operational_Review_Entry{id = 1, key = review_key, candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = 0, reviewed_at = reviewed_at, from = 1}); append_error != nil do return .Out_Of_Memory
	if _, append_error := append(&operational.review_members, Operational_Review_Member_Entry{review = 1, membership = 1}); append_error != nil do return .Out_Of_Memory
	if _, append_error := append(&operational.review_evidence, Operational_Review_Evidence_Entry{review = 1, evidence_link = 1}); append_error != nil do return .Out_Of_Memory
	if _, append_error := append(&operational.review_canonical, Operational_Review_Canonical_Entry{review = 1, membership = 2}); append_error != nil do return .Out_Of_Memory
	operational_highs := operational_high_waters(&operational)

	operational_bytes, operational_descriptor, operational_checkpoint_error := make_operational_checkpoint(&operational, 1, new_id())
	if operational_checkpoint_error != .None do return operational_checkpoint_error
	defer delete(operational_bytes)
	operational_inputs := [1]store_format.Extent_Input{{bytes = operational_bytes[:]}}
	operational_digest, operational_digest_error := store_format.operational_digests_from_extents(semantic_inputs[:], operational_inputs[:], 1, semantic_highs, operational_highs)
	if operational_digest_error != .None do return format_error(operational_digest_error)
	index_objects, index_object_error := make_operational_index_objects(&semantic, &operational, 1, operational_digest)
	if index_object_error != .None do return index_object_error
	defer destroy_operational_index_objects(&index_objects)
	operational_indexes := make([dynamic]store_format.Operational_Index_Descriptor)
	defer delete(operational_indexes)
	index_inputs := make([dynamic]store_format.Extent_Input)
	defer delete(index_inputs)
	for object in index_objects {
		if _, append_error := append(&operational_indexes, object.descriptor); append_error != nil do return .Out_Of_Memory
		if _, append_error := append(&index_inputs, store_format.Extent_Input{bytes = object.bytes[:]}); append_error != nil do return .Out_Of_Memory
	}
	semantic_references := [1]store_format.Extent_Descriptor{semantic_descriptor}
	operational_references := [1]store_format.Extent_Descriptor{operational_descriptor}
	manifest_id := new_id()
	manifest, manifest_error := make_generation_operational_manifest(manifest_id, 1, parent_id, parent_digest, semantic_descriptor, semantic_references[:], projection_descriptors[:], operational_references[:], operational_indexes[:], semantic_highs, operational_highs, dataset_digest, ledger_digest, operational_digest)
	if manifest_error != .None do return manifest_error
	defer delete(manifest)
	manifest_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, manifest[:], manifest_digest[:])
	new_head := make_head(container_id, manifest_id, parent_epoch + 1, 1, manifest_digest, dataset_digest, ledger_digest, operational_digest)
	defer delete(new_head)

	format_bytes, format_read_error := read_named(root, "FORMAT")
	if format_read_error != .None do return format_read_error
	defer delete(format_bytes)
	head_a, head_a_read_error := read_named(root, "HEAD.A")
	if head_a_read_error != .None do return head_a_read_error
	defer delete(head_a)
	head_b, head_b_read_error := read_named(root, "HEAD.B")
	if head_b_read_error != .None do return head_b_read_error
	defer delete(head_b)
	verified_closure, _, verify_error := store_format.profile_verified_operational_closure(format_bytes[:], head_a[:], new_head[:], manifest[:], semantic_inputs[:], projection_inputs[:], operational_inputs[:], index_inputs[:])
	if verify_error != .None do return format_error(verify_error)
	defer store_format.destroy_verified_operational_closure(&verified_closure)

	// P6.4i.2 differential: keep the ordinary raw decoder as an independent
	// oracle while a test-only native staging set receives rows from the format
	// verifier. This helper is never reached by ordinary open.
	raw_projections: Projection_Set
	if raw_projection_error := load_persisted_projection_set(&raw_projections, projection_descriptors[:], projection_inputs[:], 1, dataset_digest); raw_projection_error != .None do return raw_projection_error
	defer destroy_projection_set(&raw_projections)
	staged_projections: Projection_Row_Staging
	if staging_init_error := init_projection_row_staging(&staged_projections, 1, dataset_digest); staging_init_error != .None do return staging_init_error
	defer destroy_projection_row_staging(&staged_projections)
	staging_consumer := projection_row_staging_consumer(&staged_projections)
	consumer_closure, _, consumer_error := store_format.profile_verified_operational_closure_with_projection_consumer(format_bytes[:], head_a[:], new_head[:], manifest[:], semantic_inputs[:], projection_inputs[:], operational_inputs[:], index_inputs[:], &staging_consumer)
	if consumer_error != .None do return format_error(consumer_error)
	defer store_format.destroy_verified_operational_closure(&consumer_closure)
	if staging_finish_error := finish_projection_row_staging(&staged_projections); staging_finish_error != .None do return staging_finish_error
	if !projection_sets_equal(&raw_projections, &staged_projections.set) do return .Corruption
	test_query_indexes: Operational_Query_Indexes
	if query_index_error := load_operational_query_indexes(&test_query_indexes, &semantic, &operational, operational_indexes[:], index_inputs[:], 1, operational_digest); query_index_error != .None do return query_index_error
	defer destroy_operational_query_indexes(&test_query_indexes)
	raw_projection_view := Snapshot{
		generation = 1, dataset_digest = dataset_digest, operational_ledger = true,
		state = semantic, operational_state = operational, operational_query_indexes = test_query_indexes,
		projections = raw_projections, has_projections = true, valid = true,
	}
	staged_projection_view := Snapshot{
		generation = 1, dataset_digest = dataset_digest, operational_ledger = true,
		state = semantic, operational_state = operational, operational_query_indexes = test_query_indexes,
		projections = staged_projections.set, has_projections = true, valid = true,
	}
	fixture_fact := rdf.Triple{subject = rdf.iri("urn:s6:fixture:concept"), predicate = rdf.iri("urn:s6:fixture:label"), object = rdf.literal("Fixture concept")}
	if query_differential_error := projection_handoff_queries_match(&raw_projection_view, &staged_projection_view, rdf.iri("urn:s6:fixture:candidate"), fixture_fact, document_digest, config_digest); query_differential_error != .None do return query_differential_error
	failed_staging: Projection_Row_Staging
	if failed_staging_init_error := init_projection_row_staging(&failed_staging, 1, dataset_digest); failed_staging_init_error != .None do return failed_staging_init_error
	defer destroy_projection_row_staging(&failed_staging)
	failed_staging.fail_row = 1
	failed_staging_consumer := projection_row_staging_consumer(&failed_staging)
	failed_staging_closure, _, failed_staging_error := store_format.profile_verified_operational_closure_with_projection_consumer(format_bytes[:], head_a[:], new_head[:], manifest[:], semantic_inputs[:], projection_inputs[:], operational_inputs[:], index_inputs[:], &failed_staging_consumer)
	if failed_staging_error != .Out_Of_Memory || failed_staging.set.valid do return .Corruption
	defer store_format.destroy_verified_operational_closure(&failed_staging_closure)

	info := store_format.Manifest_Info{Generation = 1, Next_Scope = semantic_highs.Next_Scope, Next_Term = semantic_highs.Next_Term, Next_Triple = semantic_highs.Next_Triple, Next_Membership = semantic_highs.Next_Membership, Next_Evidence = semantic_highs.Next_Evidence}
	legacy_semantic: Semantic_State
	if legacy_error := load_semantic_closure(&legacy_semantic, semantic_inputs[:], info); legacy_error != .None do return legacy_error
	defer destroy_semantic_state(&legacy_semantic)
	handoff_semantic: Semantic_State
	if handoff_error := load_verified_semantic_closure(&handoff_semantic, &verified_closure, info); handoff_error != .None do return handoff_error
	defer destroy_semantic_state(&handoff_semantic)
	if !semantic_states_equal(&legacy_semantic, &handoff_semantic) || !semantic_states_equal(&semantic, &handoff_semantic) do return .Corruption
	operational_info := store_format.Operational_Manifest_Info{Generation = 1, Next_Document = operational_highs.Next_Document, Next_Locator = operational_highs.Next_Locator, Next_Chunk = operational_highs.Next_Chunk, Next_Attempt = operational_highs.Next_Attempt, Next_Evidence_Link = operational_highs.Next_Evidence_Link, Next_Review = operational_highs.Next_Review, Operational_Digest = operational_digest}
	legacy_operational: Operational_State
	if legacy_operational_error := load_operational_closure(&legacy_operational, operational_inputs[:], operational_info); legacy_operational_error != .None do return legacy_operational_error
	defer destroy_operational_state(&legacy_operational)
	handoff_operational: Operational_State
	if handoff_operational_error := load_verified_operational_closure(&handoff_operational, &verified_closure, operational_info); handoff_operational_error != .None do return handoff_operational_error
	defer destroy_operational_state(&handoff_operational)
	if !operational_states_equal(&legacy_operational, &handoff_operational) || !operational_states_equal(&operational, &handoff_operational) do return .Corruption

	transaction_directory, staging_error := make_transaction_staging(root, new_id())
	if staging_error != .None do return staging_error
	defer delete(transaction_directory)
	extents, extents_error := join_path(root, "extents")
	if extents_error != .None do return extents_error
	defer delete(extents)
	semantic_name := extent_filename(semantic_descriptor.ID)
	if write_error := write_staged(transaction_directory, "fixture-semantic", extents, string(semantic_name[:]), semantic_bytes[:], .Extent); write_error != .None do return write_error
	projection_stage_names := [4]string{"fixture-projection-gspo", "fixture-projection-gosp", "fixture-projection-gpos", "fixture-projection-posg"}
	for object, index in projection_objects {
		projection_name := extent_filename(object.Descriptor.Extent.ID)
		if write_error := write_staged(transaction_directory, projection_stage_names[index], extents, string(projection_name[:]), object.Bytes[:], .Projection); write_error != .None do return write_error
	}
	operational_name := extent_filename(operational_descriptor.ID)
	if write_error := write_staged(transaction_directory, "fixture-operational", extents, string(operational_name[:]), operational_bytes[:], .Extent); write_error != .None do return write_error
	index_stage_names := [3]string{"fixture-index-q6", "fixture-index-q7", "fixture-index-q9"}
	for object, index in index_objects {
		index_name := extent_filename(object.descriptor.Extent.ID)
		if write_error := write_staged(transaction_directory, index_stage_names[index], extents, string(index_name[:]), object.bytes[:], .Extent); write_error != .None do return write_error
	}
	manifests, manifests_error := join_path(root, "manifests")
	if manifests_error != .None do return manifests_error
	defer delete(manifests)
	manifest_name := manifest_filename(manifest_id)
	if write_error := write_staged(transaction_directory, "fixture-manifest", manifests, string(manifest_name[:]), manifest[:], .Manifest); write_error != .None do return write_error
	if write_error := write_staged(transaction_directory, "fixture-head", root, "HEAD.B", new_head[:], .Head); write_error != .None do return write_error
	if remove_error := os.remove(transaction_directory); remove_error != nil do return os_error(remove_error)
	staging_root, staging_root_error := join_path(root, "staging")
	if staging_root_error != .None do return staging_root_error
	defer delete(staging_root)
	return sync_directory(staging_root)
}

@(test)
test_create_and_fresh_open_validate_generation_zero_against_s2 :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "knowledge.odin-store")
	defer delete(root)
	created, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	testing.expect(t, created.valid)
	testing.expect_value(t, created.generation, u64(0))
	testing.expect(t, !zero_id(created.container_id))
	testing.expect(t, !zero_id(created.manifest_id))
	defer close(&created)

	required_entries := [8]string{"FORMAT", "HEAD.A", "HEAD.B", "writer.lock", "manifests", "extents", "staging", "lost+found"}
	for name in required_entries {
		path := test_path(root, name)
		testing.expect(t, os.exists(path))
		delete(path)
	}
	format_path := test_path(root, "FORMAT")
	format_bytes, format_read_error := os.read_entire_file(format_path, context.allocator)
	delete(format_path)
	testing.expect(t, format_read_error == nil)
	defer delete(format_bytes)
	format_header, format_parse_error := store_format.parse_format(format_bytes)
	testing.expect_value(t, format_parse_error, store_format.Error.None)
	testing.expect_value(t, format_header.container_id, created.container_id)
	head_a_path := test_path(root, "HEAD.A")
	head_a, head_a_read_error := os.read_entire_file(head_a_path, context.allocator)
	delete(head_a_path)
	testing.expect(t, head_a_read_error == nil)
	defer delete(head_a)
	head_b_path := test_path(root, "HEAD.B")
	head_b, head_b_read_error := os.read_entire_file(head_b_path, context.allocator)
	delete(head_b_path)
	testing.expect(t, head_b_read_error == nil)
	defer delete(head_b)
	selected, selected_error := store_format.select_published_head(head_a, head_b)
	testing.expect_value(t, selected_error, store_format.Error.None)
	testing.expect_value(t, selected.generation, u64(0))
	_, head_b_parse_error := store_format.parse_head(head_b)
	testing.expect_value(t, head_b_parse_error, store_format.Error.Empty)
	manifest_name := manifest_filename(selected.manifest_id)
	manifest_relative := test_path("manifests", string(manifest_name[:]))
	defer delete(manifest_relative)
	manifest_path := test_path(root, manifest_relative)
	defer delete(manifest_path)
	manifest_bytes, manifest_read_error := os.read_entire_file(manifest_path, context.allocator)
	testing.expect(t, manifest_read_error == nil)
	defer delete(manifest_bytes)
	testing.expect_value(t, store_format.verify_semantic_container(format_bytes, head_a, head_b, manifest_bytes, nil), store_format.Error.None)

	// The disk format writes raw SHA-256 bytes; S2's oracle exposes the same
	// values as 64-character hex. This is intentionally a cross-package check.
	reference_store: reference.Store
	testing.expect_value(t, reference.init(&reference_store), reference.Error.None)
	defer reference.destroy(&reference_store)
	snapshot, snapshot_error := reference.snapshot(&reference_store)
	testing.expect_value(t, snapshot_error, reference.Error.None)
	defer reference.destroy_snapshot(&snapshot)
	dataset_text, ledger_text := strings.builder_make(), strings.builder_make()
	defer strings.builder_destroy(&dataset_text)
	defer strings.builder_destroy(&ledger_text)
	dataset_error, canon_error := reference.asserted_dataset_digest(&snapshot, &dataset_text)
	testing.expect_value(t, dataset_error, reference.State_Digest_Error.None)
	testing.expect(t, canon_error == .None)
	testing.expect_value(t, reference.ledger_state_digest(&snapshot, &ledger_text), reference.State_Digest_Error.None)
	dataset_hex, ledger_hex := hex_digest(created.dataset_digest), hex_digest(created.ledger_digest)
	testing.expect_value(t, string(dataset_hex[:]), strings.to_string(dataset_text))
	testing.expect_value(t, string(ledger_hex[:]), strings.to_string(ledger_text))

	expected_dataset, expected_ledger := created.dataset_digest, created.ledger_digest
	close(&created)
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect_value(t, reopened.container_id, selected.container_id)
	testing.expect_value(t, reopened.manifest_id, selected.manifest_id)
	testing.expect_value(t, reopened.dataset_digest, expected_dataset)
	testing.expect_value(t, reopened.ledger_digest, expected_ledger)
}

@(test)
test_create_operational_bootstrap_fresh_reopens_only_after_full_s6_verification :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "operational.odin-store")
	defer delete(root)
	created, create_error := create_operational(root)
	testing.expect_value(t, create_error, Error.None)
	testing.expect(t, created.valid)
	testing.expect(t, created.operational_ledger)
	testing.expect_value(t, created.generation, u64(0))
	testing.expect_value(t, len(created.extents), 0)
	testing.expect_value(t, len(created.projections.gspo.entries), 0)
	testing.expect_value(t, len(created.operational_extents), 1)
	testing.expect_value(t, len(created.operational_indexes), 3)
	testing.expect_value(t, len(created.operational_state.documents), 0)
	testing.expect_value(t, len(created.operational_state.attempts), 0)
	testing.expect_value(t, created.operational_extents[0].Kind, store_format.Object_Kind.Operational_Checkpoint)
	testing.expect_value(t, created.operational_indexes[0].Kind, store_format.Operational_Index_Kind.Q6_Document)
	testing.expect_value(t, created.operational_indexes[1].Kind, store_format.Operational_Index_Kind.Q7_Attempt)
	testing.expect_value(t, created.operational_indexes[2].Kind, store_format.Operational_Index_Kind.Q9_Candidate_Provenance)
	created_status, created_status_error := status(&created)
	testing.expect_value(t, created_status_error, Error.None)
	testing.expect(t, created_status.Operational_Ledger)
	testing.expect_value(t, created_status.Operational_Digest, created.operational_digest)
	view, snapshot_error := snapshot(&created)
	testing.expect_value(t, snapshot_error, Error.None)
	testing.expect(t, view.operational_ledger)
	testing.expect_value(t, len(view.operational_extents), 1)
	testing.expect_value(t, len(view.operational_indexes), 3)
	testing.expect_value(t, len(view.operational_state.reviews), 0)
	destroy_snapshot(&view)
	_, transaction_error := begin(&created)
	testing.expect_value(t, transaction_error, Error.Unsupported_Format)
	close(&created)

	// `open` reads all three operational files from disk and invokes the full
	// semantic + operational + projection/index closure verifier; this cannot
	// be satisfied by stale in-process bootstrap objects.
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect(t, reopened.operational_ledger)
	testing.expect_value(t, reopened.operational_digest, created_status.Operational_Digest)
	testing.expect_value(t, len(reopened.operational_extents), 1)
	testing.expect_value(t, len(reopened.operational_indexes), 3)
	testing.expect_value(t, len(reopened.operational_state.evidence_links), 0)
	unpublished, unpublished_error := unpublished_status(&reopened)
	testing.expect_value(t, unpublished_error, Error.None)
	testing.expect_value(t, unpublished.Unreferenced_Extent_Candidates, 0)
}

@(test)
test_nonempty_operational_generation_fresh_reopens_through_full_s6_closure :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "nonempty-operational.odin-store")
	defer delete(root)
	testing.expect_value(t, publish_nonempty_operational_fixture(root), Error.None)

	// A fresh `open` must rediscover every file from the selected Generation-1
	// manifest, independently verify the semantic/operational/index closure,
	// and then rebuild both native planes from those files.
	store, open_error := open(root)
	testing.expect_value(t, open_error, Error.None)
	if open_error != .None do return
	defer close(&store)
	testing.expect_value(t, store.generation, u64(1))
	testing.expect(t, store.operational_ledger)
	testing.expect(t, store.has_projections)
	testing.expect_value(t, len(store.extents), 1)
	testing.expect_value(t, len(store.operational_extents), 1)
	testing.expect_value(t, len(store.operational_indexes), 3)
	testing.expect_value(t, len(store.state.memberships), 2)
	testing.expect_value(t, len(store.state.evidence), 1)
	testing.expect_value(t, len(store.operational_state.documents), 1)
	testing.expect_value(t, len(store.operational_state.locators), 1)
	testing.expect_value(t, len(store.operational_state.chunks), 1)
	testing.expect_value(t, len(store.operational_state.attempts), 1)
	testing.expect_value(t, len(store.operational_state.evidence_links), 1)
	testing.expect_value(t, len(store.operational_state.reviews), 1)
	testing.expect_value(t, len(store.operational_state.review_members), 1)
	testing.expect_value(t, len(store.operational_state.review_evidence), 1)
	testing.expect_value(t, len(store.operational_state.review_canonical), 1)
	testing.expect_value(t, store.operational_indexes[0].Kind, store_format.Operational_Index_Kind.Q6_Document)
	testing.expect_value(t, store.operational_indexes[1].Kind, store_format.Operational_Index_Kind.Q7_Attempt)
	testing.expect_value(t, store.operational_indexes[2].Kind, store_format.Operational_Index_Kind.Q9_Candidate_Provenance)

	view, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	testing.expect_value(t, view.generation, u64(1))
	testing.expect_value(t, len(view.operational_state.reviews), 1)
	testing.expect(t, view.operational_query_indexes.has_q9)
	testing.expect_value(t, len(view.operational_query_indexes.q9_candidates), 2)
	testing.expect_value(t, len(view.operational_query_indexes.q9_evidence_links), 1)
	testing.expect_value(t, len(view.operational_query_indexes.q9_review_members), 1)
	testing.expect_value(t, len(view.operational_query_indexes.q9_review_evidence), 1)
	pattern := Scan_Pattern{Graph_Mode = .Any_Named, Has_Predicate = true, Predicate = rdf.iri("urn:s6:fixture:label")}
	collector := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&collector)
	stats, scan_error := scan_authoritative(&view, pattern, collect_quad, &collector)
	testing.expect_value(t, scan_error, Error.None)
	testing.expect_value(t, stats.Emitted, u64(2))
	testing.expect_value(t, len(collector.quads), 2)
	_, transaction_error := begin(&store)
	testing.expect_value(t, transaction_error, Error.Unsupported_Format)

	unpublished, unpublished_error := unpublished_status(&store)
	testing.expect_value(t, unpublished_error, Error.None)
	testing.expect_value(t, unpublished.Unreferenced_Extent_Candidates, 4)
}

@(test)
test_operational_transaction_admission_retry_review_and_fresh_reopen :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "operational-transaction.odin-store")
	defer delete(root)
	store, create_error := create_operational(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)
	candidate_graph, canonical_graph := rdf.iri("urn:s6:transaction:candidate"), rdf.iri("urn:s6:transaction:canonical")
	candidate_fact := rdf.Triple{subject = rdf.iri("urn:s6:transaction:concept"), predicate = rdf.iri("urn:s6:transaction:label"), object = rdf.literal("Transaction concept")}
	document_input := Document_Admission_Input{
		digest = fixture_digest("transaction source bytes"), byte_count = 24, source_locator = "memory://transaction-source",
		chunks = []Operational_Chunk_Input{{ordinal = 0, digest = fixture_digest("transaction source chunk"), start = 0, end = 24}},
	}
	config_digest := fixture_digest("transaction extractor config")
	aborted, aborted_begin_error := begin_operational(&store)
	testing.expect_value(t, aborted_begin_error, Error.None)
	_, _, aborted_created, aborted_admission_error := admit_document_version(&aborted, document_input)
	testing.expect_value(t, aborted_admission_error, Error.None)
	testing.expect(t, aborted_created)
	abort(&aborted)
	testing.expect_value(t, len(store.operational_state.documents), 0)
	testing.expect_value(t, len(store.state.memberships), 0)

	tx, begin_error := begin_operational(&store)
	testing.expect_value(t, begin_error, Error.None)
	document, locator, document_created, document_error := admit_document_version(&tx, document_input)
	testing.expect_value(t, document_error, Error.None)
	testing.expect(t, document_created)
	chunk := operational_chunk_id_for(&tx.operational_state, document, 0)
	testing.expect(t, chunk != 0)
	attempt, attempt_created, attempt_error := admit_extraction_attempt(&tx, {chunk = chunk, profile_version = "s6-native-v1", extractor_config_digest = config_digest, candidate_graph = candidate_graph})
	testing.expect_value(t, attempt_error, Error.None)
	testing.expect(t, attempt_created)
	membership, assert_error := assert(&tx, true, candidate_graph, candidate_fact)
	testing.expect_value(t, assert_error, Error.None)
	link, link_created, link_error := attach_evidence_link(&tx, {membership = membership, document = document, locator = locator, chunk = chunk, attempt = attempt})
	testing.expect_value(t, link_error, Error.None)
	testing.expect(t, link_created)
	generation_one, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, generation_one, u64(1))
	testing.expect_value(t, store.generation, u64(1))
	testing.expect_value(t, len(store.operational_state.documents), 1)
	testing.expect_value(t, len(store.operational_state.attempts), 1)
	testing.expect_value(t, len(store.operational_state.evidence_links), 1)

	// Exact document/attempt/link retries are not a second transaction and do
	// not allocate another graph, evidence, Membership, or operational record.
	retry, retry_begin_error := begin_operational(&store)
	testing.expect_value(t, retry_begin_error, Error.None)
	retry_document, retry_locator, retry_created, retry_document_error := admit_document_version(&retry, document_input)
	testing.expect_value(t, retry_document_error, Error.None)
	testing.expect_value(t, retry_document, document)
	testing.expect_value(t, retry_locator, locator)
	testing.expect(t, !retry_created)
	retry_attempt, retry_attempt_created, retry_attempt_error := admit_extraction_attempt(&retry, {chunk = chunk, profile_version = "s6-native-v1", extractor_config_digest = config_digest, candidate_graph = candidate_graph})
	testing.expect_value(t, retry_attempt_error, Error.None)
	testing.expect_value(t, retry_attempt, attempt)
	testing.expect(t, !retry_attempt_created)
	retry_link, retry_link_created, retry_link_error := attach_evidence_link(&retry, {membership = membership, document = document, locator = locator, chunk = chunk, attempt = attempt})
	testing.expect_value(t, retry_link_error, Error.None)
	testing.expect_value(t, retry_link, link)
	testing.expect(t, !retry_link_created)
	retry_generation, retry_commit_error := commit(&retry)
	testing.expect_value(t, retry_commit_error, Error.None)
	testing.expect_value(t, retry_generation, u64(1))

	review_transaction, review_begin_error := begin_operational(&store)
	testing.expect_value(t, review_begin_error, Error.None)
	review, review_created, review_error := apply_review(&review_transaction, {
		key = "native-review-1", candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = .Approve,
		reviewed_at = "2026-07-27T00:00:00Z", candidate_memberships = []u64{membership}, evidence_links = []u64{link}, canonical_facts = []rdf.Triple{candidate_fact},
	})
	testing.expect_value(t, review_error, Error.None)
	testing.expect(t, review_created && review != 0)
	generation_two, review_commit_error := commit(&review_transaction)
	testing.expect_value(t, review_commit_error, Error.None)
	testing.expect_value(t, generation_two, u64(2))
	testing.expect_value(t, len(store.operational_state.reviews), 1)
	testing.expect_value(t, len(store.operational_state.review_members), 1)
	testing.expect_value(t, len(store.operational_state.review_evidence), 1)
	testing.expect_value(t, len(store.operational_state.review_canonical), 1)
	review_retry, review_retry_begin_error := begin_operational(&store)
	testing.expect_value(t, review_retry_begin_error, Error.None)
	retry_review, retry_review_created, retry_review_error := apply_review(&review_retry, {
		key = "native-review-1", candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = .Approve,
		reviewed_at = "2026-07-27T00:00:00Z", candidate_memberships = []u64{membership}, evidence_links = []u64{link}, canonical_facts = []rdf.Triple{candidate_fact},
	})
	testing.expect_value(t, retry_review_error, Error.None)
	testing.expect_value(t, retry_review, review)
	testing.expect(t, !retry_review_created)
	retry_review_generation, retry_review_commit_error := commit(&review_retry)
	testing.expect_value(t, retry_review_commit_error, Error.None)
	testing.expect_value(t, retry_review_generation, u64(2))

	// A reopened process receives the review and canonical RDF Membership from
	// the same selected Head; the old candidate remains visible separately.
	close(&store)
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect_value(t, reopened.generation, u64(2))
	testing.expect_value(t, len(reopened.operational_state.reviews), 1)
	view, snapshot_error := snapshot(&reopened)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	// These reads exercise the decoded persisted Q6/Q7 rows, not the mutable
	// transaction indexes used during admission. The Store was fully closed
	// before this Snapshot was made.
	attempt_collector := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer destroy_operational_attempt_collector(&attempt_collector)
	q6_stats, q6_error := q6_document_attempts(&view, document_input.digest, collect_operational_attempt, &attempt_collector)
	testing.expect_value(t, q6_error, Error.None)
	testing.expect_value(t, q6_stats.Emitted, u64(1))
	testing.expect_value(t, len(attempt_collector.values), 1)
	testing.expect_value(t, attempt_collector.values[0].Document, document)
	testing.expect_value(t, attempt_collector.values[0].Chunk, chunk)
	testing.expect_value(t, attempt_collector.values[0].Chunk_Ordinal, u32(0))
	testing.expect_value(t, attempt_collector.values[0].Attempt, attempt)
	q7_attempt_id, q7_found, q7_error := q7_attempt(&view, chunk, "s6-native-v1", config_digest)
	testing.expect_value(t, q7_error, Error.None)
	testing.expect(t, q7_found)
	testing.expect_value(t, q7_attempt_id, attempt)
	_, missing_q7, missing_q7_error := q7_attempt(&view, chunk, "s6-native-v2", config_digest)
	testing.expect_value(t, missing_q7_error, Error.None)
	testing.expect(t, !missing_q7)
	collector := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&collector)
	stats, scan_error := scan_authoritative(&view, {Graph_Mode = .Named, Graph = canonical_graph, Has_Predicate = true, Predicate = candidate_fact.predicate}, collect_quad, &collector)
	testing.expect_value(t, scan_error, Error.None)
	testing.expect_value(t, stats.Emitted, u64(1))
	testing.expect_value(t, len(collector.quads), 1)
	_, legacy_transaction_error := begin(&reopened)
	testing.expect_value(t, legacy_transaction_error, Error.Unsupported_Format)
}

@(test)
test_operational_corpus_smoke_uses_the_complete_s6_admission_path :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "operational-corpus.odin-store")
	defer delete(root)
	config := Operational_Corpus_Config{Documents = 5, Chunks_Per_Document = 3, Quads_Per_Chunk = 6, Label_Cardinality = 8, Batch_Documents = 5}
	result, materialize_error := materialize_operational_corpus(root, config)
	testing.expect_value(t, materialize_error, Error.None)
	testing.expect_value(t, result.Expected_Quads, u64(105))
	testing.expect_value(t, result.Expected_Chunks, u64(15))
	testing.expect_value(t, result.Expected_Attempts, u64(15))
	testing.expect_value(t, result.Expected_Evidence, u64(15))
	testing.expect_value(t, result.Expected_Reviews, u64(5))
	testing.expect_value(t, result.Commits, 1)
	testing.expect_value(t, result.Generation, u64(1))

	checked, check_error := check(root)
	testing.expect_value(t, check_error, Error.None)
	testing.expect(t, checked.Operational_Ledger)
	testing.expect_value(t, checked.Dataset_Digest, result.Dataset_Digest)
	testing.expect_value(t, checked.Ledger_Digest, result.Ledger_Digest)
	testing.expect_value(t, checked.Operational_Digest, result.Operational_Digest)
	testing.expect_value(t, checked.Memberships, result.Expected_Quads)
	testing.expect_value(t, checked.Documents, u64(5))
	testing.expect_value(t, checked.Chunks, result.Expected_Chunks)
	testing.expect_value(t, checked.Attempts, result.Expected_Attempts)
	testing.expect_value(t, checked.Evidence, result.Expected_Evidence)
	testing.expect_value(t, checked.Evidence_Links, result.Expected_Evidence)
	testing.expect_value(t, checked.Reviews, result.Expected_Reviews)

	reopened, open_error := open(root)
	testing.expect_value(t, open_error, Error.None)
	defer close(&reopened)
	view, snapshot_error := snapshot(&reopened)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	source := operational_corpus_document_bytes(2)
	document_digest := operational_corpus_hash_string(source)
	attempts := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer destroy_operational_attempt_collector(&attempts)
	q6_stats, q6_error := q6_document_attempts(&view, document_digest, collect_operational_attempt, &attempts)
	testing.expect_value(t, q6_error, Error.None)
	testing.expect_value(t, q6_stats.Emitted, u64(3))
	testing.expect_value(t, len(attempts.values), 3)
	config_digest := operational_corpus_hash_string(OPERATIONAL_CORPUS_EXTRACTOR_CONFIG)
	q7_value, q7_found, q7_error := q7_attempt(&view, attempts.values[0].Chunk, OPERATIONAL_CORPUS_PROFILE_VERSION, config_digest)
	testing.expect_value(t, q7_error, Error.None)
	testing.expect(t, q7_found)
	testing.expect_value(t, q7_value, attempts.values[0].Attempt)
	quad_count: u64
	count_quad := proc(_: rdf.Quad, data: rawptr) -> bool {
		count := cast(^u64)data
		count^ += 1
		return true
	}
	_, scan_error := scan_authoritative(&view, {Graph_Mode = .Any_Named}, count_quad, &quad_count)
	testing.expect_value(t, scan_error, Error.None)
	testing.expect_value(t, quad_count, result.Expected_Quads)

	commit_root := test_path(workspace, "operational-commit-sample.odin-store")
	defer delete(commit_root)
	commit_sample, commit_error := measure_operational_document_commit(commit_root, 11, {Documents = 1, Chunks_Per_Document = 3, Quads_Per_Chunk = 6, Label_Cardinality = 8, Batch_Documents = 1})
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, commit_sample.Expected_Quads, u64(21))
	testing.expect_value(t, commit_sample.Expected_Chunks, u64(3))
	testing.expect_value(t, commit_sample.Generation, u64(1))
	commit_check, commit_check_error := check(commit_root)
	testing.expect_value(t, commit_check_error, Error.None)
	testing.expect_value(t, commit_check.Dataset_Digest, commit_sample.Dataset_Digest)
	testing.expect_value(t, commit_check.Ledger_Digest, commit_sample.Ledger_Digest)
	testing.expect_value(t, commit_check.Operational_Digest, commit_sample.Operational_Digest)
}

@(test)
test_garden_incremental_evidence_fixture_w1_to_w7_fresh_reopens_every_generation :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "incremental-evidence.odin-store")
	defer delete(root)
	report, fixture_error := run_incremental_evidence_fixture(root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	testing.expect_value(t, report.Generation, u64(4))
	testing.expect(t, !digest_equal(report.Dataset_Digest, [32]byte{}))
	testing.expect(t, !digest_equal(report.Ledger_Digest, [32]byte{}))
	testing.expect(t, !digest_equal(report.Operational_Digest, [32]byte{}))
}

@(test)
test_check_reports_the_selected_verified_operational_closure :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "incremental-check.odin-store")
	defer delete(root)
	fixture, fixture_error := run_incremental_evidence_fixture(root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	report, check_error := check(root)
	testing.expect_value(t, check_error, Error.None)
	testing.expect_value(t, report.Format_Major, u16(1))
	testing.expect_value(t, report.Format_Minor, u16(0))
	testing.expect_value(t, report.Generation, u64(4))
	testing.expect(t, report.Operational_Ledger)
	testing.expect_value(t, report.Dataset_Digest, fixture.Dataset_Digest)
	testing.expect_value(t, report.Ledger_Digest, fixture.Ledger_Digest)
	testing.expect_value(t, report.Operational_Digest, fixture.Operational_Digest)
	testing.expect_value(t, report.Semantic_Extents, u64(1))
	testing.expect_value(t, report.Projection_Extents, u64(4))
	testing.expect_value(t, report.Operational_Extents, u64(1))
	testing.expect_value(t, report.Operational_Indexes, u64(3))
	testing.expect_value(t, report.Q6_Index_Extents, u64(1))
	testing.expect_value(t, report.Q7_Index_Extents, u64(1))
	testing.expect_value(t, report.Q9_Index_Extents, u64(1))
	testing.expect_value(t, report.Memberships, u64(9))
	testing.expect_value(t, report.Evidence, u64(2))
	testing.expect_value(t, report.Documents, u64(2))
	testing.expect_value(t, report.Locators, u64(3))
	testing.expect_value(t, report.Chunks, u64(4))
	testing.expect_value(t, report.Attempts, u64(2))
	testing.expect_value(t, report.Evidence_Links, u64(2))
	testing.expect_value(t, report.Reviews, u64(1))
}

@(test)
test_snapshot_pinned_backup_copies_only_a_verified_s6_manifest_closure :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	source_root := test_path(workspace, "incremental-source.odin-store")
	destination_root := test_path(workspace, "incremental-backup.odin-store")
	defer delete(source_root)
	defer delete(destination_root)
	source_fixture, fixture_error := run_incremental_evidence_fixture(source_root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	backup_report, backup_error := backup(source_root, destination_root)
	testing.expect_value(t, backup_error, Error.None)
	testing.expect_value(t, backup_report.Generation, source_fixture.Generation)
	testing.expect_value(t, backup_report.Dataset_Digest, source_fixture.Dataset_Digest)
	testing.expect_value(t, backup_report.Ledger_Digest, source_fixture.Ledger_Digest)
	testing.expect_value(t, backup_report.Operational_Digest, source_fixture.Operational_Digest)
	testing.expect_value(t, backup_report.Files, u64(14))
	testing.expect(t, backup_report.Bytes > 0)
	restored_report, restored_check_error := check(destination_root)
	testing.expect_value(t, restored_check_error, Error.None)
	testing.expect_value(t, restored_report.Generation, source_fixture.Generation)
	testing.expect_value(t, restored_report.Dataset_Digest, source_fixture.Dataset_Digest)
	testing.expect_value(t, restored_report.Ledger_Digest, source_fixture.Ledger_Digest)
	testing.expect_value(t, restored_report.Operational_Digest, source_fixture.Operational_Digest)
	restored, restored_open_error := open(destination_root)
	testing.expect_value(t, restored_open_error, Error.None)
	defer close(&restored)
	unpublished, unpublished_error := unpublished_status(&restored)
	testing.expect_value(t, unpublished_error, Error.None)
	testing.expect_value(t, unpublished.Staging_Entries, 0)
	testing.expect_value(t, unpublished.Unreferenced_Extent_Candidates, 0)
	_, duplicate_destination_error := backup(source_root, destination_root)
	testing.expect_value(t, duplicate_destination_error, Error.Already_Exists)
}

@(test)
test_restore_materializes_a_verified_candidate_without_overwriting_a_live_store :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	source_root := test_path(workspace, "restore-source.odin-store")
	backup_root := test_path(workspace, "restore-backup.odin-store")
	candidate_root := test_path(workspace, "restore-candidate.odin-store")
	live_root := test_path(workspace, "restore-live.odin-store")
	defer delete(source_root)
	defer delete(backup_root)
	defer delete(candidate_root)
	defer delete(live_root)
	source_fixture, fixture_error := run_incremental_evidence_fixture(source_root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	_, backup_error := backup(source_root, backup_root)
	testing.expect_value(t, backup_error, Error.None)
	restored, restore_error := restore(backup_root, candidate_root)
	testing.expect_value(t, restore_error, Error.None)
	testing.expect_value(t, restored.Generation, source_fixture.Generation)
	testing.expect_value(t, restored.Dataset_Digest, source_fixture.Dataset_Digest)
	testing.expect_value(t, restored.Ledger_Digest, source_fixture.Ledger_Digest)
	testing.expect_value(t, restored.Operational_Digest, source_fixture.Operational_Digest)
	candidate, candidate_check_error := check(candidate_root)
	testing.expect_value(t, candidate_check_error, Error.None)
	testing.expect_value(t, candidate.Generation, source_fixture.Generation)
	testing.expect_value(t, candidate.Dataset_Digest, source_fixture.Dataset_Digest)
	testing.expect_value(t, candidate.Ledger_Digest, source_fixture.Ledger_Digest)
	testing.expect_value(t, candidate.Operational_Digest, source_fixture.Operational_Digest)
	live, live_create_error := create_operational(live_root)
	testing.expect_value(t, live_create_error, Error.None)
	close(&live)
	before_live, before_check_error := check(live_root)
	testing.expect_value(t, before_check_error, Error.None)
	_, overwrite_restore_error := restore(backup_root, live_root)
	testing.expect_value(t, overwrite_restore_error, Error.Already_Exists)
	after_live, after_check_error := check(live_root)
	testing.expect_value(t, after_check_error, Error.None)
	testing.expect_value(t, after_live.Generation, before_live.Generation)
	testing.expect_value(t, after_live.Dataset_Digest, before_live.Dataset_Digest)
	testing.expect_value(t, after_live.Ledger_Digest, before_live.Ledger_Digest)
	testing.expect_value(t, after_live.Operational_Digest, before_live.Operational_Digest)
}

@(test)
test_retention_report_observes_selected_closure_pins_and_unreferenced_candidates_without_reclaim :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "retention.odin-store")
	defer delete(root)
	_, fixture_error := run_incremental_evidence_fixture(root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	opened, open_error := open(root)
	testing.expect_value(t, open_error, Error.None)
	pinned, snapshot_error := snapshot(&opened)
	testing.expect_value(t, snapshot_error, Error.None)
	pinned_report, pinned_report_error := retention_status(&opened)
	testing.expect_value(t, pinned_report_error, Error.None)
	testing.expect_value(t, pinned_report.Local_Snapshot_Pins, u32(1))
	testing.expect_value(t, pinned_report.Pinned_Closures, u64(1))
	testing.expect(t, !pinned_report.Reclaim_Allowed)
	destroy_snapshot(&pinned)
	close(&opened)
	baseline, baseline_error := retention_report(root)
	testing.expect_value(t, baseline_error, Error.None)
	testing.expect_value(t, baseline.Reachable_Extents, u64(9))
	testing.expect(t, baseline.Unreferenced_Extent_Candidates > 0)
	testing.expect(t, baseline.Unreferenced_Manifest_Candidates > 0)

	staging, staging_error := make_transaction_staging(root, new_id())
	testing.expect_value(t, staging_error, Error.None)
	defer delete(staging)
	extents, extents_error := join_path(root, "extents")
	testing.expect_value(t, extents_error, Error.None)
	defer delete(extents)
	orphan := [3]byte{0x01, 0x02, 0x03}
	testing.expect_value(t, write_staged(staging, "retention-orphan", extents, "unreferenced.ode", orphan[:], .None), Error.None)
	testing.expect(t, os.remove(staging) == nil)
	staging_root := test_path(root, "staging")
	defer delete(staging_root)
	testing.expect_value(t, sync_directory(staging_root), Error.None)

	report, report_error := retention_report(root)
	testing.expect_value(t, report_error, Error.None)
	testing.expect_value(t, report.Selected_Generation, u64(4))
	testing.expect_value(t, report.Local_Snapshot_Pins, u32(0))
	testing.expect_value(t, report.Pinned_Closures, u64(0))
	testing.expect_value(t, report.Reachable_Files, u64(13))
	testing.expect_value(t, report.Extent_Entries, baseline.Extent_Entries + 1)
	testing.expect_value(t, report.Reachable_Extents, u64(9))
	testing.expect_value(t, report.Unreferenced_Extent_Candidates, baseline.Unreferenced_Extent_Candidates + 1)
	testing.expect_value(t, report.Unreferenced_Extent_Bytes, baseline.Unreferenced_Extent_Bytes + 3)
	testing.expect_value(t, report.Manifest_Entries, baseline.Manifest_Entries)
	testing.expect_value(t, report.Unreferenced_Manifest_Candidates, baseline.Unreferenced_Manifest_Candidates)
	testing.expect_value(t, report.Staging_Entries, u64(0))
	testing.expect(t, !report.Reclaim_Allowed)
}

@(test)
test_snapshot_pins_are_tracked_by_their_generation_and_manifest_closure :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "generation-pins.odin-store")
	defer delete(root)
	_, fixture_error := run_incremental_evidence_fixture(root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	store, open_error := open(root)
	testing.expect_value(t, open_error, Error.None)
	defer close(&store)
	old_view, old_snapshot_error := snapshot(&store)
	testing.expect_value(t, old_snapshot_error, Error.None)
	defer destroy_snapshot(&old_view)
	testing.expect_value(t, store.reader_pins, u32(1))
	testing.expect_value(t, active_closure_pin_count(&store), u64(1))
	testing.expect_value(t, store.pinned_closures[0].generation, u64(4))
	old_manifest := old_view.manifest_id
	testing.expect_value(t, store.pinned_closures[0].manifest_id, old_manifest)

	tx, begin_error := begin_operational(&store)
	testing.expect_value(t, begin_error, Error.None)
	chunk_digest := fixture_digest("generation-pin-chunk")
	document_digest := fixture_digest("generation-pin-document")
	chunks := [1]Operational_Chunk_Input{{ordinal = 0, digest = chunk_digest, start = 0, end = 4}}
	_, _, document_created, admission_error := admit_document_version(&tx, {digest = document_digest, byte_count = 4, source_locator = "pins/generation-5.txt", chunks = chunks[:]})
	testing.expect_value(t, admission_error, Error.None)
	testing.expect(t, document_created)
	generation_five, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, generation_five, u64(5))
	old_status, old_status_error := snapshot_status(&old_view)
	testing.expect_value(t, old_status_error, Error.None)
	testing.expect_value(t, old_status.Generation, u64(4))
	retained_report, retained_error := retention_status(&store)
	testing.expect_value(t, retained_error, Error.None)
	testing.expect_value(t, retained_report.Selected_Generation, u64(5))
	testing.expect_value(t, retained_report.Local_Snapshot_Pins, u32(1))
	testing.expect_value(t, retained_report.Pinned_Closures, u64(1))
	testing.expect_value(t, store.pinned_closures[0].generation, u64(4))
	plan_tx, plan_begin_error := begin_operational(&store)
	testing.expect_value(t, plan_begin_error, Error.None)
	plan, plan_error := retained_closure_inventory(&store, {Retain_Previous_Generations = 0})
	testing.expect_value(t, plan_error, Error.None)
	testing.expect_value(t, len(plan.Retained), 2)
	testing.expect_value(t, plan.Retained[0].Generation, u64(5))
	testing.expect_value(t, plan.Retained[1].Generation, u64(4))
	testing.expect_value(t, plan.Retained_Extents, u64(18))
	testing.expect(t, !plan.Reclaim_Allowed)
	destroy_reclaim_dry_run_plan(&plan)
	abort(&plan_tx)
	new_view, new_snapshot_error := snapshot(&store)
	testing.expect_value(t, new_snapshot_error, Error.None)
	defer destroy_snapshot(&new_view)
	testing.expect_value(t, store.reader_pins, u32(2))
	testing.expect_value(t, active_closure_pin_count(&store), u64(2))
	destroy_snapshot(&old_view)
	testing.expect_value(t, store.reader_pins, u32(1))
	testing.expect_value(t, active_closure_pin_count(&store), u64(1))
	testing.expect_value(t, store.pinned_closures[0].generation, u64(5))
}

@(test)
test_reclaim_removes_only_unretained_known_files_and_preserves_the_s6_closure :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "reclaim.odin-store")
	backup_root := test_path(workspace, "reclaim-backup.odin-store")
	restored_root := test_path(workspace, "reclaim-restored.odin-store")
	defer delete(root)
	defer delete(backup_root)
	defer delete(restored_root)
	fixture, fixture_error := run_incremental_evidence_fixture(root, INCREMENTAL_FIXTURE_DIR)
	testing.expect_value(t, fixture_error, Error.None)
	baseline, baseline_error := retention_report(root)
	testing.expect_value(t, baseline_error, Error.None)
	testing.expect(t, baseline.Unreferenced_Extent_Candidates > 0)
	testing.expect(t, baseline.Unreferenced_Manifest_Candidates > 0)

	staging, staging_error := make_transaction_staging(root, new_id())
	testing.expect_value(t, staging_error, Error.None)
	defer delete(staging)
	extents, extents_error := join_path(root, "extents")
	testing.expect_value(t, extents_error, Error.None)
	defer delete(extents)
	unknown := [3]byte{0xaa, 0xbb, 0xcc}
	testing.expect_value(t, write_staged(staging, "reclaim-unknown", extents, "operator-note.bin", unknown[:], .None), Error.None)
	testing.expect(t, os.remove(staging) == nil)
	staging_root := test_path(root, "staging")
	defer delete(staging_root)
	testing.expect_value(t, sync_directory(staging_root), Error.None)

	reclaim_report, reclaim_error := reclaim(root, {Retain_Previous_Generations = 0})
	testing.expect_value(t, reclaim_error, Error.None)
	testing.expect_value(t, reclaim_report.Generation, fixture.Generation)
	testing.expect_value(t, reclaim_report.Dataset_Digest, fixture.Dataset_Digest)
	testing.expect_value(t, reclaim_report.Ledger_Digest, fixture.Ledger_Digest)
	testing.expect_value(t, reclaim_report.Operational_Digest, fixture.Operational_Digest)
	testing.expect_value(t, reclaim_report.Extent_Candidates, baseline.Unreferenced_Extent_Candidates)
	testing.expect_value(t, reclaim_report.Manifest_Candidates, baseline.Unreferenced_Manifest_Candidates)
	testing.expect_value(t, reclaim_report.Extents_Removed, baseline.Unreferenced_Extent_Candidates)
	testing.expect_value(t, reclaim_report.Manifests_Removed, baseline.Unreferenced_Manifest_Candidates)
	testing.expect(t, reclaim_report.Unknown_Entries_Skipped >= 1)
	after, after_error := retention_report(root)
	testing.expect_value(t, after_error, Error.None)
	testing.expect_value(t, after.Unreferenced_Extent_Candidates, u64(1))
	testing.expect_value(t, after.Unreferenced_Extent_Bytes, u64(3))
	testing.expect_value(t, after.Unreferenced_Manifest_Candidates, u64(0))
	checked, check_error := check(root)
	testing.expect_value(t, check_error, Error.None)
	testing.expect_value(t, checked.Dataset_Digest, fixture.Dataset_Digest)
	testing.expect_value(t, checked.Ledger_Digest, fixture.Ledger_Digest)
	testing.expect_value(t, checked.Operational_Digest, fixture.Operational_Digest)

	v1_bytes, v1_error := os.read_entire_file(INCREMENTAL_FIXTURE_DIR + "/documents/policy-v1.txt", context.allocator)
	testing.expect(t, v1_error == nil)
	defer delete(v1_bytes)
	v1_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v1_bytes, v1_digest[:])
	opened, open_error := open(root)
	testing.expect_value(t, open_error, Error.None)
	defer close(&opened)
	view, view_error := snapshot(&opened)
	testing.expect_value(t, view_error, Error.None)
	defer destroy_snapshot(&view)
	collector := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer destroy_operational_attempt_collector(&collector)
	q6, q6_error := q6_document_attempts(&view, v1_digest, collect_operational_attempt, &collector)
	testing.expect_value(t, q6_error, Error.None)
	testing.expect_value(t, q6.Emitted, u64(2))
	q7_value, q7_found, q7_error := q7_attempt(&view, collector.values[0].Chunk, "skos-example-v1", fixture_digest("fixture-config-v1"))
	testing.expect_value(t, q7_error, Error.None)
	testing.expect(t, q7_found && q7_value == collector.values[0].Attempt)
	run_graph := rdf.iri("https://example.org/garden/store-fixture/run-1")
	main_graph := rdf.iri("https://example.org/garden/store-fixture/main")
	pref_label := rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	candidate_labels, candidate_labels_error := workflow_fixture_sparql_count(&view, {Graph_Mode = .Named, Graph = run_graph, Has_Predicate = true, Predicate = pref_label})
	testing.expect_value(t, candidate_labels_error, Error.None)
	testing.expect_value(t, candidate_labels, u64(2))
	canonical_quads, canonical_quads_error := workflow_fixture_sparql_count(&view, {Graph_Mode = .Named, Graph = main_graph})
	testing.expect_value(t, canonical_quads_error, Error.None)
	testing.expect_value(t, canonical_quads, u64(3))
	_, pinned_reclaim_error := reclaim_store(&opened, {Retain_Previous_Generations = 0})
	testing.expect_value(t, pinned_reclaim_error, Error.Readers_Pinned)
	destroy_snapshot(&view)
	_, repeat_reclaim_error := reclaim_store(&opened, {Retain_Previous_Generations = 0})
	testing.expect_value(t, repeat_reclaim_error, Error.None)
	_, backup_error := backup(root, backup_root)
	testing.expect_value(t, backup_error, Error.None)
	_, restore_error := restore(backup_root, restored_root)
	testing.expect_value(t, restore_error, Error.None)
	restored, restored_error := check(restored_root)
	testing.expect_value(t, restored_error, Error.None)
	testing.expect_value(t, restored.Dataset_Digest, fixture.Dataset_Digest)
	testing.expect_value(t, restored.Ledger_Digest, fixture.Ledger_Digest)
	testing.expect_value(t, restored.Operational_Digest, fixture.Operational_Digest)
}

@(test)
test_reclaim_remove_and_directory_sync_failures_leave_the_selected_closure_verifiable :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	faults := [2]struct {point: Reclaim_Fault_Point, expected: Error}{
		{.Before_Remove, .Io},
		{.Before_Directory_Sync, .Durability},
	}
	for fault, index in faults {
		root := test_path(workspace, index == 0 ? "remove-failure.odin-store" : "sync-failure.odin-store")
		fixture, fixture_error := run_incremental_evidence_fixture(root, INCREMENTAL_FIXTURE_DIR)
		testing.expect_value(t, fixture_error, Error.None)
		baseline, baseline_error := retention_report(root)
		testing.expect_value(t, baseline_error, Error.None)
		_, reclaim_error := reclaim_with_fault(root, {Retain_Previous_Generations = 0}, fault.point)
		testing.expect_value(t, reclaim_error, fault.expected)
		checked, check_error := check(root)
		testing.expect_value(t, check_error, Error.None)
		testing.expect_value(t, checked.Dataset_Digest, fixture.Dataset_Digest)
		testing.expect_value(t, checked.Ledger_Digest, fixture.Ledger_Digest)
		testing.expect_value(t, checked.Operational_Digest, fixture.Operational_Digest)
		after_fault, after_fault_error := retention_report(root)
		testing.expect_value(t, after_fault_error, Error.None)
		if index == 0 {
			testing.expect_value(t, after_fault.Unreferenced_Extent_Candidates, baseline.Unreferenced_Extent_Candidates)
		} else {
			testing.expect(t, after_fault.Unreferenced_Extent_Candidates < baseline.Unreferenced_Extent_Candidates)
		}
		_, completion_error := reclaim(root, {Retain_Previous_Generations = 0})
		testing.expect_value(t, completion_error, Error.None)
		final, final_error := retention_report(root)
		testing.expect_value(t, final_error, Error.None)
		testing.expect_value(t, final.Unreferenced_Extent_Candidates, u64(0))
		delete(root)
	}
}

@(private) Garden_Reference_Differential :: struct {
	t:                 ^testing.T,
	store:             reference.Store,
	v1_digest:         [32]byte,
	v2_digest:         [32]byte,
	v1_bytes:          u64,
	v2_bytes:          u64,
	config_digest:     [32]byte,
	document_v1:       reference.Document_Version_ID,
	locator_v1:        reference.Source_Locator_ID,
	chunk_v1_0:        reference.Chunk_ID,
	chunk_v1_1:        reference.Chunk_ID,
	attempt_v1_0:      reference.Attempt_ID,
	attempt_v1_1:      reference.Attempt_ID,
	label_a_membership: reference.Membership_ID,
	evidence_a_membership: reference.Membership_ID,
	link_a:            reference.Evidence_Link_ID,
	review:             reference.Review_ID,
}

@(private) garden_reference_step :: proc(state: ^Garden_Reference_Differential, stage: Incremental_Fixture_Stage) -> Error {
	if state == nil do return .Invalid_Transaction
	run := rdf.iri("https://example.org/garden/store-fixture/run-1")
	main := rdf.iri("https://example.org/garden/store-fixture/main")
	candidate_a := rdf.iri("https://example.org/garden/store-fixture/candidate-governance-a")
	candidate_b := rdf.iri("https://example.org/garden/store-fixture/candidate-governance-b")
	chunk_0 := rdf.iri("https://example.org/garden/store-fixture/chunk-v1-0")
	chunk_1 := rdf.iri("https://example.org/garden/store-fixture/chunk-v1-1")
	evidence_predicate := rdf.iri("https://example.org/garden/store-fixture/evidence")
	reviewed_from := rdf.iri("https://example.org/garden/store-fixture/reviewedFrom")
	rdf_type := rdf.iri("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
	pref_label := rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	skos_concept := rdf.iri("http://www.w3.org/2004/02/skos/core#Concept")
	label := rdf.language_literal("治理", "zh")
	v1_chunks := [2]reference.Chunk_Input{
		{ordinal = 0, digest = fixture_digest("fixture-v1-chunk-0"), start = 0, end = state.v1_bytes / 2},
		{ordinal = 1, digest = fixture_digest("fixture-v1-chunk-1"), start = state.v1_bytes / 2, end = state.v1_bytes},
	}
	v1_input := reference.Document_Admission_Input{digest = state.v1_digest, byte_count = state.v1_bytes, source_locator = "documents/policy-v1.txt", chunks = v1_chunks[:]}
	switch stage {
	case .W1_Admission:
		tx, begin_error := reference.begin(&state.store)
		if begin_error != .None do return .Corruption
		document, locator, created, admission_error := reference.admit_document_version(&tx, v1_input)
		if admission_error != .None || !created { reference.abort(&tx); return .Corruption }
		state.document_v1, state.locator_v1 = document, locator
		state.chunk_v1_0, state.chunk_v1_1 = reference.Chunk_ID(1), reference.Chunk_ID(2)
		attempt_0, attempt_0_created, attempt_0_error := reference.admit_extraction_attempt(&tx, {chunk = state.chunk_v1_0, profile_version = "skos-example-v1", extractor_config_digest = state.config_digest, candidate_graph = run})
		attempt_1, attempt_1_created, attempt_1_error := reference.admit_extraction_attempt(&tx, {chunk = state.chunk_v1_1, profile_version = "skos-example-v1", extractor_config_digest = state.config_digest, candidate_graph = run})
		if attempt_0_error != .None || attempt_1_error != .None || !attempt_0_created || !attempt_1_created { reference.abort(&tx); return .Corruption }
		state.attempt_v1_0, state.attempt_v1_1 = attempt_0, attempt_1
		_, type_a_error := reference.assert(&tx, true, run, {subject = candidate_a, predicate = rdf_type, object = skos_concept})
		label_a_membership, label_a_error := reference.assert(&tx, true, run, {subject = candidate_a, predicate = pref_label, object = label})
		duplicate_label_a_membership, duplicate_label_a_error := reference.assert(&tx, true, run, {subject = candidate_a, predicate = pref_label, object = label})
		evidence_a_membership, evidence_a_error := reference.assert(&tx, true, run, {subject = candidate_a, predicate = evidence_predicate, object = chunk_0})
		_, type_b_error := reference.assert(&tx, true, run, {subject = candidate_b, predicate = rdf_type, object = skos_concept})
		_, label_b_error := reference.assert(&tx, true, run, {subject = candidate_b, predicate = pref_label, object = label})
		evidence_b_membership, evidence_b_error := reference.assert(&tx, true, run, {subject = candidate_b, predicate = evidence_predicate, object = chunk_1})
		if type_a_error != .None || label_a_error != .None || duplicate_label_a_error != .None || evidence_a_error != .None || type_b_error != .None || label_b_error != .None || evidence_b_error != .None || label_a_membership != duplicate_label_a_membership { reference.abort(&tx); return .Corruption }
		state.label_a_membership, state.evidence_a_membership = label_a_membership, evidence_a_membership
		link_a, link_a_created, link_a_error := reference.attach_evidence_link(&tx, {membership = evidence_a_membership, document = document, locator = locator, chunk = state.chunk_v1_0, attempt = attempt_0})
		_, link_b_created, link_b_error := reference.attach_evidence_link(&tx, {membership = evidence_b_membership, document = document, locator = locator, chunk = state.chunk_v1_1, attempt = attempt_1})
		if link_a_error != .None || link_b_error != .None || !link_a_created || !link_b_created { reference.abort(&tx); return .Corruption }
		state.link_a = link_a
		if _, commit_error := reference.commit(&tx); commit_error != .None do return .Corruption
	case .W2_Retry:
		tx, begin_error := reference.begin(&state.store)
		if begin_error != .None do return .Corruption
		document, locator, created, admission_error := reference.admit_document_version(&tx, v1_input)
		attempt, attempt_created, attempt_error := reference.admit_extraction_attempt(&tx, {chunk = state.chunk_v1_0, profile_version = "skos-example-v1", extractor_config_digest = state.config_digest, candidate_graph = run})
		if admission_error != .None || attempt_error != .None || document != state.document_v1 || locator != state.locator_v1 || created || attempt_created || attempt != state.attempt_v1_0 { reference.abort(&tx); return .Corruption }
		if generation, commit_error := reference.commit(&tx); commit_error != .None || generation != reference.Generation(1) do return .Corruption
	case .W3_Alternate_Locator:
		tx, begin_error := reference.begin(&state.store)
		if begin_error != .None do return .Corruption
		alternate_input := v1_input
		alternate_input.source_locator = "archive/policy-v1.txt"
		document, locator, created, admission_error := reference.admit_document_version(&tx, alternate_input)
		if admission_error != .None || document != state.document_v1 || locator == state.locator_v1 || created { reference.abort(&tx); return .Corruption }
		if generation, commit_error := reference.commit(&tx); commit_error != .None || generation != reference.Generation(2) do return .Corruption
	case .W4_Changed_Version:
		tx, begin_error := reference.begin(&state.store)
		if begin_error != .None do return .Corruption
		v2_chunks := [2]reference.Chunk_Input{
			{ordinal = 0, digest = fixture_digest("fixture-v2-chunk-0"), start = 0, end = state.v2_bytes / 2},
			{ordinal = 1, digest = fixture_digest("fixture-v2-chunk-1"), start = state.v2_bytes / 2, end = state.v2_bytes},
		}
		v2_input := reference.Document_Admission_Input{digest = state.v2_digest, byte_count = state.v2_bytes, source_locator = "documents/policy-v2.txt", chunks = v2_chunks[:]}
		document, _, created, admission_error := reference.admit_document_version(&tx, v2_input)
		if admission_error != .None || !created || document == state.document_v1 { reference.abort(&tx); return .Corruption }
		if generation, commit_error := reference.commit(&tx); commit_error != .None || generation != reference.Generation(3) do return .Corruption
	case .W7_Review, .W7_Review_Retry:
		tx, begin_error := reference.begin(&state.store)
		if begin_error != .None do return .Corruption
		review, created, review_error := reference.apply_review(&tx, {
			key = "review-1", candidate_graph = run, canonical_graph = main, action = .Approve, reviewed_at = "2026-07-27T00:00:00Z",
			candidate_memberships = []reference.Membership_ID{state.label_a_membership, state.evidence_a_membership}, evidence_links = []reference.Evidence_Link_ID{state.link_a},
			canonical_facts = []rdf.Triple{
				{subject = candidate_a, predicate = rdf_type, object = skos_concept},
				{subject = candidate_a, predicate = pref_label, object = label},
				{subject = candidate_a, predicate = reviewed_from, object = run},
			},
		})
		if review_error != .None { reference.abort(&tx); return .Corruption }
		if stage == .W7_Review {
			if !created || review == reference.INVALID_REVIEW_ID { reference.abort(&tx); return .Corruption }
			state.review = review
		} else if created || review != state.review { reference.abort(&tx); return .Corruption }
		if generation, commit_error := reference.commit(&tx); commit_error != .None || generation != reference.Generation(4) do return .Corruption
	}
	return .None
}

@(private) garden_reference_differential_observer :: proc(stage: Incremental_Fixture_Stage, native_view: ^Snapshot, data: rawptr) -> Error {
	state := cast(^Garden_Reference_Differential)data
	if state == nil || state.t == nil || native_view == nil do return .Invalid_Transaction
	if step_error := garden_reference_step(state, stage); step_error != .None do return step_error
	reference_view, snapshot_error := reference.snapshot(&state.store)
	if snapshot_error != .None do return .Corruption
	defer reference.destroy_snapshot(&reference_view)

	// The existing S2 gate compares both semantic digests, all active quads,
	// every persisted RDF projection, and real SPARQL result multisets.
	expect_generation_s2_sparql_equivalence(state.t, native_view, &reference_view)
	native_status, native_status_error := snapshot_status(native_view)
	testing.expect_value(state.t, native_status_error, Error.None)
	operational := strings.builder_make()
	defer strings.builder_destroy(&operational)
	testing.expect_value(state.t, reference.operational_state_digest(&reference_view, &operational), reference.State_Digest_Error.None)
	operational_hex := hex_digest(native_status.Operational_Digest)
	testing.expect_value(state.t, string(operational_hex[:]), strings.to_string(operational))

	reference_document := reference.document_version_for_digest(&reference_view, state.v1_digest)
	reference_chunk_0 := reference.chunk_for_document_ordinal(&reference_view, reference_document, 0)
	reference_chunk_1 := reference.chunk_for_document_ordinal(&reference_view, reference_document, 1)
	reference_attempt_0 := reference.attempt_for_key(&reference_view, reference_chunk_0, "skos-example-v1", state.config_digest)
	reference_attempt_1 := reference.attempt_for_key(&reference_view, reference_chunk_1, "skos-example-v1", state.config_digest)
	testing.expect_value(state.t, reference_document, state.document_v1)
	testing.expect_value(state.t, reference_attempt_0, state.attempt_v1_0)
	testing.expect_value(state.t, reference_attempt_1, state.attempt_v1_1)
	q6 := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer destroy_operational_attempt_collector(&q6)
	q6_stats, q6_error := q6_document_attempts(native_view, state.v1_digest, collect_operational_attempt, &q6)
	testing.expect_value(state.t, q6_error, Error.None)
	testing.expect_value(state.t, q6_stats.Emitted, u64(2))
	testing.expect_value(state.t, len(q6.values), 2)
	testing.expect_value(state.t, q6.values[0].Chunk_Ordinal, u32(0))
	testing.expect_value(state.t, q6.values[1].Chunk_Ordinal, u32(1))
	native_attempt, native_found, native_q7_error := q7_attempt(native_view, q6.values[0].Chunk, "skos-example-v1", state.config_digest)
	testing.expect_value(state.t, native_q7_error, Error.None)
	testing.expect(state.t, native_found && native_attempt == q6.values[0].Attempt)
	if stage == .W4_Changed_Version || stage == .W7_Review || stage == .W7_Review_Retry {
		v2_document := reference.document_version_for_digest(&reference_view, state.v2_digest)
		testing.expect(state.t, v2_document != reference.INVALID_DOCUMENT_VERSION_ID)
		empty_q6 := Operational_Attempt_Collector{values = make([dynamic]Operational_Document_Attempt)}
		defer destroy_operational_attempt_collector(&empty_q6)
		empty_stats, empty_error := q6_document_attempts(native_view, state.v2_digest, collect_operational_attempt, &empty_q6)
		testing.expect_value(state.t, empty_error, Error.None)
		testing.expect_value(state.t, empty_stats.Emitted, u64(0))
		testing.expect_value(state.t, len(empty_q6.values), 0)
	}

	native_adapter: Sparql_Adapter
	testing.expect_value(state.t, init_sparql_persisted_snapshot(&native_adapter, native_view), Error.None)
	defer destroy_sparql_adapter(&native_adapter)
	native_dataset, native_view_error := as_sparql_view(&native_adapter)
	testing.expect_value(state.t, native_view_error, Error.None)
	reference_dataset := reference.sparql_view(&reference_view)
	expect_sparql_result_equivalence(state.t, `SELECT ?resource ?label WHERE { GRAPH <https://example.org/garden/store-fixture/run-1> { ?resource <http://www.w3.org/2004/02/skos/core#prefLabel> ?label } }`, native_dataset, reference_dataset)
	expect_sparql_result_equivalence(state.t, `SELECT ?resource ?predicate ?object WHERE { GRAPH <https://example.org/garden/store-fixture/main> { ?resource ?predicate ?object } }`, native_dataset, reference_dataset)
	return .None
}

@(test)
test_garden_incremental_evidence_fixture_differential_matches_reference_after_each_fresh_reopen :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	v1_path := INCREMENTAL_FIXTURE_DIR + "/documents/policy-v1.txt"
	v2_path := INCREMENTAL_FIXTURE_DIR + "/documents/policy-v2.txt"
	v1_bytes, v1_error := os.read_entire_file(v1_path, context.allocator)
	v2_bytes, v2_error := os.read_entire_file(v2_path, context.allocator)
	testing.expect(t, v1_error == nil && v2_error == nil)
	defer delete(v1_bytes)
	defer delete(v2_bytes)
	state := Garden_Reference_Differential{t = t, v1_bytes = u64(len(v1_bytes)), v2_bytes = u64(len(v2_bytes)), config_digest = fixture_digest("fixture-config-v1")}
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v1_bytes, state.v1_digest[:])
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v2_bytes, state.v2_digest[:])
	testing.expect_value(t, reference.init(&state.store), reference.Error.None)
	defer reference.destroy(&state.store)
	root := test_path(workspace, "incremental-differential.odin-store")
	defer delete(root)
	report, fixture_error := run_incremental_evidence_fixture_observed(root, INCREMENTAL_FIXTURE_DIR, garden_reference_differential_observer, &state)
	testing.expect_value(t, fixture_error, Error.None)
	testing.expect_value(t, report.Generation, u64(4))
}

@(test)
test_create_and_open_reject_existing_incomplete_and_corrupt_containers :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	_, empty_create_error := create("")
	testing.expect_value(t, empty_create_error, Error.Invalid_Path)
	_, empty_open_error := open("")
	testing.expect_value(t, empty_open_error, Error.Invalid_Path)
	_, existing_create_error := create(workspace)
	testing.expect_value(t, existing_create_error, Error.Already_Exists)
	incomplete := test_path(workspace, "incomplete.odin-store")
	defer delete(incomplete)
	testing.expect(t, os.make_directory(incomplete) == nil)
	_, incomplete_open_error := open(incomplete)
	testing.expect_value(t, incomplete_open_error, Error.Missing)
	not_directory := test_path(workspace, "not-a-container")
	defer delete(not_directory)
	testing.expect(t, os.write_entire_file(not_directory, "not a directory") == nil)
	_, not_directory_open_error := open(not_directory)
	testing.expect_value(t, not_directory_open_error, Error.Not_Directory)

	unsupported := test_path(workspace, "unsupported.odin-store")
	defer delete(unsupported)
	unsupported_store, unsupported_create_error := create(unsupported)
	testing.expect_value(t, unsupported_create_error, Error.None)
	close(&unsupported_store)
	format_path := test_path(unsupported, "FORMAT")
	defer delete(format_path)
	format_bytes, format_read_error := os.read_entire_file(format_path, context.allocator)
	testing.expect(t, format_read_error == nil)
	defer delete(format_bytes)
	format_bytes[24] = 1 // unknown optional feature; preserve CRC to test feature rejection
	put_u32_le(format_bytes, 4_092, store_format.crc32c(format_bytes[:4_092]))
	testing.expect(t, os.write_entire_file(format_path, format_bytes) == nil)
	_, unsupported_open_error := open(unsupported)
	testing.expect_value(t, unsupported_open_error, Error.Unsupported_Format)

	corrupt_format := test_path(workspace, "corrupt-format.odin-store")
	defer delete(corrupt_format)
	corrupt_format_store, corrupt_format_create_error := create(corrupt_format)
	testing.expect_value(t, corrupt_format_create_error, Error.None)
	close(&corrupt_format_store)
	corrupt_format_path := test_path(corrupt_format, "FORMAT")
	defer delete(corrupt_format_path)
	corrupt_format_bytes, corrupt_format_read_error := os.read_entire_file(corrupt_format_path, context.allocator)
	testing.expect(t, corrupt_format_read_error == nil)
	defer delete(corrupt_format_bytes)
	corrupt_format_bytes[0] = 'X' // checksum is intentionally stale
	testing.expect(t, os.write_entire_file(corrupt_format_path, corrupt_format_bytes) == nil)
	_, corrupt_format_open_error := open(corrupt_format)
	testing.expect_value(t, corrupt_format_open_error, Error.Corruption)

	corrupt := test_path(workspace, "corrupt.odin-store")
	defer delete(corrupt)
	corrupt_store, corrupt_create_error := create(corrupt)
	testing.expect_value(t, corrupt_create_error, Error.None)
	close(&corrupt_store)
	head_path := test_path(corrupt, "HEAD.A")
	defer delete(head_path)
	head_bytes, head_read_error := os.read_entire_file(head_path, context.allocator)
	testing.expect(t, head_read_error == nil)
	defer delete(head_bytes)
	head_bytes[0] = 'X' // leave checksum stale: this must be Corruption, not fallback
	testing.expect(t, os.write_entire_file(head_path, head_bytes) == nil)
	_, corrupt_open_error := open(corrupt)
	testing.expect_value(t, corrupt_open_error, Error.Corruption)
}

@(private) reference_digest_pair :: proc(t: ^testing.T, store: ^reference.Store) -> ([64]byte, [64]byte) {
	snapshot, snapshot_error := reference.snapshot(store)
	testing.expect_value(t, snapshot_error, reference.Error.None)
	defer reference.destroy_snapshot(&snapshot)
	dataset, ledger := strings.builder_make(), strings.builder_make()
	defer strings.builder_destroy(&dataset)
	defer strings.builder_destroy(&ledger)
	dataset_error, canon_error := reference.asserted_dataset_digest(&snapshot, &dataset)
	testing.expect_value(t, dataset_error, reference.State_Digest_Error.None)
	testing.expect(t, canon_error == .None)
	testing.expect_value(t, reference.ledger_state_digest(&snapshot, &ledger), reference.State_Digest_Error.None)
	dataset_hex, ledger_hex := hex_digest({}), hex_digest({})
	copy(dataset_hex[:], strings.to_string(dataset))
	copy(ledger_hex[:], strings.to_string(ledger))
	return dataset_hex, ledger_hex
}

@(private) Quad_Collector :: struct {
	quads:      [dynamic]rdf.Quad,
	stop_after: int,
}

@(private) Operational_Attempt_Collector :: struct { values: [dynamic]Operational_Document_Attempt }

@(private) destroy_operational_attempt_collector :: proc(collector: ^Operational_Attempt_Collector) {
	if collector == nil do return
	delete(collector.values)
	collector^ = {}
}

@(private) collect_operational_attempt :: proc(value: Operational_Document_Attempt, data: rawptr) -> bool {
	collector := cast(^Operational_Attempt_Collector)data
	if _, append_error := append(&collector.values, value); append_error != nil do return false
	return true
}

@(private) destroy_quad_collector :: proc(collector: ^Quad_Collector) {
	if collector == nil do return
	delete(collector.quads)
	collector^ = {}
}

@(private) collect_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	collector := cast(^Quad_Collector)data
	if _, append_error := append(&collector.quads, quad); append_error != nil do return false
	return collector.stop_after == 0 || len(collector.quads) < collector.stop_after
}

@(private) quad_equal :: proc(left, right: rdf.Quad) -> bool {
	return left.has_graph == right.has_graph &&
		(!left.has_graph || term_equal(left.graph, right.graph)) &&
		term_equal(left.subject, right.subject) && term_equal(left.predicate, right.predicate) && term_equal(left.object, right.object)
}

@(private) same_quad_set :: proc(left, right: []rdf.Quad) -> bool {
	if len(left) != len(right) do return false
	used := make([dynamic]bool, len(right))
	defer delete(used)
	for source in left {
		found := false
		for target, index in right {
			if !used[index] && quad_equal(source, target) {
				used[index] = true
				found = true
				break
			}
		}
		if !found do return false
	}
	return true
}

@(private) expect_equivalent_scans :: proc(t: ^testing.T, view: ^Snapshot, projection: ^GSPO_Projection, pattern: Scan_Pattern, expected_matches: int, expected_projection_candidates: u64) {
	authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&authoritative)
	indexed := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&indexed)
	authoritative_stats, authoritative_error := scan_authoritative(view, pattern, collect_quad, &authoritative)
	indexed_stats, indexed_error := scan_gspo(view, projection, pattern, collect_quad, &indexed)
	testing.expect_value(t, authoritative_error, Error.None)
	testing.expect_value(t, indexed_error, Error.None)
	testing.expect_value(t, len(authoritative.quads), expected_matches)
	testing.expect_value(t, len(indexed.quads), expected_matches)
	testing.expect(t, same_quad_set(authoritative.quads[:], indexed.quads[:]))
	testing.expect_value(t, indexed_stats.Candidates, expected_projection_candidates)
	testing.expect_value(t, indexed_stats.Emitted, u64(expected_matches))
	testing.expect_value(t, authoritative_stats.Emitted, u64(expected_matches))
}

@(private) expect_scan_equivalence :: proc(t: ^testing.T, view: ^Snapshot, projection: ^GSPO_Projection, pattern: Scan_Pattern) {
	authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&authoritative)
	indexed := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&indexed)
	_, authoritative_error := scan_authoritative(view, pattern, collect_quad, &authoritative)
	_, indexed_error := scan_gspo(view, projection, pattern, collect_quad, &indexed)
	testing.expect_value(t, authoritative_error, Error.None)
	testing.expect_value(t, indexed_error, Error.None)
	testing.expect(t, same_quad_set(authoritative.quads[:], indexed.quads[:]))
}

@(private) expect_gosp_equivalence :: proc(t: ^testing.T, view: ^Snapshot, projection: ^GOSP_Projection, pattern: Scan_Pattern, expected_matches: int, expected_projection_candidates: u64) {
	authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&authoritative)
	indexed := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&indexed)
	authoritative_stats, authoritative_error := scan_authoritative(view, pattern, collect_quad, &authoritative)
	indexed_stats, indexed_error := scan_gosp(view, projection, pattern, collect_quad, &indexed)
	testing.expect_value(t, authoritative_error, Error.None)
	testing.expect_value(t, indexed_error, Error.None)
	testing.expect_value(t, len(authoritative.quads), expected_matches)
	testing.expect_value(t, len(indexed.quads), expected_matches)
	testing.expect(t, same_quad_set(authoritative.quads[:], indexed.quads[:]))
	testing.expect_value(t, indexed_stats.Candidates, expected_projection_candidates)
	testing.expect_value(t, indexed_stats.Emitted, u64(expected_matches))
	testing.expect_value(t, authoritative_stats.Emitted, u64(expected_matches))
}

@(private) expect_gpos_equivalence :: proc(t: ^testing.T, view: ^Snapshot, projection: ^GPOS_Projection, pattern: Scan_Pattern, expected_matches: int, expected_projection_candidates: u64) {
	authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&authoritative)
	indexed := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&indexed)
	authoritative_stats, authoritative_error := scan_authoritative(view, pattern, collect_quad, &authoritative)
	indexed_stats, indexed_error := scan_gpos(view, projection, pattern, collect_quad, &indexed)
	testing.expect_value(t, authoritative_error, Error.None)
	testing.expect_value(t, indexed_error, Error.None)
	testing.expect_value(t, len(authoritative.quads), expected_matches)
	testing.expect_value(t, len(indexed.quads), expected_matches)
	testing.expect(t, same_quad_set(authoritative.quads[:], indexed.quads[:]))
	testing.expect_value(t, indexed_stats.Candidates, expected_projection_candidates)
	testing.expect_value(t, indexed_stats.Emitted, u64(expected_matches))
	testing.expect_value(t, authoritative_stats.Emitted, u64(expected_matches))
}

@(private) expect_posg_equivalence :: proc(t: ^testing.T, view: ^Snapshot, projection: ^POSG_Projection, pattern: Scan_Pattern, expected_matches: int, expected_projection_candidates: u64) {
	authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&authoritative)
	indexed := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&indexed)
	authoritative_stats, authoritative_error := scan_authoritative(view, pattern, collect_quad, &authoritative)
	indexed_stats, indexed_error := scan_posg(view, projection, pattern, collect_quad, &indexed)
	testing.expect_value(t, authoritative_error, Error.None)
	testing.expect_value(t, indexed_error, Error.None)
	testing.expect_value(t, len(authoritative.quads), expected_matches)
	testing.expect_value(t, len(indexed.quads), expected_matches)
	testing.expect(t, same_quad_set(authoritative.quads[:], indexed.quads[:]))
	testing.expect_value(t, indexed_stats.Candidates, expected_projection_candidates)
	testing.expect_value(t, indexed_stats.Emitted, u64(expected_matches))
	testing.expect_value(t, authoritative_stats.Emitted, u64(expected_matches))
}

@(private) expect_all_projection_equivalence :: proc(t: ^testing.T, view: ^Snapshot, gspo: ^GSPO_Projection, gosp: ^GOSP_Projection, gpos: ^GPOS_Projection, posg: ^POSG_Projection, pattern: Scan_Pattern) {
	authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&authoritative)
	subject_index := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&subject_index)
	object_index := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&object_index)
	predicate_index := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&predicate_index)
	label_index := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&label_index)
	_, authoritative_error := scan_authoritative(view, pattern, collect_quad, &authoritative)
	_, gspo_error := scan_gspo(view, gspo, pattern, collect_quad, &subject_index)
	_, gosp_error := scan_gosp(view, gosp, pattern, collect_quad, &object_index)
	_, gpos_error := scan_gpos(view, gpos, pattern, collect_quad, &predicate_index)
	_, posg_error := scan_posg(view, posg, pattern, collect_quad, &label_index)
	testing.expect_value(t, authoritative_error, Error.None)
	testing.expect_value(t, gspo_error, Error.None)
	testing.expect_value(t, gosp_error, Error.None)
	testing.expect_value(t, gpos_error, Error.None)
	testing.expect_value(t, posg_error, Error.None)
	testing.expect(t, same_quad_set(authoritative.quads[:], subject_index.quads[:]))
	testing.expect(t, same_quad_set(authoritative.quads[:], object_index.quads[:]))
	testing.expect(t, same_quad_set(authoritative.quads[:], predicate_index.quads[:]))
	testing.expect(t, same_quad_set(authoritative.quads[:], label_index.quads[:]))
}

@(private) same_select_result_multiset :: proc(left, right: ^sparql_engine.Result) -> bool {
	if left == nil || right == nil || sparql_engine.Kind(left) != sparql_engine.Kind(right) || sparql_engine.Variable_Count(left) != sparql_engine.Variable_Count(right) || sparql_engine.Row_Count(left) != sparql_engine.Row_Count(right) {
		return false
	}
	for column in 0..<sparql_engine.Variable_Count(left) {
		left_name, left_ok := sparql_engine.Variable_Name(left, column)
		right_name, right_ok := sparql_engine.Variable_Name(right, column)
		if !left_ok || !right_ok || left_name != right_name do return false
	}
	used := make([dynamic]bool, sparql_engine.Row_Count(right))
	defer delete(used)
	for left_row in 0..<sparql_engine.Row_Count(left) {
		found := false
		for right_row in 0..<sparql_engine.Row_Count(right) {
			if used[right_row] do continue
			matches := true
			for column in 0..<sparql_engine.Variable_Count(left) {
				left_term, left_bound, left_ok := sparql_engine.Cell(left, left_row, column)
				right_term, right_bound, right_ok := sparql_engine.Cell(right, right_row, column)
				if !left_ok || !right_ok || left_bound != right_bound || (left_bound && !term_equal(left_term, right_term)) { matches = false; break }
			}
			if matches { used[right_row] = true; found = true; break }
		}
		if !found do return false
	}
	return true
}

@(private) expect_sparql_result_equivalence :: proc(t: ^testing.T, text: string, native_view, reference_view: sparql_dataset.View) {
	query, parse_error := sparql.Parse(text)
	defer sparql.Destroy(&query)
	testing.expect_value(t, sparql.Parse_Error_Code(parse_error), sparql.Error_Code.None)
	native_result, native_error := sparql_engine.execute(&query, native_view, {Max_Solutions = 128, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&native_result)
	reference_result, reference_error := sparql_engine.execute(&query, reference_view, {Max_Solutions = 128, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&reference_result)
	testing.expect_value(t, native_error, sparql_engine.Error_Code.None)
	testing.expect_value(t, reference_error, sparql_engine.Error_Code.None)
	testing.expect(t, same_select_result_multiset(&native_result, &reference_result))
}

@(private) expect_generation_s2_sparql_equivalence :: proc(t: ^testing.T, native_view: ^Snapshot, reference_view: ^reference.Snapshot) {
	// S2's independent digest pair must match the published native generation.
	// reference_view owns the oracle state; reconstructing a temporary Store is
	// unnecessary because its digest functions work from Snapshot directly.
	oracle_dataset, oracle_ledger := strings.builder_make(), strings.builder_make()
	defer strings.builder_destroy(&oracle_dataset)
	defer strings.builder_destroy(&oracle_ledger)
	oracle_dataset_error, oracle_canon_error := reference.asserted_dataset_digest(reference_view, &oracle_dataset)
	testing.expect_value(t, oracle_dataset_error, reference.State_Digest_Error.None)
	testing.expect_value(t, oracle_canon_error, canon.Error_Code.None)
	testing.expect_value(t, reference.ledger_state_digest(reference_view, &oracle_ledger), reference.State_Digest_Error.None)
	native_status, native_status_error := snapshot_status(native_view)
	testing.expect_value(t, native_status_error, Error.None)
	dataset_hex, ledger_hex := hex_digest(native_status.Dataset_Digest), hex_digest(native_status.Ledger_Digest)
	testing.expect_value(t, string(dataset_hex[:]), strings.to_string(oracle_dataset))
	testing.expect_value(t, string(ledger_hex[:]), strings.to_string(oracle_ledger))

	reference_quads := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&reference_quads)
	native_quads := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&native_quads)
	testing.expect_value(t, reference.scan_asserted(reference_view, collect_quad, &reference_quads), reference.Error.None)
	_, native_scan_error := scan_authoritative(native_view, {Graph_Mode = .Any}, collect_quad, &native_quads)
	testing.expect_value(t, native_scan_error, Error.None)
	testing.expect(t, same_quad_set(native_quads.quads[:], reference_quads.quads[:]))
	expect_all_projection_equivalence(t, native_view, &native_view.projections.gspo, &native_view.projections.gosp, &native_view.projections.gpos, &native_view.projections.posg, {Graph_Mode = .Any})

	native_adapter: Sparql_Adapter
	testing.expect_value(t, init_sparql_persisted_snapshot(&native_adapter, native_view), Error.None)
	defer destroy_sparql_adapter(&native_adapter)
	native_sparql_view, native_view_error := as_sparql_view(&native_adapter)
	testing.expect_value(t, native_view_error, Error.None)
	reference_sparql_view := reference.sparql_view(reference_view)
	queries := [5]string{
		`SELECT ?person WHERE { ?person <urn:qualification:type> <urn:qualification:Person> }`,
		`SELECT ?node ?label WHERE { GRAPH <urn:qualification:g1> { ?node <urn:qualification:label> ?label } }`,
		`SELECT ?graph ?subject ?object WHERE { GRAPH ?graph { ?subject <urn:qualification:knows> ?object } }`,
		`SELECT ?node WHERE { GRAPH <urn:qualification:g1> { ?node <urn:qualification:label> "名称"@zh } }`,
		`SELECT ?subject ?predicate ?object WHERE { GRAPH <urn:qualification:g1> { ?subject ?predicate ?object } }`,
	}
	for query in queries do expect_sparql_result_equivalence(t, query, native_sparql_view, reference_sparql_view)
}

@(private) next_fixed_random :: proc(state: ^u64) -> u64 {
	value := state^
	value = value ~ (value << 13)
	value = value ~ (value >> 7)
	value = value ~ (value << 17)
	state^ = value
	return value
}

@(test)
test_checkpoint_commit_reopens_and_matches_s2_assert_retract_reassert :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "knowledge.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)
	triple := rdf.Triple{
		subject = rdf.iri("urn:native:subject"),
		predicate = rdf.iri("urn:native:predicate"),
		object = rdf.literal("value"),
	}

	oracle: reference.Store
	testing.expect_value(t, reference.init(&oracle), reference.Error.None)
	defer reference.destroy(&oracle)

	first, first_error := begin(&store)
	testing.expect_value(t, first_error, Error.None)
	membership, first_assert_error := assert(&first, false, {}, triple, []Evidence_Input{{source = "doc-a", locator = "chunk-a"}})
	testing.expect_value(t, first_assert_error, Error.None)
	duplicate_membership, duplicate_error := assert(&first, false, {}, triple, []Evidence_Input{{source = "doc-a", locator = "chunk-a"}})
	testing.expect_value(t, duplicate_error, Error.None)
	testing.expect_value(t, duplicate_membership, membership)
	first_generation, first_commit_error := commit(&first)
	testing.expect_value(t, first_commit_error, Error.None)
	testing.expect_value(t, first_generation, u64(1))
	testing.expect_value(t, store.generation, u64(1))
	testing.expect_value(t, len(store.state.terms), 3)
	testing.expect_value(t, len(store.state.triples), 1)
	testing.expect_value(t, len(store.state.memberships), 1)
	testing.expect_value(t, len(store.state.evidence), 1)

	oracle_first, oracle_first_error := reference.begin(&oracle)
	testing.expect_value(t, oracle_first_error, reference.Error.None)
	_, oracle_assert_error := reference.assert(&oracle_first, false, {}, triple, []reference.Evidence_Input{{source_revision = "doc-a", chunk = "chunk-a"}})
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_commit_error := reference.commit(&oracle_first)
	testing.expect_value(t, oracle_commit_error, reference.Error.None)
	oracle_dataset, oracle_ledger := reference_digest_pair(t, &oracle)
	testing.expect_value(t, hex_digest(store.dataset_digest), oracle_dataset)
	testing.expect_value(t, hex_digest(store.ledger_digest), oracle_ledger)

	// A new transaction containing only a duplicate remains a no-op and does
	// not create an unnecessary immutable Generation.
	no_op, no_op_error := begin(&store)
	testing.expect_value(t, no_op_error, Error.None)
	_, no_op_assert_error := assert(&no_op, false, {}, triple, []Evidence_Input{{source = "doc-a", locator = "chunk-a"}})
	testing.expect_value(t, no_op_assert_error, Error.None)
	no_op_generation, no_op_commit_error := commit(&no_op)
	testing.expect_value(t, no_op_commit_error, Error.None)
	testing.expect_value(t, no_op_generation, u64(1))

	retract_tx, retract_begin_error := begin(&store)
	testing.expect_value(t, retract_begin_error, Error.None)
	testing.expect_value(t, retract(&retract_tx, false, {}, triple), Error.None)
	retract_generation, retract_commit_error := commit(&retract_tx)
	testing.expect_value(t, retract_commit_error, Error.None)
	testing.expect_value(t, retract_generation, u64(2))
	oracle_retract, oracle_retract_error := reference.begin(&oracle)
	testing.expect_value(t, oracle_retract_error, reference.Error.None)
	testing.expect_value(t, reference.retract(&oracle_retract, false, {}, triple), reference.Error.None)
	_, oracle_retract_commit_error := reference.commit(&oracle_retract)
	testing.expect_value(t, oracle_retract_commit_error, reference.Error.None)

	reassert_tx, reassert_begin_error := begin(&store)
	testing.expect_value(t, reassert_begin_error, Error.None)
	new_membership, reassert_error := assert(&reassert_tx, false, {}, triple, []Evidence_Input{{source = "doc-b", locator = "chunk-b"}})
	testing.expect_value(t, reassert_error, Error.None)
	testing.expect(t, new_membership != membership)
	reassert_generation, reassert_commit_error := commit(&reassert_tx)
	testing.expect_value(t, reassert_commit_error, Error.None)
	testing.expect_value(t, reassert_generation, u64(3))
	oracle_reassert, oracle_reassert_error := reference.begin(&oracle)
	testing.expect_value(t, oracle_reassert_error, reference.Error.None)
	_, oracle_reassert_error = reference.assert(&oracle_reassert, false, {}, triple, []reference.Evidence_Input{{source_revision = "doc-b", chunk = "chunk-b"}})
	testing.expect_value(t, oracle_reassert_error, reference.Error.None)
	_, oracle_reassert_commit_error := reference.commit(&oracle_reassert)
	testing.expect_value(t, oracle_reassert_commit_error, reference.Error.None)
	oracle_dataset, oracle_ledger = reference_digest_pair(t, &oracle)
	testing.expect_value(t, hex_digest(store.dataset_digest), oracle_dataset)
	testing.expect_value(t, hex_digest(store.ledger_digest), oracle_ledger)
	testing.expect_value(t, len(store.state.memberships), 2)
	testing.expect_value(t, store.state.memberships[0].until, u64(2))
	testing.expect_value(t, store.state.memberships[1].from, u64(3))
	testing.expect_value(t, len(store.extents), 3)
	testing.expect_value(t, store.extents[0].Kind, store_format.Object_Kind.Semantic_Checkpoint)
	testing.expect_value(t, store.extents[1].Kind, store_format.Object_Kind.Semantic_Delta)
	testing.expect_value(t, store.extents[2].Kind, store_format.Object_Kind.Semantic_Delta)
	testing.expect_value(t, store.extents[1].Generation, u64(2))
	testing.expect_value(t, store.extents[2].Generation, u64(3))
	testing.expect(t, store.extents[1].First_Sequence > store.extents[0].Last_Sequence)
	testing.expect(t, store.extents[2].First_Sequence > store.extents[1].Last_Sequence)

	final_dataset, final_ledger := store.dataset_digest, store.ledger_digest
	close(&store)
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect_value(t, reopened.generation, u64(3))
	testing.expect_value(t, reopened.dataset_digest, final_dataset)
	testing.expect_value(t, reopened.ledger_digest, final_ledger)
	testing.expect_value(t, len(reopened.state.terms), 3)
	testing.expect_value(t, len(reopened.state.triples), 1)
	testing.expect_value(t, len(reopened.state.memberships), 2)
	testing.expect_value(t, len(reopened.state.evidence), 2)
	testing.expect_value(t, len(reopened.extents), 3)
	testing.expect_value(t, reopened.extents[1].Kind, store_format.Object_Kind.Semantic_Delta)
}

@(test)
test_named_graph_and_explicit_blank_scope_survive_checkpoint_reopen :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "blank-named.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	scope, scope_error := declare_import_scope(&tx, "source:example@revision-1")
	testing.expect_value(t, scope_error, Error.None)
	duplicate_scope, duplicate_scope_error := declare_import_scope(&tx, "source:example@revision-1")
	testing.expect_value(t, duplicate_scope_error, Error.None)
	testing.expect_value(t, duplicate_scope, scope)
	graph := rdf.iri("urn:native:named-graph")
	triple := rdf.Triple{
		subject = rdf.blank_node("node", scope),
		predicate = rdf.iri("urn:native:label"),
		object = rdf.language_literal("名称", "ZH"),
	}
	_, assert_error := assert(&tx, true, graph, triple, []Evidence_Input{{source = "doc-b", locator = "chunk-9"}})
	testing.expect_value(t, assert_error, Error.None)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, len(store.state.scopes), 1)
	testing.expect_value(t, store.state.terms[2].language, "zh")

	oracle: reference.Store
	testing.expect_value(t, reference.init(&oracle), reference.Error.None)
	defer reference.destroy(&oracle)
	oracle_tx, oracle_begin_error := reference.begin(&oracle)
	testing.expect_value(t, oracle_begin_error, reference.Error.None)
	oracle_triple := rdf.Triple{
		subject = rdf.blank_node("node", scope),
		predicate = rdf.iri("urn:native:label"),
		object = rdf.language_literal("名称", "zh"),
	}
	_, oracle_assert_error := reference.assert(&oracle_tx, true, graph, oracle_triple, []reference.Evidence_Input{{source_revision = "doc-b", chunk = "chunk-9"}})
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_commit_error := reference.commit(&oracle_tx)
	testing.expect_value(t, oracle_commit_error, reference.Error.None)
	oracle_dataset, oracle_ledger := reference_digest_pair(t, &oracle)
	testing.expect_value(t, hex_digest(store.dataset_digest), oracle_dataset)
	testing.expect_value(t, hex_digest(store.ledger_digest), oracle_ledger)

	close(&store)
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect_value(t, len(reopened.state.scopes), 1)
	testing.expect_value(t, reopened.state.scopes[0].key, "source:example@revision-1")
	testing.expect_value(t, len(reopened.state.terms), 4)
	testing.expect_value(t, reopened.state.terms[0].scope, scope)
	testing.expect_value(t, reopened.state.terms[2].language, "zh")
	testing.expect_value(t, reopened.state.memberships[0].graph, u64(4))
}

@(test)
test_writer_lock_excludes_another_store_handle_until_abort :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "writer-lock.odin-store")
	defer delete(root)
	first_store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&first_store)
	second_store, open_error := open(root)
	testing.expect_value(t, open_error, Error.None)
	defer close(&second_store)

	first, first_error := begin(&first_store)
	testing.expect_value(t, first_error, Error.None)
	_, second_error := begin(&second_store)
	testing.expect_value(t, second_error, Error.Writer_Busy)
	abort(&first)

	second, second_begin_error := begin(&second_store)
	testing.expect_value(t, second_begin_error, Error.None)
	abort(&second)
}

@(test)
test_snapshot_is_stable_across_later_generation_and_pins_close :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "snapshot.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	triple := rdf.Triple{
		subject = rdf.iri("urn:native:snapshot:subject"),
		predicate = rdf.iri("urn:native:snapshot:predicate"),
		object = rdf.literal("value"),
	}
	first, first_error := begin(&store)
	testing.expect_value(t, first_error, Error.None)
	_, first_assert_error := assert(&first, false, {}, triple)
	testing.expect_value(t, first_assert_error, Error.None)
	_, first_commit_error := commit(&first)
	testing.expect_value(t, first_commit_error, Error.None)

	view, view_error := snapshot(&store)
	testing.expect_value(t, view_error, Error.None)
	view_status, view_status_error := snapshot_status(&view)
	testing.expect_value(t, view_status_error, Error.None)
	testing.expect_value(t, view_status.Generation, u64(1))
	testing.expect_value(t, try_close(&store), Error.Readers_Pinned)

	retract_tx, retract_begin_error := begin(&store)
	testing.expect_value(t, retract_begin_error, Error.None)
	testing.expect_value(t, retract(&retract_tx, false, {}, triple), Error.None)
	_, retract_commit_error := commit(&retract_tx)
	testing.expect_value(t, retract_commit_error, Error.None)
	testing.expect_value(t, store.generation, u64(2))
	testing.expect_value(t, store.state.memberships[0].until, u64(2))
	testing.expect_value(t, view.generation, u64(1))
	testing.expect_value(t, view.state.memberships[0].until, u64(0))
	testing.expect_value(t, view.dataset_digest, view_status.Dataset_Digest)
	testing.expect_value(t, len(view.extents), 1)

	destroy_snapshot(&view)
	testing.expect_value(t, try_close(&store), Error.None)
}

@(test)
test_reopen_ignores_unpublished_staging_and_unreferenced_extent :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "recovery.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	triple := rdf.Triple{
		subject = rdf.iri("urn:native:recovery:subject"),
		predicate = rdf.iri("urn:native:recovery:predicate"),
		object = rdf.literal("value"),
	}
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, assert_error := assert(&tx, false, {}, triple)
	testing.expect_value(t, assert_error, Error.None)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	baseline_dataset, baseline_ledger := store.dataset_digest, store.ledger_digest
	close(&store)

	staging := test_path(root, "staging")
	defer delete(staging)
	abandoned := test_path(staging, "abandoned-write")
	defer delete(abandoned)
	testing.expect(t, os.make_directory(abandoned) == nil)
	partial := test_path(abandoned, "partial")
	defer delete(partial)
	testing.expect(t, os.write_entire_file(partial, "not published") == nil)
	extents := test_path(root, "extents")
	defer delete(extents)
	tail := test_path(extents, "unreferenced-tail.ode")
	defer delete(tail)
	testing.expect(t, os.write_entire_file(tail, "not an extent") == nil)

	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect_value(t, reopened.generation, u64(1))
	testing.expect_value(t, reopened.dataset_digest, baseline_dataset)
	testing.expect_value(t, reopened.ledger_digest, baseline_ledger)
	ignored, ignored_error := unpublished_status(&reopened)
	testing.expect_value(t, ignored_error, Error.None)
	testing.expect_value(t, ignored.Staging_Entries, 1)
	testing.expect_value(t, ignored.Unreferenced_Extent_Candidates, 1)
}

@(test)
test_manifest_backed_projections_survive_fresh_open_and_reject_corruption :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "persisted-projections.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	transaction, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	default_triple := rdf.Triple{subject = rdf.iri("urn:projection:default"), predicate = rdf.iri("urn:projection:p"), object = rdf.literal("alpha")}
	named_triple := rdf.Triple{subject = rdf.iri("urn:projection:named"), predicate = rdf.iri("urn:projection:p"), object = rdf.literal("beta")}
	graph := rdf.iri("urn:projection:graph")
	_, default_error := assert(&transaction, false, {}, default_triple)
	testing.expect_value(t, default_error, Error.None)
	_, named_error := assert(&transaction, true, graph, named_triple)
	testing.expect_value(t, named_error, Error.None)
	_, commit_error := commit(&transaction)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect(t, store.has_projections)
	close(&store)

	// This is a fresh open: scan structures come from manifest-addressed bytes,
	// not from the just-committed in-memory rebuild.
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	testing.expect(t, reopened.has_projections)
	view, snapshot_error := snapshot(&reopened)
	testing.expect_value(t, snapshot_error, Error.None)
	testing.expect(t, view.has_projections)
	testing.expect(t, projection_set_belongs_to(&view, &view.projections))
	persisted_adapter: Sparql_Adapter
	testing.expect_value(t, init_sparql_persisted_snapshot(&persisted_adapter, &view), Error.None)
	_, persisted_view_error := as_sparql_view(&persisted_adapter)
	testing.expect_value(t, persisted_view_error, Error.None)
	destroy_sparql_adapter(&persisted_adapter)
	all_pattern := Scan_Pattern{Graph_Mode = .Any}
	expect_all_projection_equivalence(t, &view, &view.projections.gspo, &view.projections.gosp, &view.projections.gpos, &view.projections.posg, all_pattern)
	destroy_snapshot(&view)

	manifest_name := manifest_filename(reopened.manifest_id)
	manifest_relative := test_path("manifests", string(manifest_name[:]))
	manifest_path := test_path(root, manifest_relative)
	delete(manifest_relative)
	manifest_bytes, manifest_read_error := os.read_entire_file(manifest_path, context.allocator)
	delete(manifest_path)
	testing.expect(t, manifest_read_error == nil)
	defer delete(manifest_bytes)
	manifest_index, index_error := store_format.parse_manifest_index(manifest_bytes)
	testing.expect_value(t, index_error, store_format.Error.None)
	testing.expect_value(t, len(manifest_index.Projections), 4)
	projection_id := manifest_index.Projections[0].Extent.ID
	store_format.destroy_manifest_index(&manifest_index)
	close(&reopened)

	// A referenced projection has the same immutable integrity requirements as
	// a semantic extent; corrupting it must make the entire Head closure fail.
	projection_name := extent_filename(projection_id)
	projection_relative := test_path("extents", string(projection_name[:]))
	projection_path := test_path(root, projection_relative)
	delete(projection_relative)
	projection_bytes, projection_read_error := os.read_entire_file(projection_path, context.allocator)
	testing.expect(t, projection_read_error == nil)
	projection_bytes[store_format.OBJECT_HEADER_BYTES] = projection_bytes[store_format.OBJECT_HEADER_BYTES] ~ 1
	testing.expect(t, os.write_entire_file(projection_path, projection_bytes) == nil)
	delete(projection_bytes)
	delete(projection_path)
	_, corrupt_open_error := open(root)
	testing.expect_value(t, corrupt_open_error, Error.Corruption)
}

@(test)
test_projection_free_legacy_manifest_opens_and_rebuilds_on_demand :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "legacy-projection-free.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	transaction, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	triple := rdf.Triple{subject = rdf.iri("urn:legacy:subject"), predicate = rdf.iri("urn:legacy:predicate"), object = rdf.literal("value")}
	_, assert_error := assert(&transaction, false, {}, triple)
	testing.expect_value(t, assert_error, Error.None)
	_, commit_error := commit(&transaction)
	testing.expect_value(t, commit_error, Error.None)

	// Write an otherwise identical S4-style manifest that references only the
	// semantic extent closure. It models a pre-projection container; the four
	// newer files remain unreachable and must not affect its semantic open.
	current_name := manifest_filename(store.manifest_id)
	current_relative := test_path("manifests", string(current_name[:]))
	current_path := test_path(root, current_relative)
	delete(current_relative)
	current_manifest, current_read_error := os.read_entire_file(current_path, context.allocator)
	delete(current_path)
	testing.expect(t, current_read_error == nil)
	defer delete(current_manifest)
	current_index, current_index_error := store_format.parse_manifest_index(current_manifest)
	testing.expect_value(t, current_index_error, store_format.Error.None)
	legacy_payload := make([dynamic]byte)
	legacy_root := make_manifest_root_body(store.generation, current_index.Info.Parent_ID, current_index.Info.Parent_Digest, current_index.Info.Base_ID, current_index.Info.Base_Generation, semantic_high_waters(&store.state), store.dataset_digest, store.ledger_digest)
	testing.expect_value(t, append_record(&legacy_payload, 0x40, legacy_root[:]), Error.None)
	for descriptor in store.extents {
		body := make_extent_ref_body(descriptor)
		testing.expect_value(t, append_record(&legacy_payload, 0x41, body[:]), Error.None)
	}
	store_format.destroy_manifest_index(&current_index)
	legacy_id := new_id()
	legacy_manifest := make_object("ODINMAN1", .Manifest, legacy_id, store.generation, 0, 0, u32(1 + len(store.extents)), legacy_payload[:])
	delete(legacy_payload)
	defer delete(legacy_manifest)
	legacy_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, legacy_manifest[:], legacy_digest[:])
	legacy_head := make_head(store.container_id, legacy_id, store.head_epoch + 1, store.generation, legacy_digest, store.dataset_digest, store.ledger_digest)
	defer delete(legacy_head)
	legacy_name := manifest_filename(legacy_id)
	legacy_relative := test_path("manifests", string(legacy_name[:]))
	legacy_path := test_path(root, legacy_relative)
	delete(legacy_relative)
	testing.expect(t, os.write_entire_file(legacy_path, legacy_manifest[:]) == nil)
	delete(legacy_path)
	target_head := store.active_head_a ? "HEAD.B" : "HEAD.A"
	target_path := test_path(root, target_head)
	testing.expect(t, os.write_entire_file(target_path, legacy_head[:]) == nil)
	delete(target_path)
	close(&store)

	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	testing.expect(t, !reopened.has_projections)
	view, snapshot_error := snapshot(&reopened)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	testing.expect(t, !view.has_projections)
	rebuilt, rebuild_error := rebuild_projection_set(&view)
	testing.expect_value(t, rebuild_error, Error.None)
	defer destroy_projection_set(&rebuilt)
	testing.expect(t, projection_set_belongs_to(&view, &rebuilt))
	expect_all_projection_equivalence(t, &view, &rebuilt.gspo, &rebuilt.gosp, &rebuilt.gpos, &rebuilt.posg, Scan_Pattern{Graph_Mode = .Any})
}

@(test)
test_snapshot_authoritative_scan_and_rebuildable_gspo_are_equivalent :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "query.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)

	alice, bert, cy, type := rdf.iri("urn:query:alice"), rdf.iri("urn:query:bert"), rdf.iri("urn:query:cy"), rdf.iri("urn:query:Type")
	knows, name, kind := rdf.iri("urn:query:knows"), rdf.iri("urn:query:name"), rdf.iri("urn:query:kind")
	people, catalog := rdf.iri("urn:query:people"), rdf.iri("urn:query:catalog")
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	scope, scope_error := declare_import_scope(&tx, "urn:query:source@1")
	testing.expect_value(t, scope_error, Error.None)
	entries := [5]struct { named: bool, graph: rdf.Term, triple: rdf.Triple }{
		{triple = {subject = alice, predicate = name, object = rdf.literal("Alice")}},
		{triple = {subject = alice, predicate = knows, object = bert}},
		{named = true, graph = people, triple = {subject = alice, predicate = knows, object = cy}},
		{named = true, graph = catalog, triple = {subject = bert, predicate = kind, object = type}},
		{triple = {subject = rdf.blank_node("source-node", scope), predicate = name, object = rdf.literal("Scoped")}},
	}
	for entry in entries {
		_, assert_error := assert(&tx, entry.named, entry.graph, entry.triple)
		testing.expect_value(t, assert_error, Error.None)
	}
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)

	view, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	projection, projection_error := rebuild_gspo(&view)
	testing.expect_value(t, projection_error, Error.None)
	defer destroy_gspo(&projection)
	testing.expect_value(t, len(projection.entries), 5)
	projection_again, second_projection_error := rebuild_gspo(&view)
	testing.expect_value(t, second_projection_error, Error.None)
	defer destroy_gspo(&projection_again)
	testing.expect_value(t, len(projection_again.entries), len(projection.entries))
	for entry, index in projection.entries do testing.expect_value(t, projection_again.entries[index], entry)
	incoming_projection, incoming_projection_error := rebuild_gosp(&view)
	testing.expect_value(t, incoming_projection_error, Error.None)
	defer destroy_gosp(&incoming_projection)
	testing.expect_value(t, len(incoming_projection.entries), 5)

	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Default, Has_Subject = true, Subject = alice}, 2, 2)
	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Named, Graph = people, Has_Subject = true, Subject = alice, Has_Predicate = true, Predicate = knows}, 1, 1)
	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Any_Named}, 2, 2)
	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Any}, 5, 5)
	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Default, Has_Subject = true, Subject = rdf.blank_node("source-node", scope)}, 1, 1)
	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Default, Has_Subject = true, Subject = rdf.iri("urn:query:missing")}, 0, 0)
	expect_gosp_equivalence(t, &view, &incoming_projection, {Graph_Mode = .Default, Has_Object = true, Object = bert}, 1, 1)
	expect_gosp_equivalence(t, &view, &incoming_projection, {Graph_Mode = .Named, Graph = people, Has_Object = true, Object = cy}, 1, 1)
	expect_gosp_equivalence(t, &view, &incoming_projection, {Graph_Mode = .Named, Graph = catalog, Has_Object = true, Object = type}, 1, 1)
	expect_gosp_equivalence(t, &view, &incoming_projection, {Graph_Mode = .Any_Named, Has_Object = true, Object = cy}, 1, 2)
	expect_gosp_equivalence(t, &view, &incoming_projection, {Graph_Mode = .Any, Has_Object = true, Object = cy}, 1, 5)
	// Exercise all bound/unbound term combinations in every graph scope. The
	// output order may differ, but set identity must always agree.
	graph_modes := [4]Scan_Graph_Mode{.Default, .Named, .Any_Named, .Any}
	for graph_mode in graph_modes {
		for mask in 0..<8 {
			pattern := Scan_Pattern{Graph_Mode = graph_mode}
			if graph_mode == .Named do pattern.Graph = people
			if mask & 1 != 0 { pattern.Has_Subject = true; pattern.Subject = alice }
			if mask & 2 != 0 { pattern.Has_Predicate = true; pattern.Predicate = knows }
			if mask & 4 != 0 { pattern.Has_Object = true; pattern.Object = cy }
			expect_scan_equivalence(t, &view, &projection, pattern)
			gosp_authoritative := Quad_Collector{quads = make([dynamic]rdf.Quad)}
			gosp_indexed := Quad_Collector{quads = make([dynamic]rdf.Quad)}
			_, gosp_authoritative_error := scan_authoritative(&view, pattern, collect_quad, &gosp_authoritative)
			_, gosp_indexed_error := scan_gosp(&view, &incoming_projection, pattern, collect_quad, &gosp_indexed)
			testing.expect_value(t, gosp_authoritative_error, Error.None)
			testing.expect_value(t, gosp_indexed_error, Error.None)
			testing.expect(t, same_quad_set(gosp_authoritative.quads[:], gosp_indexed.quads[:]))
			destroy_quad_collector(&gosp_authoritative)
			destroy_quad_collector(&gosp_indexed)
		}
	}

	cancelled := Quad_Collector{quads = make([dynamic]rdf.Quad), stop_after = 1}
	defer destroy_quad_collector(&cancelled)
	cancelled_stats, cancelled_error := scan_gspo(&view, &projection, {Graph_Mode = .Default, Has_Subject = true, Subject = alice}, collect_quad, &cancelled)
	testing.expect_value(t, cancelled_error, Error.None)
	testing.expect_value(t, cancelled_stats.Candidates, u64(1))
	testing.expect_value(t, cancelled_stats.Emitted, u64(1))
	testing.expect(t, cancelled_stats.Stopped)
	_, invalid_pattern_error := scan_authoritative(&view, {Has_Subject = true, Subject = rdf.literal("not-a-subject")}, collect_quad, &cancelled)
	testing.expect_value(t, invalid_pattern_error, Error.Invalid_Pattern)

	// A later commit cannot change the old snapshot or its projection, and the
	// old projection cannot be used with a different snapshot generation.
	retract_tx, retract_begin_error := begin(&store)
	testing.expect_value(t, retract_begin_error, Error.None)
	testing.expect_value(t, retract(&retract_tx, false, {}, entries[0].triple), Error.None)
	_, retract_commit_error := commit(&retract_tx)
	testing.expect_value(t, retract_commit_error, Error.None)
	expect_equivalent_scans(t, &view, &projection, {Graph_Mode = .Any}, 5, 5)
	new_view, new_snapshot_error := snapshot(&store)
	testing.expect_value(t, new_snapshot_error, Error.None)
	defer destroy_snapshot(&new_view)
	new_collector := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&new_collector)
	_, stale_projection_error := scan_gspo(&new_view, &projection, {Graph_Mode = .Any}, collect_quad, &new_collector)
	testing.expect_value(t, stale_projection_error, Error.Invalid_Projection)
	_, stale_incoming_error := scan_gosp(&new_view, &incoming_projection, {Graph_Mode = .Any}, collect_quad, &new_collector)
	testing.expect_value(t, stale_incoming_error, Error.Invalid_Projection)
	new_stats, new_scan_error := scan_authoritative(&new_view, {Graph_Mode = .Any}, collect_quad, &new_collector)
	testing.expect_value(t, new_scan_error, Error.None)
	testing.expect_value(t, new_stats.Emitted, u64(4))

	reassert_tx, reassert_begin_error := begin(&store)
	testing.expect_value(t, reassert_begin_error, Error.None)
	_, reassert_error := assert(&reassert_tx, false, {}, entries[0].triple)
	testing.expect_value(t, reassert_error, Error.None)
	_, reassert_commit_error := commit(&reassert_tx)
	testing.expect_value(t, reassert_commit_error, Error.None)
	latest_view, latest_snapshot_error := snapshot(&store)
	testing.expect_value(t, latest_snapshot_error, Error.None)
	defer destroy_snapshot(&latest_view)
	latest_projection, latest_projection_error := rebuild_gspo(&latest_view)
	testing.expect_value(t, latest_projection_error, Error.None)
	defer destroy_gspo(&latest_projection)
	expect_equivalent_scans(t, &latest_view, &latest_projection, {Graph_Mode = .Default, Has_Subject = true, Subject = alice}, 2, 2)
	testing.expect_value(t, latest_view.generation, u64(3))
}

@(test)
test_gpos_is_the_narrow_graph_local_predicate_object_path :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "gpos.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)
	canonical := rdf.iri("urn:query:canonical")
	type, label, relation, person, other := rdf.iri("urn:query:type"), rdf.iri("urn:query:label"), rdf.iri("urn:query:relation"), rdf.iri("urn:query:Person"), rdf.iri("urn:query:Other")
	subjects := [6]rdf.Term{rdf.iri("urn:query:a"), rdf.iri("urn:query:b"), rdf.iri("urn:query:c"), rdf.iri("urn:query:d"), rdf.iri("urn:query:e"), rdf.iri("urn:query:f")}
	triples := [6]rdf.Triple{
		{subject = subjects[0], predicate = type, object = person},
		{subject = subjects[1], predicate = label, object = person},
		{subject = subjects[2], predicate = relation, object = person},
		{subject = subjects[3], predicate = label, object = other},
		{subject = subjects[4], predicate = relation, object = other},
		{subject = subjects[5], predicate = label, object = other},
	}
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	for triple in triples {
		_, assert_error := assert(&tx, true, canonical, triple)
		testing.expect_value(t, assert_error, Error.None)
	}
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	view, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	by_subject, subject_projection_error := rebuild_gspo(&view)
	testing.expect_value(t, subject_projection_error, Error.None)
	defer destroy_gspo(&by_subject)
	by_object, object_projection_error := rebuild_gosp(&view)
	testing.expect_value(t, object_projection_error, Error.None)
	defer destroy_gosp(&by_object)
	by_predicate, predicate_projection_error := rebuild_gpos(&view)
	testing.expect_value(t, predicate_projection_error, Error.None)
	defer destroy_gpos(&by_predicate)
	by_label, label_projection_error := rebuild_posg(&view)
	testing.expect_value(t, label_projection_error, Error.None)
	defer destroy_posg(&by_label)
	set, set_error := rebuild_projection_set(&view)
	testing.expect_value(t, set_error, Error.None)
	defer destroy_projection_set(&set)
	testing.expect(t, projection_set_belongs_to(&view, &set))

	q1 := Scan_Pattern{Graph_Mode = .Named, Graph = canonical, Has_Predicate = true, Predicate = type, Has_Object = true, Object = person}
	expect_equivalent_scans(t, &view, &by_subject, q1, 1, 6)
	expect_gosp_equivalence(t, &view, &by_object, q1, 1, 3)
	expect_gpos_equivalence(t, &view, &by_predicate, q1, 1, 1)
	expect_gpos_equivalence(t, &view, &by_predicate, {Graph_Mode = .Named, Graph = canonical, Has_Predicate = true, Predicate = label}, 3, 3)
	expect_gpos_equivalence(t, &view, &by_predicate, {Graph_Mode = .Named, Graph = canonical, Has_Object = true, Object = person}, 3, 6)
	expect_gpos_equivalence(t, &view, &by_predicate, {Graph_Mode = .Any, Has_Predicate = true, Predicate = type, Has_Object = true, Object = person}, 1, 6)
	expect_gpos_equivalence(t, &view, &by_predicate, {Graph_Mode = .Named, Graph = canonical, Has_Predicate = true, Predicate = rdf.iri("urn:query:missing")}, 0, 0)
	q5 := Scan_Pattern{Graph_Mode = .Any, Has_Predicate = true, Predicate = label, Has_Object = true, Object = person}
	expect_gpos_equivalence(t, &view, &by_predicate, q5, 1, 6)
	expect_posg_equivalence(t, &view, &by_label, q5, 1, 1)
	expect_posg_equivalence(t, &view, &by_label, {Graph_Mode = .Named, Graph = canonical, Has_Predicate = true, Predicate = label, Has_Object = true, Object = other}, 2, 2)
}

@(test)
test_sparql_custom_view_adapter_executes_against_snapshot_projections :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "sparql.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)
	alice, bert, cy := rdf.iri("urn:adapter:alice"), rdf.iri("urn:adapter:bert"), rdf.iri("urn:adapter:cy")
	knows, label := rdf.iri("urn:adapter:knows"), rdf.iri("urn:adapter:label")
	people, canonical, candidate := rdf.iri("urn:adapter:people"), rdf.iri("urn:adapter:canonical"), rdf.iri("urn:adapter:candidate")
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	entries := [4]struct { graph: rdf.Term, triple: rdf.Triple }{
		{{}, {subject = alice, predicate = knows, object = bert}},
		{people, {subject = alice, predicate = knows, object = cy}},
		{canonical, {subject = alice, predicate = label, object = rdf.literal("Alice")}},
		{candidate, {subject = cy, predicate = label, object = rdf.literal("Alice")}},
	}
	for entry, index in entries {
		_, assert_error := assert(&tx, index != 0, entry.graph, entry.triple)
		testing.expect_value(t, assert_error, Error.None)
	}
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	view, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&view)
	by_subject, subject_projection_error := rebuild_gspo(&view)
	testing.expect_value(t, subject_projection_error, Error.None)
	defer destroy_gspo(&by_subject)
	by_object, object_projection_error := rebuild_gosp(&view)
	testing.expect_value(t, object_projection_error, Error.None)
	defer destroy_gosp(&by_object)
	by_predicate, predicate_projection_error := rebuild_gpos(&view)
	testing.expect_value(t, predicate_projection_error, Error.None)
	defer destroy_gpos(&by_predicate)
	by_label, label_projection_error := rebuild_posg(&view)
	testing.expect_value(t, label_projection_error, Error.None)
	defer destroy_posg(&by_label)
	set, set_error := rebuild_projection_set(&view)
	testing.expect_value(t, set_error, Error.None)
	defer destroy_projection_set(&set)
	testing.expect(t, projection_set_belongs_to(&view, &set))

	adapter: Sparql_Adapter
	testing.expect_value(t, init_sparql_gspo(&adapter, &view, &by_subject), Error.None)
	defer destroy_sparql_adapter(&adapter)
	sparql_view, sparql_view_error := as_sparql_view(&adapter)
	testing.expect_value(t, sparql_view_error, Error.None)
	query, parse_error := sparql.Parse(`SELECT ?friend WHERE { GRAPH <urn:adapter:people> { <urn:adapter:alice> <urn:adapter:knows> ?friend } }`)
	defer sparql.Destroy(&query)
	testing.expect_value(t, sparql.Parse_Error_Code(parse_error), sparql.Error_Code.None)
	result, execute_error := sparql_engine.execute(&query, sparql_view, {Max_Solutions = 8, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&result)
	testing.expect_value(t, execute_error, sparql_engine.Error_Code.None)
	testing.expect_value(t, sparql_engine.Row_Count(&result), 1)
	friend, bound, friend_ok := sparql_engine.Cell(&result, 0, 0)
	testing.expect_value(t, friend_ok, true)
	testing.expect_value(t, bound, true)
	testing.expect_value(t, friend.value, "urn:adapter:cy")

	label_adapter: Sparql_Adapter
	testing.expect_value(t, init_sparql_posg(&label_adapter, &view, &by_label), Error.None)
	defer destroy_sparql_adapter(&label_adapter)
	label_view, label_view_error := as_sparql_view(&label_adapter)
	testing.expect_value(t, label_view_error, Error.None)
	label_query, label_parse_error := sparql.Parse(`SELECT ?resource WHERE { GRAPH ?graph { ?resource <urn:adapter:label> "Alice" } }`)
	defer sparql.Destroy(&label_query)
	testing.expect_value(t, sparql.Parse_Error_Code(label_parse_error), sparql.Error_Code.None)
	label_result, label_execute_error := sparql_engine.execute(&label_query, label_view, {Max_Solutions = 8, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&label_result)
	testing.expect_value(t, label_execute_error, sparql_engine.Error_Code.None)
	testing.expect_value(t, sparql_engine.Row_Count(&label_result), 2)

	auto_adapter: Sparql_Adapter
	testing.expect_value(t, init_sparql_auto_set(&auto_adapter, &view, &set), Error.None)
	defer destroy_sparql_adapter(&auto_adapter)
	auto_view, auto_view_error := as_sparql_view(&auto_adapter)
	testing.expect_value(t, auto_view_error, Error.None)
	auto_people_result, auto_people_error := sparql_engine.execute(&query, auto_view, {Max_Solutions = 8, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&auto_people_result)
	testing.expect_value(t, auto_people_error, sparql_engine.Error_Code.None)
	testing.expect_value(t, sparql_engine.Row_Count(&auto_people_result), 1)
	auto_label_result, auto_label_error := sparql_engine.execute(&label_query, auto_view, {Max_Solutions = 8, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&auto_label_result)
	testing.expect_value(t, auto_label_error, sparql_engine.Error_Code.None)
	testing.expect_value(t, sparql_engine.Row_Count(&auto_label_result), 2)
	direct_label_scan := Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer destroy_quad_collector(&direct_label_scan)
	direct_label_error := sparql_dataset.scan(auto_view, {Graph_Mode = .Any_Named, Has_Predicate = true, Predicate = label, Has_Object = true, Object = rdf.literal("Alice")}, collect_quad, &direct_label_scan)
	testing.expect_value(t, direct_label_error, sparql_dataset.Error_Code.None)
	testing.expect_value(t, len(direct_label_scan.quads), 2)
	resolved_label, resolved_label_ok := native_pattern(sparql_dataset.Quad_Pattern{Graph_Mode = .Any_Named, Has_Predicate = true, Predicate = label, Has_Object = true, Object = rdf.literal("Alice")})
	testing.expect_value(t, resolved_label_ok, true)
	testing.expect_value(t, choose_auto_path(resolved_label), Sparql_Adapter_Path.POSG)
}

@(test)
test_all_rebuildable_projections_follow_deterministic_membership_history :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "projection-history.odin-store")
	defer delete(root)
	store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	defer close(&store)
	subjects := [3]rdf.Term{rdf.iri("urn:history:s0"), rdf.iri("urn:history:s1"), rdf.iri("urn:history:s2")}
	predicates := [2]rdf.Term{rdf.iri("urn:history:p0"), rdf.iri("urn:history:p1")}
	objects := [3]rdf.Term{rdf.iri("urn:history:o0"), rdf.iri("urn:history:o1"), rdf.iri("urn:history:o2")}
	graphs := [2]rdf.Term{rdf.iri("urn:history:g0"), rdf.iri("urn:history:g1")}
	random_state := u64(0x4f44494e53544f52)
	for step in 0..<24 {
		tx, begin_error := begin(&store)
		testing.expect_value(t, begin_error, Error.None)
		for _ in 0..<3 {
			value := next_fixed_random(&random_state)
			triple := rdf.Triple{
				subject = subjects[int(value % u64(len(subjects)))],
				predicate = predicates[int((value >> 8) % u64(len(predicates)))],
				object = objects[int((value >> 16) % u64(len(objects)))],
			}
			named := (value >> 24) % 3 != 0
			graph := rdf.Term{}
			if named do graph = graphs[int((value >> 32) % u64(len(graphs)))]
			if (value >> 40) & 1 == 0 {
				_, assert_error := assert(&tx, named, graph, triple)
				testing.expect_value(t, assert_error, Error.None)
			} else {
				testing.expect_value(t, retract(&tx, named, graph, triple), Error.None)
			}
		}
		_, commit_error := commit(&tx)
		testing.expect_value(t, commit_error, Error.None)

		view, snapshot_error := snapshot(&store)
		testing.expect_value(t, snapshot_error, Error.None)
		gspo, gspo_error := rebuild_gspo(&view)
		testing.expect_value(t, gspo_error, Error.None)
		gosp, gosp_error := rebuild_gosp(&view)
		testing.expect_value(t, gosp_error, Error.None)
		gpos, gpos_error := rebuild_gpos(&view)
		testing.expect_value(t, gpos_error, Error.None)
		posg, posg_error := rebuild_posg(&view)
		testing.expect_value(t, posg_error, Error.None)
		for graph_case in 0..<5 {
			for mask in 0..<8 {
				pattern: Scan_Pattern
				switch graph_case {
				case 0: pattern.Graph_Mode = .Default
				case 1: pattern.Graph_Mode = .Named; pattern.Graph = graphs[0]
				case 2: pattern.Graph_Mode = .Named; pattern.Graph = graphs[1]
				case 3: pattern.Graph_Mode = .Any_Named
				case 4: pattern.Graph_Mode = .Any
				}
				if mask & 1 != 0 { pattern.Has_Subject = true; pattern.Subject = subjects[step % len(subjects)] }
				if mask & 2 != 0 { pattern.Has_Predicate = true; pattern.Predicate = predicates[step % len(predicates)] }
				if mask & 4 != 0 { pattern.Has_Object = true; pattern.Object = objects[step % len(objects)] }
				expect_all_projection_equivalence(t, &view, &gspo, &gosp, &gpos, &posg, pattern)
			}
		}
		expect_all_projection_equivalence(t, &view, &gspo, &gosp, &gpos, &posg, {Graph_Mode = .Any, Has_Subject = true, Subject = rdf.iri("urn:history:missing")})
		destroy_posg(&posg)
		destroy_gpos(&gpos)
		destroy_gosp(&gosp)
		destroy_gspo(&gspo)
		destroy_snapshot(&view)
	}
}

@(test)
test_s2_and_sparql_agree_through_default_named_blank_and_reassert_history :: proc(t: ^testing.T) {
	workspace := make_test_workspace(t)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root := test_path(workspace, "s2-sparql-history.odin-store")
	defer delete(root)
	native_store, create_error := create(root)
	testing.expect_value(t, create_error, Error.None)
	oracle: reference.Store
	testing.expect_value(t, reference.init(&oracle), reference.Error.None)
	defer reference.destroy(&oracle)

	alice := rdf.iri("urn:qualification:alice")
	bob := rdf.iri("urn:qualification:bob")
	clara := rdf.iri("urn:qualification:clara")
	graph := rdf.iri("urn:qualification:g1")
	type := rdf.iri("urn:qualification:type")
	person := rdf.iri("urn:qualification:Person")
	label := rdf.iri("urn:qualification:label")
	knows := rdf.iri("urn:qualification:knows")
	default_type := rdf.Triple{subject = alice, predicate = type, object = person}
	blank_label := rdf.Triple{predicate = label, object = rdf.language_literal("名称", "ZH")}
	knows_bob := rdf.Triple{subject = alice, predicate = knows, object = bob}
	knows_clara := rdf.Triple{subject = alice, predicate = knows, object = clara}

	// Generation 1: one default fact, one scope-bound named fact, and one edge.
	native_tx, native_begin_error := begin(&native_store)
	testing.expect_value(t, native_begin_error, Error.None)
	scope, scope_error := declare_import_scope(&native_tx, "qualification-source@v1")
	testing.expect_value(t, scope_error, Error.None)
	blank_label.subject = rdf.blank_node("concept", scope)
	_, native_assert_error := assert(&native_tx, false, {}, default_type)
	testing.expect_value(t, native_assert_error, Error.None)
	_, native_assert_error = assert(&native_tx, true, graph, blank_label, []Evidence_Input{{source = "qualification-v1", locator = "chunk-1"}})
	testing.expect_value(t, native_assert_error, Error.None)
	_, native_assert_error = assert(&native_tx, true, graph, knows_bob)
	testing.expect_value(t, native_assert_error, Error.None)
	_, native_duplicate_error := assert(&native_tx, false, {}, default_type)
	testing.expect_value(t, native_duplicate_error, Error.None)
	_, native_commit_error := commit(&native_tx)
	testing.expect_value(t, native_commit_error, Error.None)

	oracle_tx, oracle_begin_error := reference.begin(&oracle)
	testing.expect_value(t, oracle_begin_error, reference.Error.None)
	_, oracle_assert_error := reference.assert(&oracle_tx, false, {}, default_type)
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_assert_error = reference.assert(&oracle_tx, true, graph, blank_label, []reference.Evidence_Input{{source_revision = "qualification-v1", chunk = "chunk-1"}})
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_assert_error = reference.assert(&oracle_tx, true, graph, knows_bob)
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_duplicate_error := reference.assert(&oracle_tx, false, {}, default_type)
	testing.expect_value(t, oracle_duplicate_error, reference.Error.None)
	_, oracle_commit_error := reference.commit(&oracle_tx)
	testing.expect_value(t, oracle_commit_error, reference.Error.None)
	native_snapshot, native_snapshot_error := snapshot(&native_store)
	testing.expect_value(t, native_snapshot_error, Error.None)
	oracle_snapshot, oracle_snapshot_error := reference.snapshot(&oracle)
	testing.expect_value(t, oracle_snapshot_error, reference.Error.None)
	expect_generation_s2_sparql_equivalence(t, &native_snapshot, &oracle_snapshot)
	destroy_snapshot(&native_snapshot)
	reference.destroy_snapshot(&oracle_snapshot)

	// Generation 2 closes the old edge, adds a new edge, and retains a no-op.
	native_tx, native_begin_error = begin(&native_store)
	testing.expect_value(t, native_begin_error, Error.None)
	testing.expect_value(t, retract(&native_tx, true, graph, knows_bob), Error.None)
	_, native_assert_error = assert(&native_tx, true, graph, knows_clara)
	testing.expect_value(t, native_assert_error, Error.None)
	_, native_duplicate_error = assert(&native_tx, true, graph, blank_label)
	testing.expect_value(t, native_duplicate_error, Error.None)
	_, native_commit_error = commit(&native_tx)
	testing.expect_value(t, native_commit_error, Error.None)

	oracle_tx, oracle_begin_error = reference.begin(&oracle)
	testing.expect_value(t, oracle_begin_error, reference.Error.None)
	testing.expect_value(t, reference.retract(&oracle_tx, true, graph, knows_bob), reference.Error.None)
	_, oracle_assert_error = reference.assert(&oracle_tx, true, graph, knows_clara)
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_duplicate_error = reference.assert(&oracle_tx, true, graph, blank_label)
	testing.expect_value(t, oracle_duplicate_error, reference.Error.None)
	_, oracle_commit_error = reference.commit(&oracle_tx)
	testing.expect_value(t, oracle_commit_error, reference.Error.None)
	native_snapshot, native_snapshot_error = snapshot(&native_store)
	testing.expect_value(t, native_snapshot_error, Error.None)
	oracle_snapshot, oracle_snapshot_error = reference.snapshot(&oracle)
	testing.expect_value(t, oracle_snapshot_error, reference.Error.None)
	expect_generation_s2_sparql_equivalence(t, &native_snapshot, &oracle_snapshot)
	destroy_snapshot(&native_snapshot)
	reference.destroy_snapshot(&oracle_snapshot)

	// Generation 3 closes the replacement then reasserts the original edge with
	// new Evidence, proving that Dataset membership and history are separated.
	native_tx, native_begin_error = begin(&native_store)
	testing.expect_value(t, native_begin_error, Error.None)
	testing.expect_value(t, retract(&native_tx, true, graph, knows_clara), Error.None)
	_, native_assert_error = assert(&native_tx, true, graph, knows_bob, []Evidence_Input{{source = "qualification-v3", locator = "chunk-9"}})
	testing.expect_value(t, native_assert_error, Error.None)
	_, native_commit_error = commit(&native_tx)
	testing.expect_value(t, native_commit_error, Error.None)

	oracle_tx, oracle_begin_error = reference.begin(&oracle)
	testing.expect_value(t, oracle_begin_error, reference.Error.None)
	testing.expect_value(t, reference.retract(&oracle_tx, true, graph, knows_clara), reference.Error.None)
	_, oracle_assert_error = reference.assert(&oracle_tx, true, graph, knows_bob, []reference.Evidence_Input{{source_revision = "qualification-v3", chunk = "chunk-9"}})
	testing.expect_value(t, oracle_assert_error, reference.Error.None)
	_, oracle_commit_error = reference.commit(&oracle_tx)
	testing.expect_value(t, oracle_commit_error, reference.Error.None)
	native_snapshot, native_snapshot_error = snapshot(&native_store)
	testing.expect_value(t, native_snapshot_error, Error.None)
	oracle_snapshot, oracle_snapshot_error = reference.snapshot(&oracle)
	testing.expect_value(t, oracle_snapshot_error, reference.Error.None)
	expect_generation_s2_sparql_equivalence(t, &native_snapshot, &oracle_snapshot)
	destroy_snapshot(&native_snapshot)
	reference.destroy_snapshot(&oracle_snapshot)

	// The persisted layout must pass the same oracle/SPARQL comparison after a
	// fresh open; no in-process projection or cache is allowed to mask a defect.
	close(&native_store)
	reopened, reopen_error := open(root)
	testing.expect_value(t, reopen_error, Error.None)
	defer close(&reopened)
	native_snapshot, native_snapshot_error = snapshot(&reopened)
	testing.expect_value(t, native_snapshot_error, Error.None)
	oracle_snapshot, oracle_snapshot_error = reference.snapshot(&oracle)
	testing.expect_value(t, oracle_snapshot_error, reference.Error.None)
	expect_generation_s2_sparql_equivalence(t, &native_snapshot, &oracle_snapshot)
	destroy_snapshot(&native_snapshot)
	reference.destroy_snapshot(&oracle_snapshot)
}
