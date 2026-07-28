// Deterministic native execution of the incremental-evidence-ledger fixture.
// It deliberately consumes explicit chunks and RDF facts: source
// scanning, chunking, SKOS policy, and LLM extraction stay outside the store.
package native

import "core:crypto/hash"
import "core:os"
import rdf "odin-rdf:rdf"
import sparql_dataset "odin-sparql:sparql/dataset"

Incremental_Fixture_Report :: struct {
	Generation:         u64,
	Dataset_Digest:     [32]byte,
	Ledger_Digest:      [32]byte,
	Operational_Digest: [32]byte,
}

Incremental_Fixture_Stage :: enum {
	W1_Admission,
	W2_Retry,
	W3_Alternate_Locator,
	W4_Changed_Version,
	W7_Review,
	W7_Review_Retry,
}

// Incremental_Fixture_Observer is test-facing. The supplied Snapshot is a
// newly opened, independently verified immutable view and is valid only for
// the duration of the callback. Production code can pass nil; a differential
// test can attach an independent oracle without making native depend on it.
Incremental_Fixture_Observer :: #type proc(stage: Incremental_Fixture_Stage, snapshot: ^Snapshot, user_data: rawptr) -> Error

@(private) Workflow_Fixture_Ids :: struct {
	v1_digest:     [32]byte,
	v2_digest:     [32]byte,
	config_digest: [32]byte,
	document_v1:   u64,
	document_v2:   u64,
	chunk_v1_0:    u64,
	chunk_v1_1:    u64,
	attempt_v1_0:  u64,
	attempt_v1_1:  u64,
	run:           rdf.Term,
	main:          rdf.Term,
	pref_label:    rdf.Term,
}

@(private) Fixture_Expectation :: struct {
	generation:       u64,
	documents:        int,
	locators:         int,
	chunks:           int,
	attempts:         int,
	evidence_links:   int,
	reviews:          int,
	canonical_quads:  u64,
}

@(private) Fixture_Quad_Count :: struct { value: u64 }

@(private) Fixture_Q6_Collector :: struct { values: [dynamic]Operational_Document_Attempt }

// Workflow_Fixture_W1 carries the explicit RDF/evidence handles selected by
// W1 into later W2–W7 steps. Keeping W1 in one helper means the ordinary
// fixture run and the separate-process crash runner stage precisely the same
// operation.
@(private) Workflow_Fixture_W1 :: struct {
	locator:               u64,
	label_a_membership:    u64,
	evidence_a_membership: u64,
	link_a:                u64,
	candidate_a:           rdf.Term,
	candidate_b:           rdf.Term,
	chunk_0:               rdf.Term,
	chunk_1:               rdf.Term,
	evidence_predicate:    rdf.Term,
	reviewed_from:         rdf.Term,
	rdf_type:              rdf.Term,
	skos_concept:          rdf.Term,
	label:                 rdf.Term,
}

@(private) workflow_fixture_digest :: proc(value: string) -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, value, result[:])
	return result
}

@(private) workflow_fixture_nonzero_digest :: proc(value: [32]byte) -> bool {
	for part in value do if part != 0 do return true
	return false
}

@(private) workflow_fixture_count_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	_ = quad
	state := cast(^Fixture_Quad_Count)data
	state.value += 1
	return true
}

@(private) workflow_fixture_collect_q6 :: proc(value: Operational_Document_Attempt, data: rawptr) -> bool {
	collector := cast(^Fixture_Q6_Collector)data
	if _, append_error := append(&collector.values, value); append_error != nil do return false
	return true
}

@(private) workflow_fixture_scan_count :: proc(view: ^Snapshot, pattern: Scan_Pattern) -> (u64, Error) {
	count: Fixture_Quad_Count
	_, scan_error := scan_authoritative(view, pattern, workflow_fixture_count_quad, &count)
	return count.value, scan_error
}

@(private) workflow_fixture_sparql_count :: proc(view: ^Snapshot, pattern: sparql_dataset.Quad_Pattern) -> (u64, Error) {
	adapter: Sparql_Adapter
	if adapter_error := init_sparql_persisted_snapshot(&adapter, view); adapter_error != .None do return 0, adapter_error
	defer destroy_sparql_adapter(&adapter)
	dataset, view_error := as_sparql_view(&adapter)
	if view_error != .None do return 0, view_error
	count: Fixture_Quad_Count
	if scan_error := sparql_dataset.scan(dataset, pattern, workflow_fixture_count_quad, &count); scan_error != .None do return 0, .Corruption
	return count.value, .None
}

@(private) workflow_fixture_reopen :: proc(store: ^Store, root: string) -> Error {
	if close_error := try_close(store); close_error != .None do return close_error
	reopened, open_error := open(root)
	if open_error != .None do return open_error
	store^ = reopened
	return .None
}

@(private) workflow_fixture_observe :: proc(store: ^Store, stage: Incremental_Fixture_Stage, observer: Incremental_Fixture_Observer, user_data: rawptr) -> Error {
	if observer == nil do return .None
	view, snapshot_error := snapshot(store)
	if snapshot_error != .None do return snapshot_error
	defer destroy_snapshot(&view)
	return observer(stage, &view, user_data)
}

@(private) workflow_fixture_validate_snapshot :: proc(store: ^Store, ids: Workflow_Fixture_Ids, expected: Fixture_Expectation) -> Error {
	status_value, status_error := status(store)
	if status_error != .None || status_value.Generation != expected.generation || !status_value.Operational_Ledger || !workflow_fixture_nonzero_digest(status_value.Operational_Digest) do return status_error != .None ? status_error : .Corruption
	view, snapshot_error := snapshot(store)
	if snapshot_error != .None do return snapshot_error
	defer destroy_snapshot(&view)
	if !view.operational_ledger || !view.operational_query_indexes.valid ||
		len(view.operational_state.documents) != expected.documents ||
		len(view.operational_state.locators) != expected.locators ||
		len(view.operational_state.chunks) != expected.chunks ||
		len(view.operational_state.attempts) != expected.attempts ||
		len(view.operational_state.evidence_links) != expected.evidence_links ||
		len(view.operational_state.reviews) != expected.reviews ||
		len(view.state.evidence) != expected.evidence_links {
		return .Corruption
	}

	q6 := Fixture_Q6_Collector{values = make([dynamic]Operational_Document_Attempt)}
	defer delete(q6.values)
	q6_stats, q6_error := q6_document_attempts(&view, ids.v1_digest, workflow_fixture_collect_q6, &q6)
	if q6_error != .None || q6_stats.Emitted != 2 || len(q6.values) != 2 ||
		q6.values[0].Document != ids.document_v1 || q6.values[0].Chunk != ids.chunk_v1_0 || q6.values[0].Chunk_Ordinal != 0 || q6.values[0].Attempt != ids.attempt_v1_0 ||
		q6.values[1].Document != ids.document_v1 || q6.values[1].Chunk != ids.chunk_v1_1 || q6.values[1].Chunk_Ordinal != 1 || q6.values[1].Attempt != ids.attempt_v1_1 {
		return q6_error != .None ? q6_error : .Corruption
	}
	q7_attempt_id, q7_found, q7_error := q7_attempt(&view, ids.chunk_v1_0, "skos-example-v1", ids.config_digest)
	if q7_error != .None || !q7_found || q7_attempt_id != ids.attempt_v1_0 do return q7_error != .None ? q7_error : .Corruption
	if ids.document_v2 != 0 {
		empty_q6 := Fixture_Q6_Collector{values = make([dynamic]Operational_Document_Attempt)}
		defer delete(empty_q6.values)
		empty_stats, empty_error := q6_document_attempts(&view, ids.v2_digest, workflow_fixture_collect_q6, &empty_q6)
		if empty_error != .None || empty_stats.Emitted != 0 || len(empty_q6.values) != 0 do return empty_error != .None ? empty_error : .Corruption
	}

	candidate_pattern := Scan_Pattern{Graph_Mode = .Named, Graph = ids.run}
	candidate_quads, candidate_error := workflow_fixture_scan_count(&view, candidate_pattern)
	if candidate_error != .None || candidate_quads != 6 do return candidate_error != .None ? candidate_error : .Corruption
	candidate_labels, label_error := workflow_fixture_scan_count(&view, {Graph_Mode = .Named, Graph = ids.run, Has_Predicate = true, Predicate = ids.pref_label})
	if label_error != .None || candidate_labels != 2 do return label_error != .None ? label_error : .Corruption
	canonical_pattern := Scan_Pattern{Graph_Mode = .Named, Graph = ids.main}
	canonical_quads, canonical_error := workflow_fixture_scan_count(&view, canonical_pattern)
	if canonical_error != .None || canonical_quads != expected.canonical_quads do return canonical_error != .None ? canonical_error : .Corruption
	// The stored SPARQL custom_view is intentionally exercised as a second
	// consumer of the same persisted Snapshot/projection closure.
	sparql_candidate_labels, sparql_label_error := workflow_fixture_sparql_count(&view, {Graph_Mode = .Named, Graph = ids.run, Has_Predicate = true, Predicate = ids.pref_label})
	if sparql_label_error != .None || sparql_candidate_labels != candidate_labels do return sparql_label_error != .None ? sparql_label_error : .Corruption
	sparql_canonical, sparql_canonical_error := workflow_fixture_sparql_count(&view, {Graph_Mode = .Named, Graph = ids.main})
	if sparql_canonical_error != .None || sparql_canonical != canonical_quads do return sparql_canonical_error != .None ? sparql_canonical_error : .Corruption
	return .None
}

@(private) workflow_fixture_path :: proc(root, name: string) -> (string, Error) {
	path, join_error := os.join_path({root, name}, context.allocator)
	if join_error != nil do return "", .Out_Of_Memory
	return path, .None
}

@(private) workflow_fixture_apply_w1 :: proc(store: ^Store, ids: ^Workflow_Fixture_Ids, v1_input: Document_Admission_Input) -> (Workflow_Fixture_W1, u64, Error) {
	result: Workflow_Fixture_W1
	tx, begin_error := begin_operational(store)
	if begin_error != .None do return {}, 0, begin_error
	document, locator, document_created, admission_error := admit_document_version(&tx, v1_input)
	if admission_error != .None || !document_created { abort(&tx); return {}, 0, admission_error != .None ? admission_error : .Corruption }
	ids.document_v1 = document
	ids.chunk_v1_0 = operational_chunk_id_for(&tx.operational_state, document, 0)
	ids.chunk_v1_1 = operational_chunk_id_for(&tx.operational_state, document, 1)
	if ids.chunk_v1_0 == 0 || ids.chunk_v1_1 == 0 { abort(&tx); return {}, 0, .Corruption }
	attempt_0, attempt_0_created, attempt_0_error := admit_extraction_attempt(&tx, {chunk = ids.chunk_v1_0, profile_version = "skos-example-v1", extractor_config_digest = ids.config_digest, candidate_graph = ids.run})
	if attempt_0_error != .None || !attempt_0_created { abort(&tx); return {}, 0, attempt_0_error != .None ? attempt_0_error : .Corruption }
	attempt_1, attempt_1_created, attempt_1_error := admit_extraction_attempt(&tx, {chunk = ids.chunk_v1_1, profile_version = "skos-example-v1", extractor_config_digest = ids.config_digest, candidate_graph = ids.run})
	if attempt_1_error != .None || !attempt_1_created { abort(&tx); return {}, 0, attempt_1_error != .None ? attempt_1_error : .Corruption }
	ids.attempt_v1_0, ids.attempt_v1_1 = attempt_0, attempt_1
	result.locator = locator
	result.candidate_a = rdf.iri("https://example.org/garden/store-fixture/candidate-governance-a")
	result.candidate_b = rdf.iri("https://example.org/garden/store-fixture/candidate-governance-b")
	result.chunk_0 = rdf.iri("https://example.org/garden/store-fixture/chunk-v1-0")
	result.chunk_1 = rdf.iri("https://example.org/garden/store-fixture/chunk-v1-1")
	result.evidence_predicate = rdf.iri("https://example.org/garden/store-fixture/evidence")
	result.reviewed_from = rdf.iri("https://example.org/garden/store-fixture/reviewedFrom")
	result.rdf_type = rdf.iri("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
	result.skos_concept = rdf.iri("http://www.w3.org/2004/02/skos/core#Concept")
	result.label = rdf.language_literal("治理", "zh")
	_, type_a_error := assert(&tx, true, ids.run, {subject = result.candidate_a, predicate = result.rdf_type, object = result.skos_concept})
	label_a_membership, label_a_error := assert(&tx, true, ids.run, {subject = result.candidate_a, predicate = ids.pref_label, object = result.label})
	duplicate_label_a_membership, duplicate_label_a_error := assert(&tx, true, ids.run, {subject = result.candidate_a, predicate = ids.pref_label, object = result.label})
	evidence_a_membership, evidence_a_error := assert(&tx, true, ids.run, {subject = result.candidate_a, predicate = result.evidence_predicate, object = result.chunk_0})
	_, type_b_error := assert(&tx, true, ids.run, {subject = result.candidate_b, predicate = result.rdf_type, object = result.skos_concept})
	_, label_b_error := assert(&tx, true, ids.run, {subject = result.candidate_b, predicate = ids.pref_label, object = result.label})
	evidence_b_membership, evidence_b_error := assert(&tx, true, ids.run, {subject = result.candidate_b, predicate = result.evidence_predicate, object = result.chunk_1})
	if type_a_error != .None || label_a_error != .None || duplicate_label_a_error != .None || evidence_a_error != .None || type_b_error != .None || label_b_error != .None || evidence_b_error != .None || label_a_membership != duplicate_label_a_membership { abort(&tx); return {}, 0, .Corruption }
	link_a, link_a_created, link_a_error := attach_evidence_link(&tx, {membership = evidence_a_membership, document = document, locator = locator, chunk = ids.chunk_v1_0, attempt = attempt_0})
	_, link_b_created, link_b_error := attach_evidence_link(&tx, {membership = evidence_b_membership, document = document, locator = locator, chunk = ids.chunk_v1_1, attempt = attempt_1})
	if link_a_error != .None || link_b_error != .None || !link_a_created || !link_b_created { abort(&tx); return {}, 0, .Corruption }
	result.label_a_membership = label_a_membership
	result.evidence_a_membership = evidence_a_membership
	result.link_a = link_a
	generation, commit_error := commit(&tx)
	if commit_error != .None do return {}, 0, commit_error
	return result, generation, .None
}

// create_incremental_evidence_fixture_bootstrap makes only the verified S6
// Generation-0 store used as the old Snapshot in the W8 crash contract.
create_incremental_evidence_fixture_bootstrap :: proc(root: string) -> Error {
	if len(root) == 0 do return .Invalid_Path
	store, create_error := create_operational(root)
	if create_error != .None do return create_error
	return try_close(&store)
}

// run_incremental_evidence_fixture_w1 publishes exactly W1 into an existing
// verified Generation-0 S6 store. Its process-harness counterpart sets one
// W8 crash point first; process loss happens inside commit rather than here.
run_incremental_evidence_fixture_w1 :: proc(root, fixture_root: string) -> (Incremental_Fixture_Report, Error) {
	if len(root) == 0 || len(fixture_root) == 0 do return {}, .Invalid_Path
	v1_path, v1_path_error := workflow_fixture_path(fixture_root, "documents/policy-v1.txt")
	if v1_path_error != .None do return {}, v1_path_error
	defer delete(v1_path)
	v1_bytes, v1_read_error := os.read_entire_file(v1_path, context.allocator)
	if v1_read_error != nil do return {}, .Missing
	defer delete(v1_bytes)
	if len(v1_bytes) == 0 do return {}, .Corruption
	ids: Workflow_Fixture_Ids
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v1_bytes, ids.v1_digest[:])
	ids.config_digest = workflow_fixture_digest("fixture-config-v1")
	ids.run = rdf.iri("https://example.org/garden/store-fixture/run-1")
	ids.main = rdf.iri("https://example.org/garden/store-fixture/main")
	ids.pref_label = rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	v1_chunks := [2]Operational_Chunk_Input{
		{ordinal = 0, digest = workflow_fixture_digest("fixture-v1-chunk-0"), start = 0, end = u64(len(v1_bytes) / 2)},
		{ordinal = 1, digest = workflow_fixture_digest("fixture-v1-chunk-1"), start = u64(len(v1_bytes) / 2), end = u64(len(v1_bytes))},
	}
	v1_input := Document_Admission_Input{digest = ids.v1_digest, byte_count = u64(len(v1_bytes)), source_locator = "documents/policy-v1.txt", chunks = v1_chunks[:]}
	store, open_error := open(root)
	if open_error != .None do return {}, open_error
	defer close(&store)
	_, generation, w1_error := workflow_fixture_apply_w1(&store, &ids, v1_input)
	if w1_error != .None || generation != 1 do return {}, w1_error != .None ? w1_error : .Corruption
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 1, documents = 1, locators = 1, chunks = 2, attempts = 2, evidence_links = 2, reviews = 0, canonical_quads = 0}); validation_error != .None do return {}, validation_error
	final_status, final_status_error := status(&store)
	if final_status_error != .None do return {}, final_status_error
	return {Generation = final_status.Generation, Dataset_Digest = final_status.Dataset_Digest, Ledger_Digest = final_status.Ledger_Digest, Operational_Digest = final_status.Operational_Digest}, .None
}

// run_incremental_evidence_fixture executes W1–W7 from the Garden-owned
// fixture, using immutable document bytes from fixture_root. root must not
// exist; every durable Generation is closed and opened afresh before it is
// validated. W8 crash injection deliberately belongs to the following S6.5c
// slice, where its logical phases are mapped to publication points.
run_incremental_evidence_fixture :: proc(root, fixture_root: string) -> (Incremental_Fixture_Report, Error) {
	return run_incremental_evidence_fixture_observed(root, fixture_root, nil, nil)
}

// run_incremental_evidence_fixture_observed is the same deterministic W1–W7
// command path with an optional observer after every fresh-reopened stage.
// The observer cannot mutate the native Store: it receives only a Snapshot.
run_incremental_evidence_fixture_observed :: proc(root, fixture_root: string, observer: Incremental_Fixture_Observer, user_data: rawptr = nil) -> (Incremental_Fixture_Report, Error) {
	if len(root) == 0 || len(fixture_root) == 0 do return {}, .Invalid_Path
	v1_path, v1_path_error := workflow_fixture_path(fixture_root, "documents/policy-v1.txt")
	if v1_path_error != .None do return {}, v1_path_error
	defer delete(v1_path)
	v2_path, v2_path_error := workflow_fixture_path(fixture_root, "documents/policy-v2.txt")
	if v2_path_error != .None do return {}, v2_path_error
	defer delete(v2_path)
	v1_bytes, v1_read_error := os.read_entire_file(v1_path, context.allocator)
	if v1_read_error != nil do return {}, .Missing
	defer delete(v1_bytes)
	v2_bytes, v2_read_error := os.read_entire_file(v2_path, context.allocator)
	if v2_read_error != nil do return {}, .Missing
	defer delete(v2_bytes)
	if len(v1_bytes) == 0 || len(v2_bytes) == 0 do return {}, .Corruption
	ids: Workflow_Fixture_Ids
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v1_bytes, ids.v1_digest[:])
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v2_bytes, ids.v2_digest[:])
	ids.config_digest = workflow_fixture_digest("fixture-config-v1")
	ids.run = rdf.iri("https://example.org/garden/store-fixture/run-1")
	ids.main = rdf.iri("https://example.org/garden/store-fixture/main")
	ids.pref_label = rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	v1_chunks := [2]Operational_Chunk_Input{
		{ordinal = 0, digest = workflow_fixture_digest("fixture-v1-chunk-0"), start = 0, end = u64(len(v1_bytes) / 2)},
		{ordinal = 1, digest = workflow_fixture_digest("fixture-v1-chunk-1"), start = u64(len(v1_bytes) / 2), end = u64(len(v1_bytes))},
	}
	v2_chunks := [2]Operational_Chunk_Input{
		{ordinal = 0, digest = workflow_fixture_digest("fixture-v2-chunk-0"), start = 0, end = u64(len(v2_bytes) / 2)},
		{ordinal = 1, digest = workflow_fixture_digest("fixture-v2-chunk-1"), start = u64(len(v2_bytes) / 2), end = u64(len(v2_bytes))},
	}
	v1_input := Document_Admission_Input{digest = ids.v1_digest, byte_count = u64(len(v1_bytes)), source_locator = "documents/policy-v1.txt", chunks = v1_chunks[:]}
	v2_input := Document_Admission_Input{digest = ids.v2_digest, byte_count = u64(len(v2_bytes)), source_locator = "documents/policy-v2.txt", chunks = v2_chunks[:]}

	store, create_error := create_operational(root)
	if create_error != .None do return {}, create_error
	defer close(&store)

	// W1 and W5/W6: atomically admit v1, two attempts, both grounded
	// candidates, and a duplicated input label that must become one Membership.
	w1, generation_one, w1_error := workflow_fixture_apply_w1(&store, &ids, v1_input)
	if w1_error != .None || generation_one != 1 do return {}, w1_error != .None ? w1_error : .Corruption
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 1, documents = 1, locators = 1, chunks = 2, attempts = 2, evidence_links = 2, reviews = 0, canonical_quads = 0}); validation_error != .None do return {}, validation_error
	if observer_error := workflow_fixture_observe(&store, .W1_Admission, observer, user_data); observer_error != .None do return {}, observer_error

	// W2: the exact document + attempt retry changes no authority or Generation.
	tx, begin_error := begin_operational(&store)
	if begin_error != .None do return {}, begin_error
	retry_document, retry_locator, retry_created, retry_admission_error := admit_document_version(&tx, v1_input)
	retry_attempt, retry_attempt_created, retry_attempt_error := admit_extraction_attempt(&tx, {chunk = ids.chunk_v1_0, profile_version = "skos-example-v1", extractor_config_digest = ids.config_digest, candidate_graph = ids.run})
	if retry_admission_error != .None || retry_attempt_error != .None || retry_document != ids.document_v1 || retry_locator != w1.locator || retry_created || retry_attempt_created || retry_attempt != ids.attempt_v1_0 { abort(&tx); return {}, .Corruption }
	retry_generation, retry_commit_error := commit(&tx)
	if retry_commit_error != .None || retry_generation != 1 { abort(&tx); return {}, retry_commit_error != .None ? retry_commit_error : .Corruption }
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 1, documents = 1, locators = 1, chunks = 2, attempts = 2, evidence_links = 2, reviews = 0, canonical_quads = 0}); validation_error != .None do return {}, validation_error
	if observer_error := workflow_fixture_observe(&store, .W2_Retry, observer, user_data); observer_error != .None do return {}, observer_error

	// W3: identical content through another permitted locator is a new locator,
	// not a new immutable document version.
	tx, begin_error = begin_operational(&store)
	if begin_error != .None do return {}, begin_error
	v1_other_path := v1_input
	v1_other_path.source_locator = "archive/policy-v1.txt"
	reused_document, alternate_locator, reused_created, reuse_error := admit_document_version(&tx, v1_other_path)
	if reuse_error != .None || reused_document != ids.document_v1 || alternate_locator == w1.locator || reused_created { abort(&tx); return {}, .Corruption }
	generation_two, locator_commit_error := commit(&tx)
	if locator_commit_error != .None || generation_two != 2 { abort(&tx); return {}, locator_commit_error != .None ? locator_commit_error : .Corruption }
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 2, documents = 1, locators = 2, chunks = 2, attempts = 2, evidence_links = 2, reviews = 0, canonical_quads = 0}); validation_error != .None do return {}, validation_error
	if observer_error := workflow_fixture_observe(&store, .W3_Alternate_Locator, observer, user_data); observer_error != .None do return {}, observer_error

	// W4: v2 is another immutable revision and does not mutate v1/evidence.
	tx, begin_error = begin_operational(&store)
	if begin_error != .None do return {}, begin_error
	document_v2, _, v2_created, v2_admission_error := admit_document_version(&tx, v2_input)
	if v2_admission_error != .None || !v2_created || document_v2 == ids.document_v1 { abort(&tx); return {}, .Corruption }
	ids.document_v2 = document_v2
	generation_three, v2_commit_error := commit(&tx)
	if v2_commit_error != .None || generation_three != 3 { abort(&tx); return {}, v2_commit_error != .None ? v2_commit_error : .Corruption }
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 3, documents = 2, locators = 3, chunks = 4, attempts = 2, evidence_links = 2, reviews = 0, canonical_quads = 0}); validation_error != .None do return {}, validation_error
	if observer_error := workflow_fixture_observe(&store, .W4_Changed_Version, observer, user_data); observer_error != .None do return {}, observer_error

	// W7: the caller alone chooses which facts become canonical. Candidate B,
	// its equal label, and both structured evidence links remain intact.
	tx, begin_error = begin_operational(&store)
	if begin_error != .None do return {}, begin_error
	review, review_created, review_error := apply_review(&tx, {
		key = "review-1", candidate_graph = ids.run, canonical_graph = ids.main, action = .Approve,
		reviewed_at = "2026-07-27T00:00:00Z", candidate_memberships = []u64{w1.label_a_membership, w1.evidence_a_membership}, evidence_links = []u64{w1.link_a},
		canonical_facts = []rdf.Triple{
			{subject = w1.candidate_a, predicate = w1.rdf_type, object = w1.skos_concept},
			{subject = w1.candidate_a, predicate = ids.pref_label, object = w1.label},
			{subject = w1.candidate_a, predicate = w1.reviewed_from, object = ids.run},
		},
	})
	if review_error != .None || !review_created || review == 0 { abort(&tx); return {}, .Corruption }
	generation_four, review_commit_error := commit(&tx)
	if review_commit_error != .None || generation_four != 4 { abort(&tx); return {}, review_commit_error != .None ? review_commit_error : .Corruption }
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 4, documents = 2, locators = 3, chunks = 4, attempts = 2, evidence_links = 2, reviews = 1, canonical_quads = 3}); validation_error != .None do return {}, validation_error
	if observer_error := workflow_fixture_observe(&store, .W7_Review, observer, user_data); observer_error != .None do return {}, observer_error

	// An exact review retry is a no-op as well, retaining the selected Head.
	tx, begin_error = begin_operational(&store)
	if begin_error != .None do return {}, begin_error
	retry_review, retry_review_created, retry_review_error := apply_review(&tx, {
		key = "review-1", candidate_graph = ids.run, canonical_graph = ids.main, action = .Approve,
		reviewed_at = "2026-07-27T00:00:00Z", candidate_memberships = []u64{w1.label_a_membership, w1.evidence_a_membership}, evidence_links = []u64{w1.link_a},
		canonical_facts = []rdf.Triple{
			{subject = w1.candidate_a, predicate = w1.rdf_type, object = w1.skos_concept},
			{subject = w1.candidate_a, predicate = ids.pref_label, object = w1.label},
			{subject = w1.candidate_a, predicate = w1.reviewed_from, object = ids.run},
		},
	})
	if retry_review_error != .None || retry_review_created || retry_review != review { abort(&tx); return {}, .Corruption }
	final_generation, final_commit_error := commit(&tx)
	if final_commit_error != .None || final_generation != 4 { abort(&tx); return {}, final_commit_error != .None ? final_commit_error : .Corruption }
	if reopen_error := workflow_fixture_reopen(&store, root); reopen_error != .None do return {}, reopen_error
	if validation_error := workflow_fixture_validate_snapshot(&store, ids, {generation = 4, documents = 2, locators = 3, chunks = 4, attempts = 2, evidence_links = 2, reviews = 1, canonical_quads = 3}); validation_error != .None do return {}, validation_error
	if observer_error := workflow_fixture_observe(&store, .W7_Review_Retry, observer, user_data); observer_error != .None do return {}, observer_error

	final_status, final_status_error := status(&store)
	if final_status_error != .None do return {}, final_status_error
	return {Generation = final_status.Generation, Dataset_Digest = final_status.Dataset_Digest, Ledger_Digest = final_status.Ledger_Digest, Operational_Digest = final_status.Operational_Digest}, .None
}
