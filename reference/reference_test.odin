package reference

import "core:os"
import "core:crypto/hash"
import "core:strings"
import "core:testing"
import rdf "odin-rdf:rdf"
import trig "odin-rdf:rdf/trig"
import turtle "odin-rdf:rdf/turtle"
import dataset "odin-sparql:sparql/dataset"

Count :: struct { value: int }

STORE_RDFS_FIXTURES :: "fixtures/rdfs-core/"
STORE_INCREMENTAL_LEDGER_FIXTURE :: "fixtures/incremental-evidence-ledger/"

@(private) sha256_text :: proc(value: string) -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, value, result[:])
	return result
}

count_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Count)data
	state.value += 1
	return true
}

asserted_count :: proc(t: ^testing.T, snapshot: ^Snapshot) -> int {
	count: Count
	testing.expect_value(t, scan_asserted(snapshot, count_quad, &count), Error.None)
	return count.value
}

Sparql_Count :: struct { value: int }

count_sparql_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Sparql_Count)data
	state.value += 1
	return true
}

sparql_count :: proc(t: ^testing.T, view: dataset.View, pattern: dataset.Quad_Pattern) -> int {
	count: Sparql_Count
	testing.expect_value(t, dataset.scan(view, pattern, count_sparql_quad, &count), dataset.Error_Code.None)
	return count.value
}

@(private) next_random :: proc(seed: ^u64) -> u64 {
	// A local LCG keeps property cases deterministic and does not add a random
	// package dependency to the oracle. The seed is recorded in the test.
	seed^ = seed^ * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407
	return seed^
}

@(private) active_count :: proc(active: [2][3]bool) -> int {
	count := 0
	for graph in active do for value in graph do if value do count += 1
	return count
}

@(private) Fixture_Import_State :: struct {
	transaction: ^Transaction,
	error:       Error,
	calls:       int,
}

@(private) import_fixture_triple :: proc(triple: rdf.Triple, data: rawptr) -> bool {
	state := cast(^Fixture_Import_State)data
	_, state.error = assert(state.transaction, false, {}, triple)
	state.calls += 1
	return state.error == .None
}

@(private) import_fixture_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Fixture_Import_State)data
	_, state.error = assert(state.transaction, quad.has_graph, quad.graph, rdf.triple(quad))
	state.calls += 1
	return state.error == .None
}

@(private) fixture_text :: proc(t: ^testing.T, path: string) -> []u8 {
	data, read_error := os.read_entire_file(path, context.allocator)
	testing.expect(t, read_error == nil)
	return data
}

@(private) import_turtle_fixture :: proc(t: ^testing.T, transaction: ^Transaction, path: string) -> int {
	data := fixture_text(t, path)
	defer delete(data)
	state := Fixture_Import_State{transaction = transaction}
	parsed := turtle.parse(string(data), import_fixture_triple, {}, &state)
	testing.expect_value(t, parsed.code, turtle.Error_Code.None)
	testing.expect_value(t, state.error, Error.None)
	return state.calls
}

@(private) import_trig_fixture :: proc(t: ^testing.T, transaction: ^Transaction, path: string) -> int {
	data := fixture_text(t, path)
	defer delete(data)
	state := Fixture_Import_State{transaction = transaction}
	parsed := trig.parse(string(data), import_fixture_quad, {}, &state)
	testing.expect_value(t, parsed.code, trig.Error_Code.None)
	testing.expect_value(t, state.error, Error.None)
	return state.calls
}

Quad_Collect :: struct { quads: [dynamic]rdf.Quad }

@(private) collect_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Quad_Collect)data
	append(&state.quads, quad)
	return true
}

@(test)
test_semantic_atoms_membership_lifetimes_and_snapshots :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)

	alice := rdf.iri("https://example.org/semantic-atoms/alice")
	bob := rdf.iri("https://example.org/semantic-atoms/bob")
	knows := rdf.iri("https://example.org/semantic-atoms/knows")
	candidate := rdf.iri("https://example.org/semantic-atoms/candidate")
	derived_from := rdf.iri("https://example.org/semantic-atoms/derived-from")
	source := rdf.iri("https://example.org/semantic-atoms/source")
	quoted := rdf.Triple{subject = alice, predicate = knows, object = bob}
	derived := rdf.Triple{subject = bob, predicate = derived_from, object = source}

	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, intern_error := intern_structural_triple(&tx, quoted)
	testing.expect_value(t, intern_error, Error.None)
	generation_1, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, generation_1, Generation(1))
	testing.expect_value(t, triple_count(&store), 1)

	snapshot_1, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&snapshot_1)
	testing.expect_value(t, asserted_count(t, &snapshot_1), 0)

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	membership_1, assert_error := assert(&tx, false, {}, quoted, []Evidence_Input{{source_revision = "source-v1", chunk = "chunk-a"}, {source_revision = "source-v1", chunk = "chunk-b"}})
	testing.expect_value(t, assert_error, Error.None)
	testing.expect(t, membership_1 != INVALID_MEMBERSHIP_ID)
	generation_2, commit_error_2 := commit(&tx)
	testing.expect_value(t, commit_error_2, Error.None)
	testing.expect_value(t, generation_2, Generation(2))

	snapshot_2, snapshot_error_2 := snapshot(&store)
	testing.expect_value(t, snapshot_error_2, Error.None)
	defer destroy_snapshot(&snapshot_2)
	testing.expect_value(t, asserted_count(t, &snapshot_2), 1)
	testing.expect_value(t, historical_evidence_count(&snapshot_2), 2)

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	duplicate_membership, duplicate_assert_error := assert(&tx, false, {}, quoted)
	testing.expect_value(t, duplicate_assert_error, Error.None)
	testing.expect_value(t, duplicate_membership, membership_1)
	duplicate_generation, duplicate_commit_error := commit(&tx)
	testing.expect_value(t, duplicate_commit_error, Error.None)
	testing.expect_value(t, duplicate_generation, Generation(2))

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	membership_candidate, candidate_assert_error := assert(&tx, true, candidate, quoted)
	testing.expect_value(t, candidate_assert_error, Error.None)
	testing.expect(t, membership_candidate != membership_1)
	_, derived_intern_error := intern_structural_triple(&tx, derived)
	testing.expect_value(t, derived_intern_error, Error.None)
	generation_3, commit_error_3 := commit(&tx)
	testing.expect_value(t, commit_error_3, Error.None)
	testing.expect_value(t, generation_3, Generation(3))

	testing.expect_value(t, asserted_count(t, &snapshot_2), 1)
	snapshot_3, snapshot_error_3 := snapshot(&store)
	testing.expect_value(t, snapshot_error_3, Error.None)
	defer destroy_snapshot(&snapshot_3)
	testing.expect_value(t, asserted_count(t, &snapshot_3), 2)
	derived_layer, derived_layer_error := create_derived_layer(&snapshot_3, "fixture-derived-v1", "1", []rdf.Quad{rdf.named_graph_quad(derived, candidate)})
	testing.expect_value(t, derived_layer_error, Error.None)
	defer destroy_derived_layer(&derived_layer)
	derived_count: Count
	testing.expect_value(t, scan_derived(&derived_layer, &snapshot_3, count_quad, &derived_count), Error.None)
	testing.expect_value(t, derived_count.value, 1)
	testing.expect_value(t, asserted_count(t, &snapshot_3), 2)

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	testing.expect_value(t, retract(&tx, false, {}, quoted), Error.None)
	generation_4, commit_error_4 := commit(&tx)
	testing.expect_value(t, commit_error_4, Error.None)
	testing.expect_value(t, generation_4, Generation(4))

	snapshot_4, snapshot_error_4 := snapshot(&store)
	testing.expect_value(t, snapshot_error_4, Error.None)
	defer destroy_snapshot(&snapshot_4)
	testing.expect_value(t, asserted_count(t, &snapshot_4), 1)
	testing.expect_value(t, historical_evidence_count(&snapshot_4), 2)
	testing.expect_value(t, closed_membership_count(&snapshot_4), 1)
	testing.expect_value(t, scan_derived(&derived_layer, &snapshot_4, count_quad, nil), Error.Stale_Derived_Layer)

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	testing.expect_value(t, retract(&tx, false, {}, quoted), Error.None)
	absent_generation, absent_commit_error := commit(&tx)
	testing.expect_value(t, absent_commit_error, Error.None)
	testing.expect_value(t, absent_generation, Generation(4))

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	membership_2, reassert_error := assert(&tx, false, {}, quoted, []Evidence_Input{{source_revision = "source-v2", chunk = "chunk-c"}})
	testing.expect_value(t, reassert_error, Error.None)
	testing.expect(t, membership_2 != membership_1)
	generation_5, commit_error_5 := commit(&tx)
	testing.expect_value(t, commit_error_5, Error.None)
	testing.expect_value(t, generation_5, Generation(5))

	snapshot_5, snapshot_error_5 := snapshot(&store)
	testing.expect_value(t, snapshot_error_5, Error.None)
	defer destroy_snapshot(&snapshot_5)
	testing.expect_value(t, asserted_count(t, &snapshot_5), 2)
	testing.expect_value(t, historical_evidence_count(&snapshot_5), 3)
	testing.expect_value(t, closed_membership_count(&snapshot_5), 1)
}

@(test)
test_term_identity_respects_language_fold_and_blank_scope :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)

	predicate := rdf.iri("urn:test:predicate")
	english_upper := rdf.language_literal("governance", "EN")
	english_lower := rdf.language_literal("governance", "en")
	first_blank := rdf.blank_node("same", rdf.Blank_Node_Scope(11))
	second_blank := rdf.blank_node("same", rdf.Blank_Node_Scope(12))

	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	first, first_error := intern_structural_triple(&tx, rdf.Triple{subject = first_blank, predicate = predicate, object = english_upper})
	testing.expect_value(t, first_error, Error.None)
	second, second_error := intern_structural_triple(&tx, rdf.Triple{subject = second_blank, predicate = predicate, object = english_lower})
	testing.expect_value(t, second_error, Error.None)
	testing.expect(t, first != second)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, term_count(&store), 4)

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	reused, reused_error := intern_structural_triple(&tx, rdf.Triple{subject = first_blank, predicate = predicate, object = english_lower})
	testing.expect_value(t, reused_error, Error.None)
	testing.expect_value(t, reused, first)
	no_op_generation, no_op_commit_error := commit(&tx)
	testing.expect_value(t, no_op_commit_error, Error.None)
	testing.expect_value(t, no_op_generation, Generation(1))
}

@(test)
test_aborted_transaction_never_changes_base_or_blocks_future_writer :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)

	valid := rdf.Triple{subject = rdf.iri("urn:test:a"), predicate = rdf.iri("urn:test:p"), object = rdf.iri("urn:test:b")}
	invalid := rdf.Triple{subject = rdf.literal("not-a-subject"), predicate = rdf.iri("urn:test:p"), object = rdf.iri("urn:test:b")}

	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, busy_error := begin(&store)
	testing.expect_value(t, busy_error, Error.Writer_Busy)
	_, invalid_error := intern_structural_triple(&tx, invalid)
	testing.expect_value(t, invalid_error, Error.Invalid_Triple)
	abort(&tx)
	testing.expect_value(t, generation(&store), Generation(0))
	testing.expect_value(t, triple_count(&store), 0)

	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, valid_error := intern_structural_triple(&tx, valid)
	testing.expect_value(t, valid_error, Error.None)
	committed, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, committed, Generation(1))
}

@(test)
test_sparql_custom_view_matches_sealed_memory_dataset :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)

	triple := rdf.Triple{subject = rdf.iri("urn:adapter:subject"), predicate = rdf.iri("urn:adapter:predicate"), object = rdf.iri("urn:adapter:object")}
	graph := rdf.iri("urn:adapter:graph")
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, default_error := assert(&tx, false, {}, triple)
	testing.expect_value(t, default_error, Error.None)
	_, named_error := assert(&tx, true, graph, triple)
	testing.expect_value(t, named_error, Error.None)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)

	snapshot, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&snapshot)
	store_view := sparql_view(&snapshot)

	memory: dataset.Memory_Dataset
	dataset.init(&memory)
	defer dataset.destroy(&memory)
	testing.expect_value(t, dataset.add(&memory, rdf.default_graph_quad(triple)), dataset.Error_Code.None)
	testing.expect_value(t, dataset.add(&memory, rdf.named_graph_quad(triple, graph)), dataset.Error_Code.None)
	dataset.seal(&memory)
	memory_view, view_error := dataset.view(&memory)
	testing.expect_value(t, view_error, dataset.Error_Code.None)

	patterns := [3]dataset.Quad_Pattern{
		{Graph_Mode = .Default, Has_Subject = true, Subject = triple.subject},
		{Graph_Mode = .Named, Graph = graph, Has_Predicate = true, Predicate = triple.predicate},
		{Graph_Mode = .Any_Named, Has_Object = true, Object = triple.object},
	}
	for pattern in patterns {
		testing.expect_value(t, sparql_count(t, store_view, pattern), sparql_count(t, memory_view, pattern))
	}
}

@(test)
test_garden_default_and_blank_node_fixtures_run_through_oracle :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)

	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	default_calls := import_turtle_fixture(t, &tx, STORE_RDFS_FIXTURES + "default-graph-boundary/source.ttl")
	testing.expect_value(t, default_calls, 2)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)

	default_snapshot, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&default_snapshot)
	testing.expect_value(t, asserted_count(t, &default_snapshot), 2)
	view := sparql_view(&default_snapshot)
	testing.expect_value(t, sparql_count(t, view, dataset.Quad_Pattern{Graph_Mode = .Default}), 2)
	// The Garden reasoner adapter intentionally rejects these modes because it
	// exposes only a default graph. Odin Store exposes a general Dataset view,
	// so their RDF-correct result is an empty named graph instead.
	testing.expect_value(t, sparql_count(t, view, dataset.Quad_Pattern{Graph_Mode = .Named}), 0)
	testing.expect_value(t, sparql_count(t, view, dataset.Quad_Pattern{Graph_Mode = .Any_Named}), 0)

	blank_store: Store
	testing.expect_value(t, init(&blank_store), Error.None)
	defer destroy(&blank_store)
	tx, begin_error = begin(&blank_store)
	testing.expect_value(t, begin_error, Error.None)
	blank_calls := import_turtle_fixture(t, &tx, STORE_RDFS_FIXTURES + "blank-node-boundary/source.ttl")
	testing.expect_value(t, blank_calls, 2)
	_, commit_error = commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	blank_snapshot, blank_snapshot_error := snapshot(&blank_store)
	testing.expect_value(t, blank_snapshot_error, Error.None)
	defer destroy_snapshot(&blank_snapshot)
	testing.expect_value(t, asserted_count(t, &blank_snapshot), 1)
	observed: Quad_Collect
	defer delete(observed.quads)
	testing.expect_value(t, scan_asserted(&blank_snapshot, collect_quad, &observed), Error.None)
	testing.expect_value(t, len(observed.quads), 1)
	if len(observed.quads) == 1 {
		testing.expect_value(t, observed.quads[0].subject.kind, rdf.Term_Kind.Blank_Node)
		testing.expect_value(t, observed.quads[0].subject.value, "same")
		testing.expect(t, observed.quads[0].subject.scope != rdf.Blank_Node_Scope(0))
	}
}

@(test)
test_garden_cross_ingestion_blank_node_fixture_preserves_scopes :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	path := STORE_RDFS_FIXTURES + "cross-ingestion-blank-node/source.ttl"
	testing.expect_value(t, import_turtle_fixture(t, &tx, path), 1)
	testing.expect_value(t, import_turtle_fixture(t, &tx, path), 1)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)

	snapshot, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&snapshot)
	testing.expect_value(t, asserted_count(t, &snapshot), 2)
	observed: Quad_Collect
	defer delete(observed.quads)
	testing.expect_value(t, scan_asserted(&snapshot, collect_quad, &observed), Error.None)
	testing.expect_value(t, len(observed.quads), 2)
	if len(observed.quads) == 2 {
		first, second := observed.quads[0].subject, observed.quads[1].subject
		testing.expect_value(t, first.kind, rdf.Term_Kind.Blank_Node)
		testing.expect_value(t, second.kind, rdf.Term_Kind.Blank_Node)
		testing.expect_value(t, first.value, "same")
		testing.expect_value(t, second.value, "same")
		testing.expect(t, first.scope != rdf.Blank_Node_Scope(0))
		testing.expect(t, second.scope != rdf.Blank_Node_Scope(0))
		testing.expect(t, first.scope != second.scope)
	}
}

@(test)
test_garden_named_graph_source_isolation_fixture_runs_through_oracle :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	calls := import_trig_fixture(t, &tx, STORE_RDFS_FIXTURES + "named-graph-source-isolation/source.trig")
	testing.expect_value(t, calls, 6)
	_, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)

	snapshot, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&snapshot)
	testing.expect_value(t, asserted_count(t, &snapshot), 6)
	view := sparql_view(&snapshot)
	testing.expect_value(t, sparql_count(t, view, dataset.Quad_Pattern{Graph_Mode = .Default}), 2)
	testing.expect_value(t, sparql_count(t, view, dataset.Quad_Pattern{Graph_Mode = .Any_Named}), 4)

	source_a := rdf.iri("https://example.org/garden/graph-fixture/source-a")
	ada := rdf.iri("https://example.org/garden/graph-fixture/ada")
	knows := rdf.iri("https://example.org/garden/graph-fixture/knows")
	pattern := dataset.Quad_Pattern{Graph_Mode = .Named, Graph = source_a, Has_Subject = true, Subject = ada, Has_Predicate = true, Predicate = knows}
	matching: Quad_Collect
	defer delete(matching.quads)
	testing.expect_value(t, dataset.scan(view, pattern, collect_quad, &matching), dataset.Error_Code.None)
	testing.expect_value(t, len(matching.quads), 1)
	if len(matching.quads) == 1 {
		testing.expect_value(t, matching.quads[0].object.value, "https://example.org/garden/graph-fixture/bea")
	}
}

@(test)
test_state_digests_ignore_local_ids_but_preserve_evidence_history :: proc(t: ^testing.T) {
	first, second, different_evidence: Store
	testing.expect_value(t, init(&first), Error.None)
	testing.expect_value(t, init(&second), Error.None)
	testing.expect_value(t, init(&different_evidence), Error.None)
	defer destroy(&first)
	defer destroy(&second)
	defer destroy(&different_evidence)

	person := rdf.iri("urn:digest:person")
	predicate := rdf.iri("urn:digest:label")
	link := rdf.iri("urn:digest:link")
	other := rdf.iri("urn:digest:other")
	first_triple := rdf.Triple{subject = person, predicate = predicate, object = rdf.language_literal("Desk", "EN")}
	second_triple := rdf.Triple{subject = person, predicate = link, object = other}

	tx, begin_error := begin(&first)
	testing.expect_value(t, begin_error, Error.None)
	_, first_assert_error := assert(&tx, false, {}, first_triple, []Evidence_Input{{source_revision = "doc-a", chunk = "chunk-a"}})
	testing.expect_value(t, first_assert_error, Error.None)
	_, second_assert_error := assert(&tx, false, {}, second_triple, []Evidence_Input{{source_revision = "doc-b", chunk = "chunk-b"}})
	testing.expect_value(t, second_assert_error, Error.None)
	_, first_commit_error := commit(&tx)
	testing.expect_value(t, first_commit_error, Error.None)

	// Reverse assertion order and language-tag spelling. The Store-local Term,
	// Triple, and Membership IDs necessarily differ, but its semantic ledger is
	// the same after canonical ordering and ASCII language folding.
	tx, begin_error = begin(&second)
	testing.expect_value(t, begin_error, Error.None)
	_, reverse_second_error := assert(&tx, false, {}, second_triple, []Evidence_Input{{source_revision = "doc-b", chunk = "chunk-b"}})
	testing.expect_value(t, reverse_second_error, Error.None)
	second_language_triple := rdf.Triple{subject = person, predicate = predicate, object = rdf.language_literal("Desk", "en")}
	_, reverse_first_error := assert(&tx, false, {}, second_language_triple, []Evidence_Input{{source_revision = "doc-a", chunk = "chunk-a"}})
	testing.expect_value(t, reverse_first_error, Error.None)
	_, second_commit_error := commit(&tx)
	testing.expect_value(t, second_commit_error, Error.None)

	// This has exactly the same active Dataset as `first`, but a different
	// provenance record. A differential engine must detect that distinction.
	tx, begin_error = begin(&different_evidence)
	testing.expect_value(t, begin_error, Error.None)
	_, evidence_first_error := assert(&tx, false, {}, first_triple, []Evidence_Input{{source_revision = "doc-other", chunk = "chunk-a"}})
	testing.expect_value(t, evidence_first_error, Error.None)
	_, evidence_second_error := assert(&tx, false, {}, second_triple, []Evidence_Input{{source_revision = "doc-b", chunk = "chunk-b"}})
	testing.expect_value(t, evidence_second_error, Error.None)
	_, evidence_commit_error := commit(&tx)
	testing.expect_value(t, evidence_commit_error, Error.None)

	first_snapshot, first_snapshot_error := snapshot(&first)
	second_snapshot, second_snapshot_error := snapshot(&second)
	evidence_snapshot, evidence_snapshot_error := snapshot(&different_evidence)
	testing.expect_value(t, first_snapshot_error, Error.None)
	testing.expect_value(t, second_snapshot_error, Error.None)
	testing.expect_value(t, evidence_snapshot_error, Error.None)
	defer destroy_snapshot(&first_snapshot)
	defer destroy_snapshot(&second_snapshot)
	defer destroy_snapshot(&evidence_snapshot)

	first_dataset := strings.builder_make()
	second_dataset := strings.builder_make()
	evidence_dataset := strings.builder_make()
	first_ledger := strings.builder_make()
	second_ledger := strings.builder_make()
	evidence_ledger := strings.builder_make()
	defer strings.builder_destroy(&first_dataset)
	defer strings.builder_destroy(&second_dataset)
	defer strings.builder_destroy(&evidence_dataset)
	defer strings.builder_destroy(&first_ledger)
	defer strings.builder_destroy(&second_ledger)
	defer strings.builder_destroy(&evidence_ledger)

	first_digest_error, first_canon_error := asserted_dataset_digest(&first_snapshot, &first_dataset)
	second_digest_error, second_canon_error := asserted_dataset_digest(&second_snapshot, &second_dataset)
	evidence_digest_error, evidence_canon_error := asserted_dataset_digest(&evidence_snapshot, &evidence_dataset)
	testing.expect_value(t, first_digest_error, State_Digest_Error.None)
	testing.expect_value(t, second_digest_error, State_Digest_Error.None)
	testing.expect_value(t, evidence_digest_error, State_Digest_Error.None)
	testing.expect_value(t, first_canon_error, second_canon_error)
	testing.expect_value(t, first_canon_error, evidence_canon_error)
	testing.expect_value(t, strings.to_string(first_dataset), strings.to_string(second_dataset))
	testing.expect_value(t, strings.to_string(first_dataset), strings.to_string(evidence_dataset))
	testing.expect_value(t, len(strings.to_string(first_dataset)), 64)

	testing.expect_value(t, ledger_state_digest(&first_snapshot, &first_ledger), State_Digest_Error.None)
	testing.expect_value(t, ledger_state_digest(&second_snapshot, &second_ledger), State_Digest_Error.None)
	testing.expect_value(t, ledger_state_digest(&evidence_snapshot, &evidence_ledger), State_Digest_Error.None)
	testing.expect_value(t, strings.to_string(first_ledger), strings.to_string(second_ledger))
	testing.expect(t, strings.to_string(first_ledger) != strings.to_string(evidence_ledger))
	testing.expect_value(t, len(strings.to_string(first_ledger)), 64)
}

@(test)
test_dataset_digest_canonicalizes_blank_scopes_and_ledger_keeps_structural_state :: proc(t: ^testing.T) {
	base, with_structural, isomorphic_scope: Store
	testing.expect_value(t, init(&base), Error.None)
	testing.expect_value(t, init(&with_structural), Error.None)
	testing.expect_value(t, init(&isomorphic_scope), Error.None)
	defer destroy(&base)
	defer destroy(&with_structural)
	defer destroy(&isomorphic_scope)

	predicate := rdf.iri("urn:digest:knows")
	object := rdf.iri("urn:digest:object")
	base_triple := rdf.Triple{subject = rdf.blank_node("same", rdf.Blank_Node_Scope(701)), predicate = predicate, object = object}
	isomorphic_triple := rdf.Triple{subject = rdf.blank_node("same", rdf.Blank_Node_Scope(702)), predicate = predicate, object = object}
	structural_only := rdf.Triple{subject = rdf.iri("urn:digest:unasserted"), predicate = predicate, object = object}

	tx, begin_error := begin(&base)
	testing.expect_value(t, begin_error, Error.None)
	_, base_assert_error := assert(&tx, false, {}, base_triple)
	testing.expect_value(t, base_assert_error, Error.None)
	_, base_commit_error := commit(&tx)
	testing.expect_value(t, base_commit_error, Error.None)

	tx, begin_error = begin(&with_structural)
	testing.expect_value(t, begin_error, Error.None)
	_, structural_assert_error := assert(&tx, false, {}, base_triple)
	testing.expect_value(t, structural_assert_error, Error.None)
	_, structural_intern_error := intern_structural_triple(&tx, structural_only)
	testing.expect_value(t, structural_intern_error, Error.None)
	_, structural_commit_error := commit(&tx)
	testing.expect_value(t, structural_commit_error, Error.None)

	tx, begin_error = begin(&isomorphic_scope)
	testing.expect_value(t, begin_error, Error.None)
	_, isomorphic_assert_error := assert(&tx, false, {}, isomorphic_triple)
	testing.expect_value(t, isomorphic_assert_error, Error.None)
	_, isomorphic_commit_error := commit(&tx)
	testing.expect_value(t, isomorphic_commit_error, Error.None)

	base_snapshot, base_snapshot_error := snapshot(&base)
	structural_snapshot, structural_snapshot_error := snapshot(&with_structural)
	isomorphic_snapshot, isomorphic_snapshot_error := snapshot(&isomorphic_scope)
	testing.expect_value(t, base_snapshot_error, Error.None)
	testing.expect_value(t, structural_snapshot_error, Error.None)
	testing.expect_value(t, isomorphic_snapshot_error, Error.None)
	defer destroy_snapshot(&base_snapshot)
	defer destroy_snapshot(&structural_snapshot)
	defer destroy_snapshot(&isomorphic_snapshot)

	base_dataset := strings.builder_make()
	structural_dataset := strings.builder_make()
	isomorphic_dataset := strings.builder_make()
	base_ledger := strings.builder_make()
	structural_ledger := strings.builder_make()
	isomorphic_ledger := strings.builder_make()
	defer strings.builder_destroy(&base_dataset)
	defer strings.builder_destroy(&structural_dataset)
	defer strings.builder_destroy(&isomorphic_dataset)
	defer strings.builder_destroy(&base_ledger)
	defer strings.builder_destroy(&structural_ledger)
	defer strings.builder_destroy(&isomorphic_ledger)

	base_error, _ := asserted_dataset_digest(&base_snapshot, &base_dataset)
	structural_error, _ := asserted_dataset_digest(&structural_snapshot, &structural_dataset)
	isomorphic_error, _ := asserted_dataset_digest(&isomorphic_snapshot, &isomorphic_dataset)
	testing.expect_value(t, base_error, State_Digest_Error.None)
	testing.expect_value(t, structural_error, State_Digest_Error.None)
	testing.expect_value(t, isomorphic_error, State_Digest_Error.None)
	testing.expect_value(t, strings.to_string(base_dataset), strings.to_string(structural_dataset))
	testing.expect_value(t, strings.to_string(base_dataset), strings.to_string(isomorphic_dataset))

	testing.expect_value(t, ledger_state_digest(&base_snapshot, &base_ledger), State_Digest_Error.None)
	testing.expect_value(t, ledger_state_digest(&structural_snapshot, &structural_ledger), State_Digest_Error.None)
	testing.expect_value(t, ledger_state_digest(&isomorphic_snapshot, &isomorphic_ledger), State_Digest_Error.None)
	testing.expect(t, strings.to_string(base_ledger) != strings.to_string(structural_ledger))
	testing.expect(t, strings.to_string(base_ledger) != strings.to_string(isomorphic_ledger))
}

@(test)
test_generated_operations_preserve_dataset_set_semantics_and_snapshots :: proc(t: ^testing.T) {
	// This is a model/property test rather than a one-off scenario. It covers
	// 2,304 committed transactions over six graph/triple keys, including every
	// duplicate and absent-retract branch. The small Boolean model is an
	// independent specification of live Dataset memberships.
	triples := [3]rdf.Triple{
		{subject = rdf.iri("urn:property:a"), predicate = rdf.iri("urn:property:p"), object = rdf.iri("urn:property:b")},
		{subject = rdf.iri("urn:property:b"), predicate = rdf.iri("urn:property:p"), object = rdf.literal("one")},
		{subject = rdf.blank_node("node", rdf.Blank_Node_Scope(71)), predicate = rdf.iri("urn:property:q"), object = rdf.iri("urn:property:c")},
	}
	graphs := [1]rdf.Term{rdf.iri("urn:property:graph")}

	for case_index in 0..<24 {
		store: Store
		testing.expect_value(t, init(&store), Error.None)

		seed := u64(0xD1CE_BA5E) + u64(case_index) * u64(0x9E37_79B9)
		active: [2][3]bool
		expected_generation := Generation(0)
		expected_lifetimes := 0
		historical: Snapshot
		has_historical := false
		historical_count := 0
		historical_generation := Generation(0)

		for step in 0..<96 {
			graph_index := int(next_random(&seed) % 2)
			triple_index := int(next_random(&seed) % 3)
			action := int(next_random(&seed) % 3) // 0/1 assert, 2 retract
			named := graph_index == 1
			graph: rdf.Term
			if named do graph = graphs[0]

			was_active := active[graph_index][triple_index]
			changed := false
			tx, begin_error := begin(&store)
			testing.expect_value(t, begin_error, Error.None)
			if action == 2 {
				testing.expect_value(t, retract(&tx, named, graph, triples[triple_index]), Error.None)
				if was_active {
					active[graph_index][triple_index] = false
					changed = true
				}
			} else {
				_, assert_error := assert(&tx, named, graph, triples[triple_index])
				testing.expect_value(t, assert_error, Error.None)
				if !was_active {
					active[graph_index][triple_index] = true
					expected_lifetimes += 1
					changed = true
				}
			}
			if changed do expected_generation = Generation(u64(expected_generation) + 1)
			committed, commit_error := commit(&tx)
			testing.expect_value(t, commit_error, Error.None)
			testing.expect_value(t, committed, expected_generation)

			if step == 31 {
				captured, snapshot_error := snapshot(&store)
				testing.expect_value(t, snapshot_error, Error.None)
				historical = captured
				has_historical = true
				historical_count = active_count(active)
				historical_generation = expected_generation
			}
			if step % 11 == 0 {
				current, snapshot_error := snapshot(&store)
				testing.expect_value(t, snapshot_error, Error.None)
				testing.expect_value(t, snapshot_generation(&current), expected_generation)
				testing.expect_value(t, asserted_count(t, &current), active_count(active))
				testing.expect_value(t, asserted_membership_count(&current), active_count(active))
				destroy_snapshot(&current)
			}
		}

		current, snapshot_error := snapshot(&store)
		testing.expect_value(t, snapshot_error, Error.None)
		testing.expect_value(t, asserted_count(t, &current), active_count(active))
		testing.expect_value(t, membership_lifetime_count(&store), expected_lifetimes)
		destroy_snapshot(&current)
		if has_historical {
			testing.expect_value(t, snapshot_generation(&historical), historical_generation)
			testing.expect_value(t, asserted_count(t, &historical), historical_count)
			destroy_snapshot(&historical)
		}
		destroy(&store)
	}
}

@(test)
test_incremental_evidence_ledger_w1_to_w7_reference_oracle :: proc(t: ^testing.T) {
	// This follows the authored Garden incremental-evidence-ledger fixture's
	// W1–W7 semantics. The store receives explicit document/chunk/attempt
	// records and RDF; it does not prescribe a source scanner or SKOS profile.
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)

	v1_bytes := fixture_text(t, STORE_INCREMENTAL_LEDGER_FIXTURE + "documents/policy-v1.txt")
	v2_bytes := fixture_text(t, STORE_INCREMENTAL_LEDGER_FIXTURE + "documents/policy-v2.txt")
	defer delete(v1_bytes)
	defer delete(v2_bytes)
	v1_digest: [32]byte
	v2_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v1_bytes, v1_digest[:])
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, v2_bytes, v2_digest[:])
	testing.expect_value(t, v1_digest, sha256_text("\xE6\xB2\xBB\xE7\x90\x86\xE8\xAE\xB0\xE5\xBD\x95\xE5\xBA\x94\xE4\xBF\x9D\xE7\x95\x99\xE6\x9D\xA5\xE6\xBA\x90\xE8\xAF\x81\xE6\x8D\xAE\xE3\x80\x82\n\xE6\xA6\x82\xE5\xBF\xB5\xE5\x80\x99\xE9\x80\x89\xE5\xBA\x94\xE4\xBF\x9D\xE7\x95\x99\xE5\x88\x86\xE7\x89\x87\xE5\xBC\x95\xE7\x94\xA8\xE3\x80\x82\n"))

	run := rdf.iri("https://example.org/garden/store-fixture/run-1")
	main := rdf.iri("https://example.org/garden/store-fixture/main")
	candidate_a := rdf.iri("https://example.org/garden/store-fixture/candidate-governance-a")
	candidate_b := rdf.iri("https://example.org/garden/store-fixture/candidate-governance-b")
	chunk_0 := rdf.iri("https://example.org/garden/store-fixture/chunk-v1-0")
	chunk_1 := rdf.iri("https://example.org/garden/store-fixture/chunk-v1-1")
	evidence_predicate := rdf.iri("https://example.org/garden/store-fixture/evidence")
	reviewed_from := rdf.iri("https://example.org/garden/store-fixture/reviewedFrom")
	rdf_type := rdf.iri("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
	skos_concept := rdf.iri("http://www.w3.org/2004/02/skos/core#Concept")
	skos_pref_label := rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	label := rdf.language_literal("治理", "zh")

	v1_input := Document_Admission_Input{
		digest = v1_digest,
		byte_count = u64(len(v1_bytes)),
		source_locator = "documents/policy-v1.txt",
		chunks = []Chunk_Input{
			{ordinal = 0, digest = sha256_text("fixture-v1-chunk-0"), start = 0, end = u64(len(v1_bytes) / 2)},
			{ordinal = 1, digest = sha256_text("fixture-v1-chunk-1"), start = u64(len(v1_bytes) / 2), end = u64(len(v1_bytes))},
		},
	}
	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	document_v1, locator_v1, document_created, admission_error := admit_document_version(&tx, v1_input)
	testing.expect_value(t, admission_error, Error.None)
	testing.expect(t, document_created)
	chunk_v1_0 := chunk_id_for(&tx.state, document_v1, 0)
	chunk_v1_1 := chunk_id_for(&tx.state, document_v1, 1)
	attempt_0, attempt_0_created, attempt_0_error := admit_extraction_attempt(&tx, {chunk = chunk_v1_0, profile_version = "skos-example-v1", extractor_config_digest = sha256_text("fixture-config-v1"), candidate_graph = run})
	testing.expect_value(t, attempt_0_error, Error.None)
	testing.expect(t, attempt_0_created)
	attempt_1, attempt_1_created, attempt_1_error := admit_extraction_attempt(&tx, {chunk = chunk_v1_1, profile_version = "skos-example-v1", extractor_config_digest = sha256_text("fixture-config-v1"), candidate_graph = run})
	testing.expect_value(t, attempt_1_error, Error.None)
	testing.expect(t, attempt_1_created)
	_, type_a_error := assert(&tx, true, run, {subject = candidate_a, predicate = rdf_type, object = skos_concept})
	label_a_membership, label_a_error := assert(&tx, true, run, {subject = candidate_a, predicate = skos_pref_label, object = label})
	duplicate_label_a_membership, duplicate_label_a_error := assert(&tx, true, run, {subject = candidate_a, predicate = skos_pref_label, object = label})
	evidence_a_membership, evidence_a_error := assert(&tx, true, run, {subject = candidate_a, predicate = evidence_predicate, object = chunk_0})
	_, type_b_error := assert(&tx, true, run, {subject = candidate_b, predicate = rdf_type, object = skos_concept})
	label_b_membership, label_b_error := assert(&tx, true, run, {subject = candidate_b, predicate = skos_pref_label, object = label})
	evidence_b_membership, evidence_b_error := assert(&tx, true, run, {subject = candidate_b, predicate = evidence_predicate, object = chunk_1})
	testing.expect_value(t, type_a_error, Error.None)
	testing.expect_value(t, label_a_error, Error.None)
	testing.expect_value(t, duplicate_label_a_error, Error.None)
	testing.expect_value(t, duplicate_label_a_membership, label_a_membership)
	testing.expect_value(t, evidence_a_error, Error.None)
	testing.expect_value(t, type_b_error, Error.None)
	testing.expect_value(t, label_b_error, Error.None)
	testing.expect_value(t, evidence_b_error, Error.None)
	testing.expect(t, label_a_membership != label_b_membership)
	link_a, link_a_created, link_a_error := attach_evidence_link(&tx, {membership = evidence_a_membership, document = document_v1, locator = locator_v1, chunk = chunk_v1_0, attempt = attempt_0})
	link_b, link_b_created, link_b_error := attach_evidence_link(&tx, {membership = evidence_b_membership, document = document_v1, locator = locator_v1, chunk = chunk_v1_1, attempt = attempt_1})
	testing.expect_value(t, link_a_error, Error.None)
	testing.expect_value(t, link_b_error, Error.None)
	testing.expect(t, link_a_created && link_b_created)
	testing.expect(t, link_a != link_b)
	generation_1, commit_error := commit(&tx)
	testing.expect_value(t, commit_error, Error.None)
	testing.expect_value(t, generation_1, Generation(1))

	snapshot_v1, snapshot_v1_error := snapshot(&store)
	testing.expect_value(t, snapshot_v1_error, Error.None)
	defer destroy_snapshot(&snapshot_v1)
	testing.expect_value(t, document_version_count(&snapshot_v1), 1)
	testing.expect_value(t, source_locator_count(&snapshot_v1), 1)
	testing.expect_value(t, chunk_count(&snapshot_v1), 2)
	testing.expect_value(t, attempt_count(&snapshot_v1), 2)
	testing.expect_value(t, evidence_link_count(&snapshot_v1), 2)
	testing.expect_value(t, historical_evidence_count(&snapshot_v1), 2)
	view_v1 := sparql_view(&snapshot_v1)
	testing.expect_value(t, sparql_count(t, view_v1, {Graph_Mode = .Named, Graph = run, Has_Predicate = true, Predicate = skos_pref_label}), 2)
	testing.expect_value(t, sparql_count(t, view_v1, {Graph_Mode = .Named, Graph = main}), 0)

	// W2: identical admission and exact attempt key are a no-op.
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	retry_document, retry_locator, retry_document_created, retry_admission_error := admit_document_version(&tx, v1_input)
	testing.expect_value(t, retry_admission_error, Error.None)
	testing.expect_value(t, retry_document, document_v1)
	testing.expect_value(t, retry_locator, locator_v1)
	testing.expect(t, !retry_document_created)
	retry_attempt, retry_attempt_created, retry_attempt_error := admit_extraction_attempt(&tx, {chunk = chunk_v1_0, profile_version = "skos-example-v1", extractor_config_digest = sha256_text("fixture-config-v1"), candidate_graph = run})
	testing.expect_value(t, retry_attempt_error, Error.None)
	testing.expect_value(t, retry_attempt, attempt_0)
	testing.expect(t, !retry_attempt_created)
	retry_generation, retry_commit_error := commit(&tx)
	testing.expect_value(t, retry_commit_error, Error.None)
	testing.expect_value(t, retry_generation, Generation(1))

	// W3: equal bytes through another permitted path retain one immutable
	// document version while adding only the locator provenance record.
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	v1_other_path := v1_input
	v1_other_path.source_locator = "archive/policy-v1.txt"
	duplicate_document, duplicate_locator, duplicate_document_created, duplicate_admission_error := admit_document_version(&tx, v1_other_path)
	testing.expect_value(t, duplicate_admission_error, Error.None)
	testing.expect_value(t, duplicate_document, document_v1)
	testing.expect(t, duplicate_locator != locator_v1)
	testing.expect(t, !duplicate_document_created)
	generation_2, duplicate_commit_error := commit(&tx)
	testing.expect_value(t, duplicate_commit_error, Error.None)
	testing.expect_value(t, generation_2, Generation(2))

	// W4: changed bytes create a second immutable version without changing v1.
	v2_input := Document_Admission_Input{
		digest = v2_digest,
		byte_count = u64(len(v2_bytes)),
		source_locator = "documents/policy-v2.txt",
		chunks = []Chunk_Input{
			{ordinal = 0, digest = sha256_text("fixture-v2-chunk-0"), start = 0, end = u64(len(v2_bytes) / 2)},
			{ordinal = 1, digest = sha256_text("fixture-v2-chunk-1"), start = u64(len(v2_bytes) / 2), end = u64(len(v2_bytes))},
		},
	}
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	document_v2, _, document_v2_created, v2_admission_error := admit_document_version(&tx, v2_input)
	testing.expect_value(t, v2_admission_error, Error.None)
	testing.expect(t, document_v2_created && document_v2 != document_v1)
	generation_3, v2_commit_error := commit(&tx)
	testing.expect_value(t, v2_commit_error, Error.None)
	testing.expect_value(t, generation_3, Generation(3))

	// W6/W7: equal labels remain separate candidates; only explicit caller
	// supplied canonical facts become visible in the canonical graph.
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	review, review_created, review_error := apply_review(&tx, {
		key = "review-1",
		candidate_graph = run,
		canonical_graph = main,
		action = .Approve,
		reviewed_at = "2026-07-27T00:00:00Z",
		candidate_memberships = []Membership_ID{label_a_membership, evidence_a_membership},
		evidence_links = []Evidence_Link_ID{link_a},
		canonical_facts = []rdf.Triple{
			{subject = candidate_a, predicate = rdf_type, object = skos_concept},
			{subject = candidate_a, predicate = skos_pref_label, object = label},
			{subject = candidate_a, predicate = reviewed_from, object = run},
		},
	})
	testing.expect_value(t, review_error, Error.None)
	testing.expect(t, review_created && review != INVALID_REVIEW_ID)
	generation_4, review_commit_error := commit(&tx)
	testing.expect_value(t, review_commit_error, Error.None)
	testing.expect_value(t, generation_4, Generation(4))

	final_snapshot, final_snapshot_error := snapshot(&store)
	testing.expect_value(t, final_snapshot_error, Error.None)
	defer destroy_snapshot(&final_snapshot)
	testing.expect_value(t, document_version_count(&final_snapshot), 2)
	testing.expect_value(t, source_locator_count(&final_snapshot), 3)
	testing.expect_value(t, chunk_count(&final_snapshot), 4)
	testing.expect_value(t, attempt_count(&final_snapshot), 2)
	testing.expect_value(t, evidence_link_count(&final_snapshot), 2)
	testing.expect_value(t, review_decision_count(&final_snapshot), 1)
	testing.expect_value(t, document_version_for_digest(&final_snapshot, v1_digest), document_v1)
	testing.expect_value(t, chunk_for_document_ordinal(&final_snapshot, document_v1, 1), chunk_v1_1)
	testing.expect_value(t, attempt_for_key(&final_snapshot, chunk_v1_0, "skos-example-v1", sha256_text("fixture-config-v1")), attempt_0)
	final_view := sparql_view(&final_snapshot)
	testing.expect_value(t, sparql_count(t, final_view, {Graph_Mode = .Named, Graph = run, Has_Predicate = true, Predicate = skos_pref_label}), 2)
	testing.expect_value(t, sparql_count(t, final_view, {Graph_Mode = .Named, Graph = main}), 3)
	testing.expect_value(t, sparql_count(t, final_view, {Graph_Mode = .Named, Graph = main, Has_Subject = true, Subject = candidate_b}), 0)

	operational_digest := strings.builder_make()
	defer strings.builder_destroy(&operational_digest)
	testing.expect_value(t, operational_state_digest(&final_snapshot, &operational_digest), State_Digest_Error.None)
	testing.expect_value(t, len(strings.to_string(operational_digest)), 64)

	// A reused review key may be retried, but it cannot silently replace the
	// original human decision with a different payload.
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, _, conflicting_review_error := apply_review(&tx, {
		key = "review-1", candidate_graph = run, canonical_graph = main, action = .Approve, reviewed_at = "2026-07-27T00:00:00Z",
		candidate_memberships = []Membership_ID{label_a_membership, evidence_a_membership}, evidence_links = []Evidence_Link_ID{link_a},
		canonical_facts = []rdf.Triple{{subject = candidate_a, predicate = rdf_type, object = skos_concept}},
	})
	testing.expect_value(t, conflicting_review_error, Error.Invalid_Review)
	abort(&tx)

	// Repeating the same review key and payload is idempotent, and the old
	// snapshot still excludes all later document/locator/review state.
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	retry_review, retry_review_created, retry_review_error := apply_review(&tx, {
		key = "review-1", candidate_graph = run, canonical_graph = main, action = .Approve, reviewed_at = "2026-07-27T00:00:00Z",
		candidate_memberships = []Membership_ID{label_a_membership, evidence_a_membership}, evidence_links = []Evidence_Link_ID{link_a},
		canonical_facts = []rdf.Triple{
			{subject = candidate_a, predicate = rdf_type, object = skos_concept},
			{subject = candidate_a, predicate = skos_pref_label, object = label},
			{subject = candidate_a, predicate = reviewed_from, object = run},
		},
	})
	testing.expect_value(t, retry_review_error, Error.None)
	testing.expect_value(t, retry_review, review)
	testing.expect(t, !retry_review_created)
	retry_review_generation, retry_review_commit_error := commit(&tx)
	testing.expect_value(t, retry_review_commit_error, Error.None)
	testing.expect_value(t, retry_review_generation, Generation(4))
	testing.expect_value(t, document_version_count(&snapshot_v1), 1)
	testing.expect_value(t, source_locator_count(&snapshot_v1), 1)
	testing.expect_value(t, review_decision_count(&snapshot_v1), 0)
}

@(test)
test_operational_admission_is_staged_until_commit_and_abort_leaves_no_ledger :: proc(t: ^testing.T) {
	store: Store
	testing.expect_value(t, init(&store), Error.None)
	defer destroy(&store)
	input := Document_Admission_Input{
		digest = sha256_text("staged-source"), byte_count = 13, source_locator = "memory://staged-source",
		chunks = []Chunk_Input{{ordinal = 0, digest = sha256_text("staged-chunk"), start = 0, end = 13}},
	}

	tx, begin_error := begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	_, _, created, admission_error := admit_document_version(&tx, input)
	testing.expect_value(t, admission_error, Error.None)
	testing.expect(t, created)
	abort(&tx)

	snapshot_after_abort, snapshot_error := snapshot(&store)
	testing.expect_value(t, snapshot_error, Error.None)
	defer destroy_snapshot(&snapshot_after_abort)
	testing.expect_value(t, snapshot_generation(&snapshot_after_abort), Generation(0))
	testing.expect_value(t, document_version_count(&snapshot_after_abort), 0)
	testing.expect_value(t, chunk_count(&snapshot_after_abort), 0)
	testing.expect_value(t, attempt_count(&snapshot_after_abort), 0)

	// A later operation failing in the same staged transaction remains invisible
	// after the caller aborts the logical ingestion unit.
	tx, begin_error = begin(&store)
	testing.expect_value(t, begin_error, Error.None)
	document, _, _, second_admission_error := admit_document_version(&tx, input)
	testing.expect_value(t, second_admission_error, Error.None)
	chunk := chunk_id_for(&tx.state, document, 0)
	_, _, invalid_attempt_error := admit_extraction_attempt(&tx, {chunk = chunk, profile_version = "profile", extractor_config_digest = sha256_text("config"), candidate_graph = rdf.literal("not-a-graph")})
	testing.expect_value(t, invalid_attempt_error, Error.Invalid_Attempt)
	abort(&tx)

	fresh_snapshot, fresh_snapshot_error := snapshot(&store)
	testing.expect_value(t, fresh_snapshot_error, Error.None)
	defer destroy_snapshot(&fresh_snapshot)
	testing.expect_value(t, document_version_count(&fresh_snapshot), 0)
	testing.expect_value(t, asserted_count(t, &fresh_snapshot), 0)
}
