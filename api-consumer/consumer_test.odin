// This package intentionally imports only odin_store, never native/format.
// It is the first public-consumer compatibility test for the staged S6 API.
package api_consumer

import "core:os"
import "core:testing"
import rdf "odin-rdf:rdf"
import sparql "odin-sparql:sparql"
import sparql_engine "odin-sparql:sparql/engine"
import store "../store"

Count :: struct { value: int }

Candidate_Evidence_Collector :: struct { values: [dynamic]store.Candidate_Evidence_Row }
Review_Event_Collector :: struct { values: [dynamic]store.Review_Event }

count_quad :: proc(_: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Count)data
	state.value += 1
	return true
}

collect_candidate_evidence :: proc(value: store.Candidate_Evidence_Row, data: rawptr) -> bool {
	collector := cast(^Candidate_Evidence_Collector)data
	_, append_error := append(&collector.values, value)
	return append_error == nil
}

collect_review_event :: proc(value: store.Review_Event, data: rawptr) -> bool {
	collector := cast(^Review_Event_Collector)data
	_, append_error := append(&collector.values, value)
	return append_error == nil
}

@(test)
test_minimal_public_api_owns_lifetimes_without_native_leakage :: proc(t: ^testing.T) {
	workspace, workspace_error := os.make_directory_temp("/private/tmp", "odin-store-public-api-", context.allocator)
	testing.expect(t, workspace_error == nil)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root, root_error := os.join_path({workspace, "knowledge.odin-store"}, context.allocator)
	testing.expect(t, root_error == nil)
	defer delete(root)
	instance, create_error := store.Create(root)
	testing.expect_value(t, create_error, store.Error.None)
	defer store.Close(&instance)
	writer, begin_error := store.Begin(&instance)
	testing.expect_value(t, begin_error, store.Error.None)
	scope, scope_error := store.Declare_Import_Scope(&writer, "consumer-source@v1")
	testing.expect_value(t, scope_error, store.Error.None)
	graph := rdf.iri("urn:consumer:graph")
	triple := rdf.Triple{subject = rdf.blank_node("concept", scope), predicate = rdf.iri("urn:consumer:label"), object = rdf.language_literal("名称", "ZH")}
	_, assert_error := store.Assert(&writer, true, graph, triple, []store.Evidence{{Source = "consumer", Locator = "chunk-1"}})
	testing.expect_value(t, assert_error, store.Error.None)
	generation, commit_error := store.Commit(&writer)
	testing.expect_value(t, commit_error, store.Error.None)
	testing.expect_value(t, generation, u64(1))

	snapshot, snapshot_error := store.Open_Snapshot(&instance)
	testing.expect_value(t, snapshot_error, store.Error.None)
	defer store.Close_Snapshot(&snapshot)
	status, status_error := store.Snapshot_Status(&snapshot)
	testing.expect_value(t, status_error, store.Error.None)
	testing.expect_value(t, status.Format_Major, u16(1))
	testing.expect_value(t, status.Format_Minor, u16(0))
	testing.expect(t, !status.Operational_Ledger)
	testing.expect_value(t, status.Generation, u64(1))
	count := Count{}
	_, scan_error := store.Scan(&snapshot, {Graph_Mode = .Named, Graph = graph, Has_Predicate = true, Predicate = rdf.iri("urn:consumer:label")}, count_quad, &count)
	testing.expect_value(t, scan_error, store.Error.None)
	testing.expect_value(t, count.value, 1)

	// Release the first snapshot before closing the writer handle, then prove
	// that the public Open path reconstructs a queryable persisted snapshot.
	store.Close_Snapshot(&snapshot)
	close_error := store.Close(&instance)
	testing.expect_value(t, close_error, store.Error.None)
	reopened, open_error := store.Open(root)
	testing.expect_value(t, open_error, store.Error.None)
	instance = reopened
	snapshot, snapshot_error = store.Open_Snapshot(&instance)
	testing.expect_value(t, snapshot_error, store.Error.None)
	status, status_error = store.Snapshot_Status(&snapshot)
	testing.expect_value(t, status_error, store.Error.None)
	testing.expect_value(t, status.Format_Major, u16(1))
	testing.expect_value(t, status.Format_Minor, u16(0))
	testing.expect(t, !status.Operational_Ledger)
	testing.expect_value(t, status.Generation, u64(1))

	query_view: store.Query_View
	query_view_error := store.Init_Query_View(&query_view, &snapshot)
	testing.expect_value(t, query_view_error, store.Error.None)
	defer store.Close_Query_View(&query_view)
	dataset, dataset_error := store.Dataset_View(&query_view)
	testing.expect_value(t, dataset_error, store.Error.None)
	query, parse_error := sparql.Parse(`SELECT ?node WHERE { GRAPH <urn:consumer:graph> { ?node <urn:consumer:label> "名称"@zh } }`)
	defer sparql.Destroy(&query)
	testing.expect_value(t, sparql.Parse_Error_Code(parse_error), sparql.Error_Code.None)
	result, execute_error := sparql_engine.execute(&query, dataset, {Max_Solutions = 8, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&result)
	testing.expect_value(t, execute_error, sparql_engine.Error_Code.None)
	testing.expect_value(t, sparql_engine.Row_Count(&result), 1)
}

@(test)
test_operational_public_admission_is_atomic_and_survives_fresh_reopen :: proc(t: ^testing.T) {
	workspace, workspace_error := os.make_directory_temp("/private/tmp", "odin-store-public-operational-", context.allocator)
	testing.expect(t, workspace_error == nil)
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root, root_error := os.join_path({workspace, "knowledge.odin-store"}, context.allocator)
	testing.expect(t, root_error == nil)
	defer delete(root)

	instance, create_error := store.Create_Operational(root)
	testing.expect_value(t, create_error, store.Error.None)
	defer store.Close(&instance)

	document_digest: [32]byte
	chunk_digest: [32]byte
	config_digest: [32]byte
	for index in 0..<len(document_digest) {
		document_digest[index] = byte(index + 1)
		chunk_digest[index] = byte(255 - index)
		config_digest[index] = byte(index * 3 + 1)
	}
	chunks := [1]store.Operational_Chunk{{Ordinal = 0, Digest = chunk_digest, Start = 0, End = 42}}
	admission := store.Document_Admission{
		Digest = document_digest, Byte_Count = 42, Source_Locator = "file://knowledge/data-governance.txt", Chunks = chunks[:],
	}
	candidate_graph := rdf.iri("urn:odin:skos-ingest:candidate:public-api")
	fact := rdf.Triple{
		subject = rdf.iri("urn:odin:skos-ingest:concept:data-minimization"),
		predicate = rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel"),
		object = rdf.language_literal("数据最小化", "zh"),
	}

	writer, begin_error := store.Begin_Operational(&instance)
	testing.expect_value(t, begin_error, store.Error.None)
	document, locator, document_created, admission_error := store.Admit_Document_Version(&writer, admission)
	testing.expect_value(t, admission_error, store.Error.None)
	testing.expect(t, document_created && document != 0 && locator != 0)
	chunk, chunk_error := store.Admitted_Chunk_ID(&writer, document, 0)
	testing.expect_value(t, chunk_error, store.Error.None)
	testing.expect(t, chunk != 0)
	attempt, attempt_created, attempt_error := store.Admit_Extraction_Attempt(&writer, {
		Chunk = chunk, Profile_Version = "skos-ingest/v1", Extractor_Config_Digest = config_digest, Candidate_Graph = candidate_graph,
	})
	testing.expect_value(t, attempt_error, store.Error.None)
	testing.expect(t, attempt_created && attempt != 0)
	membership, assert_error := store.Assert(&writer, true, candidate_graph, fact)
	testing.expect_value(t, assert_error, store.Error.None)
	link, link_created, link_error := store.Attach_Evidence_Link(&writer, {
		Membership = membership, Document = document, Locator = locator, Chunk = chunk, Attempt = attempt,
	})
	testing.expect_value(t, link_error, store.Error.None)
	testing.expect(t, link_created && link != 0)
	generation, commit_error := store.Commit(&writer)
	testing.expect_value(t, commit_error, store.Error.None)
	testing.expect_value(t, generation, u64(1))

	// Before any review has been written, the candidate lineage is visible but
	// the append-only history is explicitly empty. This is stronger than an
	// invented "unreviewed" scalar because it is tied to this Snapshot.
	pre_review_snapshot, pre_review_snapshot_error := store.Open_Snapshot(&instance)
	testing.expect_value(t, pre_review_snapshot_error, store.Error.None)
	pre_review_rows := Candidate_Evidence_Collector{values = make([dynamic]store.Candidate_Evidence_Row)}
	defer delete(pre_review_rows.values)
	pre_review_stats, pre_review_scan_error := store.Scan_Candidate_Subject_Evidence(&pre_review_snapshot, candidate_graph, fact.subject, collect_candidate_evidence, &pre_review_rows)
	testing.expect_value(t, pre_review_scan_error, store.Error.None)
	testing.expect_value(t, pre_review_stats.Emitted, u64(1))
	testing.expect(t, pre_review_stats.Used_Q9)
	testing.expect_value(t, len(pre_review_rows.values), 1)
	testing.expect_value(t, pre_review_rows.values[0].Membership, membership)
	testing.expect_value(t, pre_review_rows.values[0].Evidence_Link, link)
	testing.expect_value(t, pre_review_rows.values[0].Document, document)
	testing.expect_value(t, pre_review_rows.values[0].Chunk, chunk)
	testing.expect_value(t, pre_review_rows.values[0].Attempt, attempt)
	pre_review_history := Review_Event_Collector{values = make([dynamic]store.Review_Event)}
	defer delete(pre_review_history.values)
	pre_review_history_stats, pre_review_history_error := store.Review_History_For_Membership(&pre_review_snapshot, membership, collect_review_event, &pre_review_history)
	testing.expect_value(t, pre_review_history_error, store.Error.None)
	testing.expect_value(t, pre_review_history_stats.Emitted, u64(0))
	testing.expect(t, pre_review_history_stats.Used_Q9)
	testing.expect_value(t, len(pre_review_history.values), 0)
	store.Close_Snapshot(&pre_review_snapshot)

	// Reviews are history records, not a mutable status. Two different keys may
	// reference the same candidate; after a reopen their durable IDs establish
	// a deterministic event order.
	review_writer, review_begin_error := store.Begin_Operational(&instance)
	testing.expect_value(t, review_begin_error, store.Error.None)
	first_review, first_review_created, first_review_error := store.Apply_Review(&review_writer, {
		Key = "public-reader-review-approve", Candidate_Graph = candidate_graph, Canonical_Graph = rdf.iri("urn:odin:skos-ingest:canonical:public-api"),
		Action = .Approve, Reviewed_At = "2026-07-28T00:00:00Z", Candidate_Memberships = []u64{membership}, Evidence_Links = []u64{link}, Canonical_Facts = []rdf.Triple{fact},
	})
	testing.expect_value(t, first_review_error, store.Error.None)
	testing.expect(t, first_review_created && first_review != 0)
	first_review_generation, first_review_commit_error := store.Commit(&review_writer)
	testing.expect_value(t, first_review_commit_error, store.Error.None)
	testing.expect_value(t, first_review_generation, u64(2))

	second_review_writer, second_review_begin_error := store.Begin_Operational(&instance)
	testing.expect_value(t, second_review_begin_error, store.Error.None)
	second_review, second_review_created, second_review_error := store.Apply_Review(&second_review_writer, {
		Key = "public-reader-review-relate", Candidate_Graph = candidate_graph, Canonical_Graph = rdf.iri("urn:odin:skos-ingest:canonical:public-api"),
		Action = .Relate, Reviewed_At = "2026-07-28T00:01:00Z", Candidate_Memberships = []u64{membership}, Evidence_Links = []u64{link},
	})
	testing.expect_value(t, second_review_error, store.Error.None)
	testing.expect(t, second_review_created && second_review > first_review)
	second_review_generation, second_review_commit_error := store.Commit(&second_review_writer)
	testing.expect_value(t, second_review_commit_error, store.Error.None)
	testing.expect_value(t, second_review_generation, u64(3))

	// A malformed source identity is rejected before it changes the staged
	// transaction. The importer is required to abort, leaving Generation 1 as
	// the only visible state.
	invalid_writer, invalid_begin_error := store.Begin_Operational(&instance)
	testing.expect_value(t, invalid_begin_error, store.Error.None)
	invalid_admission := admission
	invalid_admission.Digest = {}
	_, _, _, invalid_error := store.Admit_Document_Version(&invalid_writer, invalid_admission)
	testing.expect_value(t, invalid_error, store.Error.Invalid_Document)
	store.Abort(&invalid_writer)
	status, status_error := store.Get_Status(&instance)
	testing.expect_value(t, status_error, store.Error.None)
	testing.expect_value(t, status.Format_Major, u16(1))
	testing.expect_value(t, status.Format_Minor, u16(0))
	testing.expect(t, status.Operational_Ledger)
	testing.expect_value(t, status.Generation, u64(3))

	close_error := store.Close(&instance)
	testing.expect_value(t, close_error, store.Error.None)
	reopened, open_error := store.Open(root)
	testing.expect_value(t, open_error, store.Error.None)
	instance = reopened
	snapshot, snapshot_error := store.Open_Snapshot(&instance)
	testing.expect_value(t, snapshot_error, store.Error.None)
	defer store.Close_Snapshot(&snapshot)
	count := Count{}
	_, scan_error := store.Scan(&snapshot, {
		Graph_Mode = .Named, Graph = candidate_graph, Has_Predicate = true, Predicate = fact.predicate,
	}, count_quad, &count)
	testing.expect_value(t, scan_error, store.Error.None)
	testing.expect_value(t, count.value, 1)
	post_reopen_rows := Candidate_Evidence_Collector{values = make([dynamic]store.Candidate_Evidence_Row)}
	defer delete(post_reopen_rows.values)
	post_reopen_stats, post_reopen_error := store.Scan_Candidate_Subject_Evidence(&snapshot, candidate_graph, fact.subject, collect_candidate_evidence, &post_reopen_rows)
	testing.expect_value(t, post_reopen_error, store.Error.None)
	testing.expect_value(t, post_reopen_stats.Emitted, u64(1))
	testing.expect(t, post_reopen_stats.Used_Q9)
	testing.expect_value(t, len(post_reopen_rows.values), 1)
	testing.expect_value(t, post_reopen_rows.values[0].Membership, membership)
	testing.expect_value(t, post_reopen_rows.values[0].Evidence_Link, link)
	membership_history := Review_Event_Collector{values = make([dynamic]store.Review_Event)}
	defer delete(membership_history.values)
	membership_history_stats, membership_history_error := store.Review_History_For_Membership(&snapshot, membership, collect_review_event, &membership_history)
	testing.expect_value(t, membership_history_error, store.Error.None)
	testing.expect_value(t, membership_history_stats.Emitted, u64(2))
	testing.expect(t, membership_history_stats.Used_Q9)
	testing.expect_value(t, len(membership_history.values), 2)
	testing.expect_value(t, membership_history.values[0].Review, first_review)
	testing.expect_value(t, membership_history.values[0].Action, store.Review_Action.Approve)
	testing.expect_value(t, membership_history.values[1].Review, second_review)
	testing.expect_value(t, membership_history.values[1].Action, store.Review_Action.Relate)
	evidence_history := Review_Event_Collector{values = make([dynamic]store.Review_Event)}
	defer delete(evidence_history.values)
	evidence_history_stats, evidence_history_error := store.Review_History_For_Evidence_Link(&snapshot, link, collect_review_event, &evidence_history)
	testing.expect_value(t, evidence_history_error, store.Error.None)
	testing.expect_value(t, evidence_history_stats.Emitted, u64(2))
	testing.expect(t, evidence_history_stats.Used_Q9)
	testing.expect_value(t, len(evidence_history.values), 2)
	invalid_reader_rows := Candidate_Evidence_Collector{values = make([dynamic]store.Candidate_Evidence_Row)}
	defer delete(invalid_reader_rows.values)
	_, invalid_reader_error := store.Scan_Candidate_Subject_Evidence(&snapshot, rdf.literal("not-a-graph"), fact.subject, collect_candidate_evidence, &invalid_reader_rows)
	testing.expect_value(t, invalid_reader_error, store.Error.Invalid_Pattern)
	_, invalid_history_error := store.Review_History_For_Membership(&snapshot, 0, collect_review_event, &membership_history)
	testing.expect_value(t, invalid_history_error, store.Error.Invalid_Review)
}
