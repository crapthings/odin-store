// odin-store-rdf-bench measures the RDF Q1–Q5 portion of the accepted local
// workload through the real manifest-backed Snapshot -> custom_view adapter.
// It deliberately does not claim Q6–Q8: operational document indexes are a
// later storage slice, not a hidden RDF scan substitute.
package main

import "core:fmt"
import "core:os"
import "core:time"
import rdf "odin-rdf:rdf"
import sparql "odin-sparql:sparql"
import sparql_dataset "odin-sparql:sparql/dataset"
import sparql_engine "odin-sparql:sparql/engine"
import store "../../native"

Count_State :: struct { count: u64 }

Phase_Profile :: struct {
	open_ms:       f64,
	verified_open: store.Verified_Open_Profile,
	snapshot_ms:   f64,
	adapter_ms:    f64,
	view_ms:       f64,
	scan_ms:       f64,
	result_count:  u64,
}

Benchmark_Session :: struct {
	instance: store.Store,
	snapshot: store.Snapshot,
	adapter:  store.Sparql_Adapter,
	view:     sparql_dataset.View,
	valid:    bool,
}

count_sink :: proc(_: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Count_State)data
	state.count += 1
	return true
}

parse_positive :: proc(value: string) -> (int, bool) {
	result: int
	if len(value) == 0 do return 0, false
	for character in value {
		if character < '0' || character > '9' || result > (max(int) - int(character - '0')) / 10 do return 0, false
		result = result * 10 + int(character - '0')
	}
	return result, result > 0
}

usage :: proc() {
	fmt.eprintln("usage: odin-store-rdf-bench <once|warm|profile> STORE_PATH [query-id|document-index] chunks-per-document label-cardinality [repetitions]")
	fmt.eprintln("  once PATH q1..q5 DOCUMENT_INDEX CHUNKS LABELS")
	fmt.eprintln("  warm PATH DOCUMENT_INDEX CHUNKS LABELS REPETITIONS")
	fmt.eprintln("  profile PATH q1..q5 DOCUMENT_INDEX CHUNKS LABELS")
	fmt.eprintln("  compare PATH DOCUMENT_INDEX CHUNKS LABELS")
}

label_for :: proc(document, chunk, cardinality: int) -> string {
	return fmt.tprintf("concept-%06d", (document * 17 + chunk) % cardinality)
}

pattern_for :: proc(query_id: string, document, chunks_per_document, label_cardinality: int) -> (sparql_dataset.Quad_Pattern, bool) {
	if document < 0 || chunks_per_document <= 0 || label_cardinality <= 0 do return {}, false
	canonical_graph := rdf.iri("urn:odin:lab:main")
	run_graph := rdf.iri(fmt.tprintf("urn:odin:lab:run:%d:v:1", document))
	canonical := rdf.iri(fmt.tprintf("urn:odin:lab:canonical:%d", document))
	chunk := rdf.iri(fmt.tprintf("urn:odin:lab:chunk:%d:v:1:0", document))
	rdf_type := rdf.iri("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
	skos_concept := rdf.iri("http://www.w3.org/2004/02/skos/core#Concept")
	pref_label := rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	label := rdf.language_literal(label_for(document, 0, label_cardinality), "zh")
	switch query_id {
	case "q1": return {Graph_Mode = .Named, Graph = run_graph, Has_Predicate = true, Predicate = rdf_type, Has_Object = true, Object = skos_concept}, true
	case "q2": return {Graph_Mode = .Named, Graph = canonical_graph, Has_Subject = true, Subject = canonical}, true
	case "q3": return {Graph_Mode = .Named, Graph = run_graph, Has_Object = true, Object = chunk}, true
	case "q4": return {Graph_Mode = .Named, Graph = run_graph}, true
	case "q5": return {Graph_Mode = .Any_Named, Has_Predicate = true, Predicate = pref_label, Has_Object = true, Object = label}, true
	case: return {}, false
	}
}

// These are intentionally the human-readable SPARQL forms of the same Q1–Q5
// patterns above. compare exercises parser + algebra + custom_view routing and
// fails if either it or the narrow direct scan observes different cardinality.
query_text_for :: proc(query_id: string, document, chunks_per_document, label_cardinality: int) -> (string, bool) {
	if document < 0 || chunks_per_document <= 0 || label_cardinality <= 0 do return "", false
	run_graph := fmt.tprintf("urn:odin:lab:run:%d:v:1", document)
	canonical := fmt.tprintf("urn:odin:lab:canonical:%d", document)
	chunk := fmt.tprintf("urn:odin:lab:chunk:%d:v:1:0", document)
	label := label_for(document, 0, label_cardinality)
	switch query_id {
	case "q1": return fmt.tprintf("SELECT ?candidate WHERE {{ GRAPH <%s> {{ ?candidate <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <http://www.w3.org/2004/02/skos/core#Concept> }} }}", run_graph), true
	case "q2": return fmt.tprintf("SELECT ?predicate ?object WHERE {{ GRAPH <urn:odin:lab:main> {{ <%s> ?predicate ?object }} }}", canonical), true
	case "q3": return fmt.tprintf("SELECT ?candidate ?predicate WHERE {{ GRAPH <%s> {{ ?candidate ?predicate <%s> }} }}", run_graph, chunk), true
	case "q4": return fmt.tprintf("SELECT ?subject ?predicate ?object WHERE {{ GRAPH <%s> {{ ?subject ?predicate ?object }} }}", run_graph), true
	case "q5": return fmt.tprintf("SELECT ?resource ?graph WHERE {{ GRAPH ?graph {{ ?resource <http://www.w3.org/2004/02/skos/core#prefLabel> \"%s\"@zh }} }}", label), true
	case: return "", false
	}
}

// Initialize in caller-owned storage. Both the adapter and custom View borrow
// the Snapshot and adapter fields, so returning a populated session by value
// would leave those borrowed pointers aimed at a dead stack copy.
init_session :: proc(session: ^Benchmark_Session, root: string) -> store.Error {
	if session == nil do return .Invalid_Transaction
	session^ = {}
	instance, open_error := store.open(root)
	if open_error != .None do return open_error
	session.instance = instance
	snapshot, snapshot_error := store.snapshot(&session.instance)
	if snapshot_error != .None { store.close(&session.instance); session^ = {}; return snapshot_error }
	session.snapshot = snapshot
	if adapter_error := store.init_sparql_persisted_snapshot(&session.adapter, &session.snapshot); adapter_error != .None {
		store.destroy_snapshot(&session.snapshot)
		store.close(&session.instance)
		session^ = {}
		return adapter_error
	}
	view, view_error := store.as_sparql_view(&session.adapter)
	if view_error != .None {
		store.destroy_sparql_adapter(&session.adapter)
		store.destroy_snapshot(&session.snapshot)
		store.close(&session.instance)
		session^ = {}
		return view_error
	}
	session.view = view
	session.valid = true
	return .None
}

destroy_session :: proc(session: ^Benchmark_Session) {
	if session == nil || !session.valid do return
	store.destroy_sparql_adapter(&session.adapter)
	store.destroy_snapshot(&session.snapshot)
	store.close(&session.instance)
	session^ = {}
}

run_session :: proc(session: ^Benchmark_Session, query_id: string, document, chunks_per_document, label_cardinality: int) -> (elapsed: f64, count: u64, error: store.Error) {
	if session == nil || !session.valid do return 0, 0, .Invalid_Transaction
	pattern, pattern_ok := pattern_for(query_id, document, chunks_per_document, label_cardinality)
	if !pattern_ok do return 0, 0, .Invalid_Pattern
	state: Count_State
	started := time.tick_now()
	if scan_error := sparql_dataset.scan(session.view, pattern, count_sink, &state); scan_error != .None do return 0, 0, .Invalid_Projection
	return time.duration_milliseconds(time.tick_diff(started, time.tick_now())), state.count, .None
}

run_sparql_session :: proc(session: ^Benchmark_Session, query_id: string, document, chunks_per_document, label_cardinality: int) -> (u64, store.Error) {
	if session == nil || !session.valid do return 0, .Invalid_Transaction
	query_text, text_ok := query_text_for(query_id, document, chunks_per_document, label_cardinality)
	if !text_ok do return 0, .Invalid_Pattern
	query, parse_error := sparql.Parse(query_text)
	defer sparql.Destroy(&query)
	if sparql.Parse_Error_Code(parse_error) != .None {
		fmt.eprintln("odin-store-rdf-bench: cannot parse benchmark query", query_id, query_text)
		return 0, .Invalid_Pattern
	}
	result, execute_error := sparql_engine.execute(&query, session.view, {Max_Solutions = 4_096, Max_Numeric_Digits = 32})
	defer sparql_engine.destroy(&result)
	if execute_error != .None do return 0, .Invalid_Projection
	return u64(sparql_engine.Row_Count(&result)), .None
}

run_once :: proc(root, query_id: string, document, chunks_per_document, label_cardinality: int) -> (elapsed: f64, count: u64, error: store.Error) {
	session: Benchmark_Session
	started := time.tick_now()
	if session_error := init_session(&session, root); session_error != .None do return 0, 0, session_error
	defer destroy_session(&session)
	_, scan_count, scan_error := run_session(&session, query_id, document, chunks_per_document, label_cardinality)
	if scan_error != .None do return 0, 0, scan_error
	// Fresh samples deliberately include open, manifest verification, Snapshot
	// cloning, adapter construction, and one scan. Warm samples below time only
	// the scan while keeping this exact Snapshot and custom_view alive.
	return time.duration_milliseconds(time.tick_diff(started, time.tick_now())), scan_count, .None
}

// profile_once retains the exact fresh `once` setup, but reports its phases
// separately. It is a diagnostic for verified-open scalability; it does not
// alter the full closure verification performed by store.open.
profile_once :: proc(root, query_id: string, document, chunks_per_document, label_cardinality: int) -> (profile: Phase_Profile, error: store.Error) {
	if _, pattern_ok := pattern_for(query_id, document, chunks_per_document, label_cardinality); !pattern_ok do return {}, .Invalid_Pattern
	session: Benchmark_Session
	started := time.tick_now()
	instance, open_error := store.open(root)
	profile.open_ms = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	if open_error != .None do return {}, open_error
	session.instance = instance
	verified_open, verified_open_error := store.verified_open_profile(&session.instance)
	if verified_open_error != .None { store.close(&session.instance); return {}, verified_open_error }
	profile.verified_open = verified_open

	started = time.tick_now()
	snapshot, snapshot_error := store.snapshot(&session.instance)
	profile.snapshot_ms = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	if snapshot_error != .None { store.close(&session.instance); return {}, snapshot_error }
	session.snapshot = snapshot

	started = time.tick_now()
	adapter_error := store.init_sparql_persisted_snapshot(&session.adapter, &session.snapshot)
	profile.adapter_ms = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	if adapter_error != .None {
		store.destroy_snapshot(&session.snapshot)
		store.close(&session.instance)
		return {}, adapter_error
	}

	started = time.tick_now()
	view, view_error := store.as_sparql_view(&session.adapter)
	profile.view_ms = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	if view_error != .None {
		store.destroy_sparql_adapter(&session.adapter)
		store.destroy_snapshot(&session.snapshot)
		store.close(&session.instance)
		return {}, view_error
	}
	session.view = view
	session.valid = true
	defer destroy_session(&session)
	profile.scan_ms, profile.result_count, error = run_session(&session, query_id, document, chunks_per_document, label_cardinality)
	return profile, error
}

emit_once :: proc(query_id: string, elapsed: f64, count: u64) {
	fmt.printf("{{\"query_id\":\"%s\",\"elapsed_ms\":%.6f,\"result_count\":%d}}\n", query_id, elapsed, count)
}

emit_profile :: proc(query_id: string, profile: Phase_Profile) {
	open := profile.verified_open
	fmt.printf("{{\"query_id\":\"%s\",\"open_ms\":%.6f,\"open_bootstrap_ms\":%.6f,\"open_manifest_ms\":%.6f,\"open_closure_read_ms\":%.6f,\"open_closure_verify_ms\":%.6f,\"verify_header_manifest_ms\":%.6f,\"verify_extent_integrity_ms\":%.6f,\"verify_extent_integrity_objects\":%d,\"verify_extent_integrity_payload_bytes\":%d,\"verify_extent_integrity_crc_ms\":%.6f,\"verify_extent_integrity_sha256_ms\":%.6f,\"verify_extent_integrity_framing_ms\":%.6f,\"verify_extent_integrity_structural_ms\":%.6f,\"verify_extent_integrity_descriptor_ms\":%.6f,\"verify_semantic_digest_ms\":%.6f,\"verify_dataset_digest_ms\":%.6f,\"verify_ledger_digest_ms\":%.6f,\"verify_semantic_digest_profile\":{{\"dataset_term_text_ms\":%.6f,\"dataset_active_membership_ms\":%.6f,\"dataset_sort_ms\":%.6f,\"dataset_canonical_fragment_ms\":%.6f,\"dataset_hash_update_ms\":%.6f,\"dataset_hash_final_ms\":%.6f,\"ledger_term_text_ms\":%.6f,\"ledger_evidence_key_ms\":%.6f,\"ledger_entry_preparation_ms\":%.6f,\"ledger_sort_ms\":%.6f,\"ledger_canonical_fragment_ms\":%.6f,\"ledger_hash_update_ms\":%.6f,\"ledger_hash_final_ms\":%.6f}},\"verify_semantic_replay_ms\":%.6f,\"verify_projection_validation_ms\":%.6f,\"verify_operational_replay_ms\":%.6f,\"verify_operational_digest_ms\":%.6f,\"verify_operational_index_validation_ms\":%.6f,\"open_semantic_decode_ms\":%.6f,\"open_operational_decode_ms\":%.6f,\"open_operational_index_decode_ms\":%.6f,\"open_projection_decode_ms\":%.6f,\"open_finalize_ms\":%.6f,\"open_total_ms\":%.6f,\"snapshot_ms\":%.6f,\"adapter_ms\":%.6f,\"view_ms\":%.6f,\"scan_ms\":%.6f,\"result_count\":%d}}\n", query_id, profile.open_ms, open.Bootstrap_Millis, open.Manifest_Millis, open.Closure_Read_Millis, open.Closure_Verify_Millis, open.Closure_Header_Manifest_Millis, open.Closure_Extent_Integrity_Millis, open.Closure_Extent_Integrity_Objects, open.Closure_Extent_Integrity_Payload_Bytes, open.Closure_Extent_Integrity_CRC_Millis, open.Closure_Extent_Integrity_SHA256_Millis, open.Closure_Extent_Integrity_Framing_Millis, open.Closure_Extent_Integrity_Structural_Millis, open.Closure_Extent_Integrity_Descriptor_Millis, open.Closure_Semantic_Digest_Millis, open.Closure_Dataset_Digest_Millis, open.Closure_Ledger_Digest_Millis, open.Closure_Dataset_Term_Text_Millis, open.Closure_Dataset_Active_Membership_Millis, open.Closure_Dataset_Sort_Millis, open.Closure_Dataset_Canonical_Fragment_Millis, open.Closure_Dataset_Hash_Update_Millis, open.Closure_Dataset_Hash_Final_Millis, open.Closure_Ledger_Term_Text_Millis, open.Closure_Ledger_Evidence_Key_Millis, open.Closure_Ledger_Entry_Preparation_Millis, open.Closure_Ledger_Sort_Millis, open.Closure_Ledger_Canonical_Fragment_Millis, open.Closure_Ledger_Hash_Update_Millis, open.Closure_Ledger_Hash_Final_Millis, open.Closure_Semantic_Replay_Millis, open.Closure_Projection_Validation_Millis, open.Closure_Operational_Replay_Millis, open.Closure_Operational_Digest_Millis, open.Closure_Operational_Index_Validation_Millis, open.Semantic_Decode_Millis, open.Operational_Decode_Millis, open.Operational_Index_Decode_Millis, open.Projection_Decode_Millis, open.Finalize_Millis, open.Total_Millis, profile.snapshot_ms, profile.adapter_ms, profile.view_ms, profile.scan_ms, profile.result_count)
	fmt.eprintln("odin-store-rdf-bench ledger-canonical-hash", "update_calls=", open.Closure_Ledger_Hash_Update_Calls, "update_bytes=", open.Closure_Ledger_Hash_Update_Bytes)
}

emit_comparison :: proc(query_id: string, scan_count, sparql_count: u64) {
	fmt.printf("{{\"query_id\":\"%s\",\"scan_count\":%d,\"sparql_count\":%d,\"matches\":%t}}\n", query_id, scan_count, sparql_count, scan_count == sparql_count)
}

main :: proc() {
	if len(os.args) < 2 { usage(); return }
	mode := os.args[1]
	if mode == "once" {
		if len(os.args) != 7 { usage(); return }
		document, document_ok := parse_positive(os.args[4])
		chunks, chunks_ok := parse_positive(os.args[5])
		labels, labels_ok := parse_positive(os.args[6])
		if !document_ok && os.args[4] != "0" || !chunks_ok || !labels_ok { usage(); return }
		elapsed, count, run_error := run_once(os.args[2], os.args[3], document, chunks, labels)
		if run_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(run_error)); return }
		emit_once(os.args[3], elapsed, count)
		return
	}
	if mode == "warm" {
		if len(os.args) != 7 { usage(); return }
		document, document_ok := parse_positive(os.args[3])
		chunks, chunks_ok := parse_positive(os.args[4])
		labels, labels_ok := parse_positive(os.args[5])
		repetitions, repetitions_ok := parse_positive(os.args[6])
		if !document_ok && os.args[3] != "0" || !chunks_ok || !labels_ok || !repetitions_ok { usage(); return }
		session: Benchmark_Session
		if session_error := init_session(&session, os.args[2]); session_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(session_error)); return }
		defer destroy_session(&session)
		queries := [5]string{"q1", "q2", "q3", "q4", "q5"}
		for query in queries {
			for _ in 0..<repetitions {
				elapsed, count, run_error := run_session(&session, query, document, chunks, labels)
				if run_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(run_error)); return }
				emit_once(query, elapsed, count)
			}
		}
		return
	}
	if mode == "profile" {
		if len(os.args) != 7 { usage(); return }
		document, document_ok := parse_positive(os.args[4])
		chunks, chunks_ok := parse_positive(os.args[5])
		labels, labels_ok := parse_positive(os.args[6])
		if !document_ok && os.args[4] != "0" || !chunks_ok || !labels_ok { usage(); return }
		profile, profile_error := profile_once(os.args[2], os.args[3], document, chunks, labels)
		if profile_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(profile_error)); os.exit(1) }
		emit_profile(os.args[3], profile)
		return
	}
	if mode == "compare" {
		if len(os.args) != 6 { usage(); return }
		document, document_ok := parse_positive(os.args[3])
		chunks, chunks_ok := parse_positive(os.args[4])
		labels, labels_ok := parse_positive(os.args[5])
		if !document_ok && os.args[3] != "0" || !chunks_ok || !labels_ok { usage(); return }
		session: Benchmark_Session
		if session_error := init_session(&session, os.args[2]); session_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(session_error)); return }
		defer destroy_session(&session)
		queries := [5]string{"q1", "q2", "q3", "q4", "q5"}
		for query in queries {
			_, scan_count, scan_error := run_session(&session, query, document, chunks, labels)
			if scan_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(scan_error)); return }
			sparql_count, sparql_error := run_sparql_session(&session, query, document, chunks, labels)
			if sparql_error != .None { fmt.eprintln("odin-store-rdf-bench:", store.error_message(sparql_error)); return }
			emit_comparison(query, scan_count, sparql_count)
			if scan_count != sparql_count do os.exit(1)
		}
		return
	}
	usage()
}
