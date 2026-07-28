// Measure the persisted S6 Q6/Q7 operational indexes.  Q1–Q5 remain in the
// manifest-backed custom_view benchmark; this command deliberately does not
// replace those RDF scans with a ledger traversal.
package main

import "core:crypto/hash"
import "core:fmt"
import "core:os"
import "core:time"
import store "../../native"

Q6_Q7_GENERATOR_SEED :: "odin-store-lab-v1"
Q6_Q7_PROFILE_VERSION :: "skos-example-v1"
Q6_Q7_EXTRACTOR_CONFIG :: "fixture-config-v1"

Operational_Benchmark_Session :: struct {
	instance: store.Store,
	snapshot: store.Snapshot,
	valid: bool,
}

Q6_Probe :: struct {
	count:       u64,
	first_chunk: u64,
}

usage :: proc() {
	fmt.eprintln("usage: odin-store-operational-bench <once|warm> STORE_PATH [query-id|document-index] [repetitions]")
	fmt.eprintln("  once PATH q6|q7 DOCUMENT_INDEX")
	fmt.eprintln("  warm PATH DOCUMENT_INDEX REPETITIONS")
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

document_digest :: proc(document: int) -> [32]byte {
	result: [32]byte
	bytes := fmt.tprintf("Odin store lab %s document %08d. It is deterministic synthetic source content for index measurement.\n", Q6_Q7_GENERATOR_SEED, document)
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, bytes, result[:])
	return result
}

config_digest :: proc() -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, Q6_Q7_EXTRACTOR_CONFIG, result[:])
	return result
}

collect_q6 :: proc(value: store.Operational_Document_Attempt, data: rawptr) -> bool {
	probe := cast(^Q6_Probe)data
	probe.count += 1
	if probe.first_chunk == 0 do probe.first_chunk = value.Chunk
	return true
}

init_session :: proc(session: ^Operational_Benchmark_Session, root: string) -> store.Error {
	if session == nil do return .Invalid_Transaction
	session^ = {}
	instance, open_error := store.open(root)
	if open_error != .None do return open_error
	session.instance = instance
	snapshot, snapshot_error := store.snapshot(&session.instance)
	if snapshot_error != .None { store.close(&session.instance); session^ = {}; return snapshot_error }
	session.snapshot = snapshot
	status, status_error := store.snapshot_status(&session.snapshot)
	if status_error != .None || !status.Operational_Ledger {
		store.destroy_snapshot(&session.snapshot)
		store.close(&session.instance)
		session^ = {}
		return status_error != .None ? status_error : .Unsupported_Format
	}
	session.valid = true
	return .None
}

destroy_session :: proc(session: ^Operational_Benchmark_Session) {
	if session == nil || !session.valid do return
	store.destroy_snapshot(&session.snapshot)
	store.close(&session.instance)
	session^ = {}
}

resolve_q7_probe :: proc(session: ^Operational_Benchmark_Session, document: int) -> (Q6_Probe, store.Error) {
	if session == nil || !session.valid || document < 0 do return {}, .Invalid_Transaction
	probe: Q6_Probe
	_, q6_error := store.q6_document_attempts(&session.snapshot, document_digest(document), collect_q6, &probe)
	if q6_error != .None || probe.count == 0 || probe.first_chunk == 0 do return {}, q6_error != .None ? q6_error : .Corruption
	return probe, .None
}

run_q6 :: proc(session: ^Operational_Benchmark_Session, document: int) -> (elapsed: f64, count: u64, error: store.Error) {
	if session == nil || !session.valid || document < 0 do return 0, 0, .Invalid_Transaction
	probe: Q6_Probe
	started := time.tick_now()
	_, q6_error := store.q6_document_attempts(&session.snapshot, document_digest(document), collect_q6, &probe)
	if q6_error != .None do return 0, 0, q6_error
	if probe.count == 0 do return 0, 0, .Corruption
	return time.duration_milliseconds(time.tick_diff(started, time.tick_now())), probe.count, .None
}

run_q7 :: proc(session: ^Operational_Benchmark_Session, probe: Q6_Probe) -> (elapsed: f64, count: u64, error: store.Error) {
	if session == nil || !session.valid || probe.first_chunk == 0 do return 0, 0, .Invalid_Transaction
	started := time.tick_now()
	_, found, q7_error := store.q7_attempt(&session.snapshot, probe.first_chunk, Q6_Q7_PROFILE_VERSION, config_digest())
	if q7_error != .None do return 0, 0, q7_error
	if !found do return 0, 0, .Corruption
	return time.duration_milliseconds(time.tick_diff(started, time.tick_now())), 1, .None
}

run_once :: proc(root, query: string, document: int) -> (elapsed: f64, count: u64, error: store.Error) {
	if query != "q6" && query != "q7" do return 0, 0, .Invalid_Pattern
	started := time.tick_now()
	session: Operational_Benchmark_Session
	if session_error := init_session(&session, root); session_error != .None do return 0, 0, session_error
	defer destroy_session(&session)
	if query == "q6" {
		_, run_count, run_error := run_q6(&session, document)
		return time.duration_milliseconds(time.tick_diff(started, time.tick_now())), run_count, run_error
	}
	// The Q7 key contains an opaque chunk ID. Fresh Q7 measurements therefore
	// declare this Q6 probe-resolution setup as part of their cold-path cost;
	// warm measurements resolve it once outside all timed samples below.
	probe, probe_error := resolve_q7_probe(&session, document)
	if probe_error != .None do return 0, 0, probe_error
	_, run_count, run_error := run_q7(&session, probe)
	return time.duration_milliseconds(time.tick_diff(started, time.tick_now())), run_count, run_error
}

emit :: proc(query: string, elapsed: f64, count: u64) {
	fmt.printf("{{\"query_id\":\"%s\",\"elapsed_ms\":%.6f,\"result_count\":%d}}\n", query, elapsed, count)
}

main :: proc() {
	if len(os.args) < 2 { usage(); return }
	mode := os.args[1]
	if mode == "once" {
		if len(os.args) != 5 { usage(); return }
		document, document_ok := parse_positive(os.args[4])
		if !document_ok && os.args[4] != "0" { usage(); return }
		elapsed, count, run_error := run_once(os.args[2], os.args[3], document)
		if run_error != .None { fmt.eprintln("odin-store-operational-bench:", store.error_message(run_error)); os.exit(1) }
		emit(os.args[3], elapsed, count)
		return
	}
	if mode == "warm" {
		if len(os.args) != 5 { usage(); return }
		document, document_ok := parse_positive(os.args[3])
		repetitions, repetitions_ok := parse_positive(os.args[4])
		if !document_ok && os.args[3] != "0" || !repetitions_ok { usage(); return }
		session: Operational_Benchmark_Session
		if session_error := init_session(&session, os.args[2]); session_error != .None { fmt.eprintln("odin-store-operational-bench:", store.error_message(session_error)); os.exit(1) }
		defer destroy_session(&session)
		probe, probe_error := resolve_q7_probe(&session, document)
		if probe_error != .None { fmt.eprintln("odin-store-operational-bench:", store.error_message(probe_error)); os.exit(1) }
		for _ in 0..<repetitions {
			elapsed, count, q6_error := run_q6(&session, document)
			if q6_error != .None { fmt.eprintln("odin-store-operational-bench:", store.error_message(q6_error)); os.exit(1) }
			emit("q6", elapsed, count)
		}
		for _ in 0..<repetitions {
			elapsed, count, q7_error := run_q7(&session, probe)
			if q7_error != .None { fmt.eprintln("odin-store-operational-bench:", store.error_message(q7_error)); os.exit(1) }
			emit("q7", elapsed, count)
		}
		return
	}
	usage()
}
