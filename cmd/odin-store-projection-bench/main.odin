// Exploratory S5 runner. It is intentionally small and local: it reports
// candidate counts and scan time for the fixed Q1–Q5 shapes, but is not an R1
// benchmark or a public performance claim.
package main

import "core:fmt"
import "core:os"
import "core:time"
import rdf "odin-rdf:rdf"
import store "../../native"

ITEM_COUNT :: 250

Count_State :: struct { count: u64 }
Run_Result :: struct { candidates, emitted: u64, milliseconds: f64 }

count_sink :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Count_State)data
	state.count += 1
	return true
}

fatal :: proc(message: string, code: store.Error) {
	fmt.eprintln(message, store.error_message(code))
	os.exit(1)
}

run_authoritative :: proc(view: ^store.Snapshot, pattern: store.Scan_Pattern) -> Run_Result {
	state: Count_State
	start := time.tick_now()
	statistics, scan_error := store.scan_authoritative(view, pattern, count_sink, &state)
	if scan_error != .None do fatal("authoritative scan failed:", scan_error)
	return {candidates = statistics.Candidates, emitted = state.count, milliseconds = time.duration_milliseconds(time.tick_diff(start, time.tick_now()))}
}

run_gspo :: proc(view: ^store.Snapshot, projection: ^store.GSPO_Projection, pattern: store.Scan_Pattern) -> Run_Result {
	state: Count_State
	start := time.tick_now()
	statistics, scan_error := store.scan_gspo(view, projection, pattern, count_sink, &state)
	if scan_error != .None do fatal("GSPO scan failed:", scan_error)
	return {candidates = statistics.Candidates, emitted = state.count, milliseconds = time.duration_milliseconds(time.tick_diff(start, time.tick_now()))}
}

run_gosp :: proc(view: ^store.Snapshot, projection: ^store.GOSP_Projection, pattern: store.Scan_Pattern) -> Run_Result {
	state: Count_State
	start := time.tick_now()
	statistics, scan_error := store.scan_gosp(view, projection, pattern, count_sink, &state)
	if scan_error != .None do fatal("GOSP scan failed:", scan_error)
	return {candidates = statistics.Candidates, emitted = state.count, milliseconds = time.duration_milliseconds(time.tick_diff(start, time.tick_now()))}
}

run_gpos :: proc(view: ^store.Snapshot, projection: ^store.GPOS_Projection, pattern: store.Scan_Pattern) -> Run_Result {
	state: Count_State
	start := time.tick_now()
	statistics, scan_error := store.scan_gpos(view, projection, pattern, count_sink, &state)
	if scan_error != .None do fatal("GPOS scan failed:", scan_error)
	return {candidates = statistics.Candidates, emitted = state.count, milliseconds = time.duration_milliseconds(time.tick_diff(start, time.tick_now()))}
}

run_posg :: proc(view: ^store.Snapshot, projection: ^store.POSG_Projection, pattern: store.Scan_Pattern) -> Run_Result {
	state: Count_State
	start := time.tick_now()
	statistics, scan_error := store.scan_posg(view, projection, pattern, count_sink, &state)
	if scan_error != .None do fatal("POSG scan failed:", scan_error)
	return {candidates = statistics.Candidates, emitted = state.count, milliseconds = time.duration_milliseconds(time.tick_diff(start, time.tick_now()))}
}

report :: proc(name, path: string, authoritative, projected: Run_Result) {
	if authoritative.emitted != projected.emitted {
		fmt.eprintf("%s %s result mismatch: %d != %d\n", name, path, authoritative.emitted, projected.emitted)
		os.exit(1)
	}
	fmt.printf("%-2s %-13s candidates %4d -> %4d, results %4d, %.3f ms -> %.3f ms\n", name, path, authoritative.candidates, projected.candidates, projected.emitted, authoritative.milliseconds, projected.milliseconds)
}

main :: proc() {
	workspace, workspace_error := os.make_directory_temp("/private/tmp", "odin-store-projection-bench-", context.allocator)
	if workspace_error != nil { fmt.eprintln("cannot create benchmark workspace"); return }
	defer {
		_ = os.remove_all(workspace)
		delete(workspace)
	}
	root, root_error := os.join_path({workspace, "knowledge.odin-store"}, context.allocator)
	if root_error != nil { fmt.eprintln("cannot allocate benchmark path"); return }
	defer delete(root)
	instance, create_error := store.create(root)
	if create_error != .None { fatal("cannot create store:", create_error); return }
	defer store.close(&instance)

	canonical, candidate := rdf.iri("urn:bench:canonical"), rdf.iri("urn:bench:candidate")
	type, label, parent := rdf.iri("urn:bench:type"), rdf.iri("urn:bench:label"), rdf.iri("urn:bench:parent")
	root_resource, candidate_type := rdf.iri("urn:bench:root"), rdf.iri("urn:bench:Candidate")
	tx, begin_error := store.begin(&instance)
	if begin_error != .None { fatal("cannot begin benchmark transaction:", begin_error); return }
	for index in 0..<ITEM_COUNT {
		resource := rdf.iri(fmt.tprintf("urn:bench:resource:%d", index))
		type_value := rdf.iri(fmt.tprintf("urn:bench:Type:%d", index % 10))
		label_value := rdf.literal(fmt.tprintf("label-%d", index % 10))
		triples := [5]struct { graph: rdf.Term, triple: rdf.Triple }{
			{canonical, {subject = resource, predicate = type, object = type_value}},
			{canonical, {subject = resource, predicate = label, object = label_value}},
			{canonical, {subject = resource, predicate = parent, object = root_resource}},
			{candidate, {subject = resource, predicate = type, object = candidate_type}},
			{candidate, {subject = resource, predicate = label, object = label_value}},
		}
		for entry in triples {
			_, assert_error := store.assert(&tx, true, entry.graph, entry.triple)
			if assert_error != .None { store.abort(&tx); fatal("cannot admit benchmark quad:", assert_error); return }
		}
	}
	if _, commit_error := store.commit(&tx); commit_error != .None { fatal("cannot commit benchmark data:", commit_error); return }
	view, snapshot_error := store.snapshot(&instance)
	if snapshot_error != .None { fatal("cannot snapshot benchmark data:", snapshot_error); return }
	defer store.destroy_snapshot(&view)
	by_subject, gspo_error := store.rebuild_gspo(&view)
	if gspo_error != .None { fatal("cannot build GSPO:", gspo_error); return }
	defer store.destroy_gspo(&by_subject)
	by_object, gosp_error := store.rebuild_gosp(&view)
	if gosp_error != .None { fatal("cannot build GOSP:", gosp_error); return }
	defer store.destroy_gosp(&by_object)
	by_predicate, gpos_error := store.rebuild_gpos(&view)
	if gpos_error != .None { fatal("cannot build GPOS:", gpos_error); return }
	defer store.destroy_gpos(&by_predicate)
	by_label, posg_error := store.rebuild_posg(&view)
	if posg_error != .None { fatal("cannot build POSG:", posg_error); return }
	defer store.destroy_posg(&by_label)

	q1 := store.Scan_Pattern{Graph_Mode = .Named, Graph = canonical, Has_Predicate = true, Predicate = type}
	q2 := store.Scan_Pattern{Graph_Mode = .Named, Graph = canonical, Has_Subject = true, Subject = rdf.iri("urn:bench:resource:17")}
	q3 := store.Scan_Pattern{Graph_Mode = .Named, Graph = canonical, Has_Object = true, Object = root_resource}
	q4 := store.Scan_Pattern{Graph_Mode = .Named, Graph = candidate}
	q5 := store.Scan_Pattern{Graph_Mode = .Any, Has_Predicate = true, Predicate = label, Has_Object = true, Object = rdf.literal("label-7")}

	fmt.printf("exploratory S5 Q1–Q5: %d items, %d active quads\n", ITEM_COUNT, len(by_subject.entries))
	report("Q1", "GPOS", run_authoritative(&view, q1), run_gpos(&view, &by_predicate, q1))
	report("Q2", "GSPO", run_authoritative(&view, q2), run_gspo(&view, &by_subject, q2))
	report("Q3", "GOSP", run_authoritative(&view, q3), run_gosp(&view, &by_object, q3))
	report("Q4", "GSPO", run_authoritative(&view, q4), run_gspo(&view, &by_subject, q4))
	report("Q5", "POSG", run_authoritative(&view, q5), run_posg(&view, &by_label, q5))
}
