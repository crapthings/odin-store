// odin-store-rdf-measure computes the reproducible denominator for storage
// amplification: strict RDF 1.1 N-Quads bytes emitted from the authoritative
// Membership closure of one verified Snapshot. It intentionally does not
// serialize or retain an export file.
package main

import "core:fmt"
import "core:os"
import "core:strings"
import rdf "odin-rdf:rdf"
import nquads "odin-rdf:rdf/nquads"
import store "../../native"

Measure_State :: struct {
	quads:        u64,
	nquads_bytes: u64,
	write_error:  nquads.Write_Error,
}

count_nquads :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Measure_State)data
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	if write_error := nquads.write_quad(&builder, quad); write_error != .None {
		state.write_error = write_error
		return false
	}
	state.quads += 1
	state.nquads_bytes += u64(len(strings.to_string(builder)))
	return true
}

usage :: proc() {
	fmt.eprintln("usage: odin-store-rdf-measure STORE_PATH")
}

main :: proc() {
	if len(os.args) != 2 { usage(); return }
	instance, open_error := store.open(os.args[1])
	if open_error != .None { fmt.eprintln("odin-store-rdf-measure:", store.error_message(open_error)); return }
	defer store.close(&instance)
	view, snapshot_error := store.snapshot(&instance)
	if snapshot_error != .None { fmt.eprintln("odin-store-rdf-measure:", store.error_message(snapshot_error)); return }
	defer store.destroy_snapshot(&view)
	status, status_error := store.snapshot_status(&view)
	if status_error != .None { fmt.eprintln("odin-store-rdf-measure:", store.error_message(status_error)); return }
	state: Measure_State
	_, scan_error := store.scan_authoritative(&view, {Graph_Mode = .Any}, count_nquads, &state)
	if scan_error != .None { fmt.eprintln("odin-store-rdf-measure:", store.error_message(scan_error)); return }
	if state.write_error != .None { fmt.eprintln("odin-store-rdf-measure: cannot serialize strict N-Quads:", nquads.write_error_message(state.write_error)); return }
	fmt.printf("{{\"generation\":%d,\"dataset_quads\":%d,\"canonical_nquads_bytes\":%d}}\n", status.Generation, state.quads, state.nquads_bytes)
}
