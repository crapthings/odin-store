// odin-store-reclaim performs the explicitly retained, local physical reclaim
// slice. It never compacts semantic values and does not touch staging or
// unknown files.
package main

import "core:fmt"
import "core:os"
import "core:strconv"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-reclaim STORE_PATH KEEP_PREVIOUS_GENERATIONS")
	fmt.eprintln("       odin-store-reclaim crash CRASH-POINT STORE_PATH KEEP_PREVIOUS_GENERATIONS")
	fmt.eprintln("       odin-store-reclaim fault FAULT-POINT STORE_PATH KEEP_PREVIOUS_GENERATIONS")
}

hex_digest :: proc(value: [32]byte) -> [64]byte {
	result: [64]byte
	hex := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = hex[byte_value >> 4]
		result[index * 2 + 1] = hex[byte_value & 0x0f]
	}
	return result
}

main :: proc() {
	if len(os.args) != 3 && !(len(os.args) == 5 && (os.args[1] == "crash" || os.args[1] == "fault")) { usage(); return }
	path := len(os.args) == 5 ? os.args[3] : os.args[1]
	keep_text := len(os.args) == 5 ? os.args[4] : os.args[2]
	if len(os.args) == 5 {
		point_error := os.args[1] == "crash" ? store.set_harness_crash_point(os.args[2]) : store.set_harness_reclaim_fault(os.args[2])
		if point_error != .None {
			fmt.eprintln("odin-store-reclaim:", store.error_message(point_error))
			os.exit(1)
		}
	}
	keep, keep_ok := strconv.parse_u64_of_base(keep_text, 10)
	if !keep_ok { usage(); return }
	report, reclaim_error := store.reclaim(path, {Retain_Previous_Generations = keep})
	if reclaim_error != .None {
		fmt.eprintln("odin-store-reclaim:", store.error_message(reclaim_error))
		os.exit(1)
	}
	dataset, ledger, operational := hex_digest(report.Dataset_Digest), hex_digest(report.Ledger_Digest), hex_digest(report.Operational_Digest)
	fmt.println("verified=true")
	fmt.println("generation=", report.Generation)
	fmt.println("retained-closures=", report.Retained_Closures)
	fmt.println("extent-candidates=", report.Extent_Candidates)
	fmt.println("manifest-candidates=", report.Manifest_Candidates)
	fmt.println("extents-removed=", report.Extents_Removed)
	fmt.println("manifests-removed=", report.Manifests_Removed)
	fmt.println("bytes-removed=", report.Bytes_Removed)
	fmt.println("unknown-entries-skipped=", report.Unknown_Entries_Skipped)
	fmt.println("dataset-sha256=", string(dataset[:]))
	fmt.println("ledger-sha256=", string(ledger[:]))
	fmt.println("operational-sha256=", string(operational[:]))
}
