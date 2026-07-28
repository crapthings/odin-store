// Run the bundled incremental-evidence-ledger fixture through the local native
// S6 engine. This command is intentionally not a public package API.
package main

import "core:fmt"
import "core:os"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-operational-fixture STORE_PATH FIXTURE_PATH")
	fmt.eprintln("       odin-store-operational-fixture bootstrap STORE_PATH")
	fmt.eprintln("       odin-store-operational-fixture w1 STORE_PATH FIXTURE_PATH")
	fmt.eprintln("       odin-store-operational-fixture crash-w1 CRASH-POINT STORE_PATH FIXTURE_PATH")
	fmt.eprintln("       odin-store-operational-fixture status STORE_PATH")
	fmt.eprintln("FIXTURE_PATH contains documents/policy-v1.txt and policy-v2.txt")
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

print_report :: proc(report: store.Incremental_Fixture_Report) {
	dataset, ledger, operational := hex_digest(report.Dataset_Digest), hex_digest(report.Ledger_Digest), hex_digest(report.Operational_Digest)
	fmt.println("fixture=incremental-evidence-ledger")
	fmt.println("generation=", report.Generation)
	fmt.println("dataset-sha256=", string(dataset[:]))
	fmt.println("ledger-sha256=", string(ledger[:]))
	fmt.println("operational-sha256=", string(operational[:]))
}

print_status :: proc(path: string) -> store.Error {
	instance, open_error := store.open(path)
	if open_error != .None do return open_error
	defer store.close(&instance)
	current, status_error := store.status(&instance)
	if status_error != .None do return status_error
	print_report({Generation = current.Generation, Dataset_Digest = current.Dataset_Digest, Ledger_Digest = current.Ledger_Digest, Operational_Digest = current.Operational_Digest})
	return .None
}

finish :: proc(error: store.Error) {
	if error != .None {
		fmt.eprintln("odin-store-operational-fixture:", store.error_message(error))
		os.exit(1)
	}
}

main :: proc() {
	// Preserve the original two-path invocation as the W1–W7 fixture command.
	if len(os.args) == 3 && os.args[1] != "bootstrap" && os.args[1] != "status" {
		report, error := store.run_incremental_evidence_fixture(os.args[1], os.args[2])
		finish(error)
		print_report(report)
		return
	}
	if len(os.args) == 3 && os.args[1] == "bootstrap" {
		finish(store.create_incremental_evidence_fixture_bootstrap(os.args[2]))
		return
	}
	if len(os.args) == 3 && os.args[1] == "status" {
		finish(print_status(os.args[2]))
		return
	}
	if len(os.args) == 4 && os.args[1] == "w1" {
		report, error := store.run_incremental_evidence_fixture_w1(os.args[2], os.args[3])
		finish(error)
		print_report(report)
		return
	}
	if len(os.args) == 5 && os.args[1] == "crash-w1" {
		finish(store.set_harness_crash_point(os.args[2]))
		report, error := store.run_incremental_evidence_fixture_w1(os.args[3], os.args[4])
		finish(error)
		print_report(report)
		return
	}
	usage()
}
