// odin-store-restore materializes a verified backup into a new candidate
// directory. It intentionally has no activation mode: replacing an
// application's live path is a separate, explicit operator decision.
package main

import "core:fmt"
import "core:os"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-restore BACKUP_PATH CANDIDATE_PATH")
	fmt.eprintln("CANDIDATE_PATH must not exist; restore never overwrites or activates a live Store")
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
	if len(os.args) != 3 { usage(); return }
	report, restore_error := store.restore(os.args[1], os.args[2])
	if restore_error != .None {
		fmt.eprintln("odin-store-restore:", store.error_message(restore_error))
		os.exit(1)
	}
	dataset, ledger, operational := hex_digest(report.Dataset_Digest), hex_digest(report.Ledger_Digest), hex_digest(report.Operational_Digest)
	fmt.println("verified=true")
	fmt.println("candidate-ready=true")
	fmt.println("generation=", report.Generation)
	fmt.println("files=", report.Files)
	fmt.println("bytes=", report.Bytes)
	fmt.println("dataset-sha256=", string(dataset[:]))
	fmt.println("ledger-sha256=", string(ledger[:]))
	fmt.println("operational-sha256=", string(operational[:]))
	fmt.println("activation=operator-required")
}
