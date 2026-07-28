// odin-store-backup copies exactly one snapshot-pinned, independently
// verified S6 manifest closure into a new local directory. It is not restore
// or directory synchronization tooling.
package main

import "core:fmt"
import "core:os"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-backup SOURCE_STORE_PATH BACKUP_PATH")
	fmt.eprintln("BACKUP_PATH must not exist; source bytes remain application-owned and are not copied")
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
	report, backup_error := store.backup(os.args[1], os.args[2])
	if backup_error != .None {
		fmt.eprintln("odin-store-backup:", store.error_message(backup_error))
		os.exit(1)
	}
	dataset, ledger, operational := hex_digest(report.Dataset_Digest), hex_digest(report.Ledger_Digest), hex_digest(report.Operational_Digest)
	fmt.println("verified=true")
	fmt.println("generation=", report.Generation)
	fmt.println("files=", report.Files)
	fmt.println("bytes=", report.Bytes)
	fmt.println("dataset-sha256=", string(dataset[:]))
	fmt.println("ledger-sha256=", string(ledger[:]))
	fmt.println("operational-sha256=", string(operational[:]))
}
