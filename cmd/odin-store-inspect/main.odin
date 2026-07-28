// odin-store-inspect is deliberately read-only. It validates the S3 object
// framing without constructing a Store or exposing RDF/evidence values.
package main

import "core:fmt"
import "core:os"
import store_format "../../format"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-inspect <format|head|manifest|extent|object|check|retention> PATH")
}

print_id :: proc(value: [16]byte) {
	hex: [32]byte
	store_format.hex_16(value, &hex)
	fmt.print(string(hex[:]))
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

print_check :: proc(report: store.Store_Check_Report) {
	selected_head := report.Active_Head_A ? "HEAD.A" : "HEAD.B"
	dataset := hex_digest(report.Dataset_Digest)
	ledger := hex_digest(report.Ledger_Digest)
	operational := hex_digest(report.Operational_Digest)
	fmt.println("verified=true")
	fmt.printf("format=%d.%d\n", report.Format_Major, report.Format_Minor)
	fmt.println("selected-head=", selected_head)
	fmt.println("generation=", report.Generation)
	fmt.println("head-epoch=", report.Head_Epoch)
	fmt.println("operational-ledger=", report.Operational_Ledger)
	fmt.println("dataset-sha256=", string(dataset[:]))
	fmt.println("ledger-sha256=", string(ledger[:]))
	fmt.println("operational-sha256=", string(operational[:]))
	fmt.printf("extents semantic=%d projections=%d operational=%d indexes=%d\n", report.Semantic_Extents, report.Projection_Extents, report.Operational_Extents, report.Operational_Indexes)
	fmt.printf("operational-indexes q6=%d q7=%d q9=%d\n", report.Q6_Index_Extents, report.Q7_Index_Extents, report.Q9_Index_Extents)
	fmt.printf("semantic terms=%d triples=%d memberships=%d evidence=%d\n", report.Terms, report.Triples, report.Memberships, report.Evidence)
	fmt.printf("operational documents=%d locators=%d chunks=%d attempts=%d evidence-links=%d reviews=%d\n", report.Documents, report.Locators, report.Chunks, report.Attempts, report.Evidence_Links, report.Reviews)
}

print_retention :: proc(report: store.Retention_Report) {
	fmt.println("verified=true")
	fmt.println("mode=dry-run-retention")
	fmt.println("selected-generation=", report.Selected_Generation)
	fmt.println("local-snapshot-pins=", report.Local_Snapshot_Pins)
	fmt.println("pinned-closures=", report.Pinned_Closures)
	fmt.printf("reachable files=%d bytes=%d extents=%d extent-bytes=%d\n", report.Reachable_Files, report.Reachable_Bytes, report.Reachable_Extents, report.Reachable_Extent_Bytes)
	fmt.printf("unreferenced-extents candidates=%d bytes=%d\n", report.Unreferenced_Extent_Candidates, report.Unreferenced_Extent_Bytes)
	fmt.printf("manifests entries=%d unreferenced-candidates=%d unreferenced-bytes=%d\n", report.Manifest_Entries, report.Unreferenced_Manifest_Candidates, report.Unreferenced_Manifest_Bytes)
	fmt.printf("staging entries=%d regular-bytes=%d\n", report.Staging_Entries, report.Staging_Regular_Bytes)
	fmt.println("reclaim-allowed=", report.Reclaim_Allowed)
}

main :: proc() {
	if len(os.args) != 3 {
		usage()
		return
	}
	mode, path := os.args[1], os.args[2]
	if mode == "check" {
		report, check_error := store.check(path)
		if check_error != .None {
			fmt.eprintln("inspect check:", store.error_message(check_error))
			os.exit(1)
		}
		print_check(report)
		return
	}
	if mode == "retention" {
		report, retention_error := store.retention_report(path)
		if retention_error != .None {
			fmt.eprintln("inspect retention:", store.error_message(retention_error))
			os.exit(1)
		}
		print_retention(report)
		return
	}
	data, read_error := os.read_entire_file(path, context.allocator)
	if read_error != nil {
		fmt.eprintln("inspect: cannot read input")
		return
	}
	defer delete(data)

	switch mode {
	case "format":
		header, error := store_format.parse_format(data)
		if error != .None {
			fmt.eprintln("inspect format:", store_format.error_message(error))
			return
		}
		fmt.printf("format major=%d minor=%d target_extent=%d max_record=%d container=", header.major, header.minor, header.target_extent, header.max_record)
		print_id(header.container_id)
		fmt.println()
	case "head":
		head, error := store_format.parse_head(data)
		if error != .None {
			fmt.eprintln("inspect head:", store_format.error_message(error))
			return
		}
		fmt.printf("head epoch=%d generation=%d manifest=", head.epoch, head.generation)
		print_id(head.manifest_id)
		fmt.println()
	case "manifest", "extent", "object":
		object: store_format.Object
		error: store_format.Error
		switch mode {
		case "manifest": object, error = store_format.parse_manifest(data)
		case "extent":   object, error = store_format.parse_extent(data)
		case:               object, error = store_format.parse_object(data)
		}
		if error != .None {
			fmt.eprintln("inspect object:", store_format.error_message(error))
			return
		}
		fmt.printf("object kind=%v generation=%d records=%d payload_bytes=%d id=", object.kind, object.generation, object.record_count, object.payload_bytes)
		print_id(object.object_id)
		fmt.println()
	case:
		usage()
	}
}
