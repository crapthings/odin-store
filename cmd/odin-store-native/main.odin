// odin-store-native is a deliberately narrow local S4 verification harness.
// Each invocation opens the directory afresh, so its small demo sequence is
// useful evidence for durable cross-process publication before any public API.
package main

import "core:fmt"
import "core:os"
import rdf "odin-rdf:rdf"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-native <init|assert-demo|retract-demo|reassert-demo|status> PATH")
	fmt.eprintln("       odin-store-native crash-retract CRASH-POINT PATH")
}

demo_triple :: proc() -> rdf.Triple {
	return {
		subject = rdf.iri("urn:odin-store:demo:subject"),
		predicate = rdf.iri("urn:odin-store:demo:predicate"),
		object = rdf.literal("value"),
	}
}

hex_digest :: proc(value: [32]byte) -> [64]byte {
	result: [64]byte
	characters := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = characters[byte_value >> 4]
		result[index * 2 + 1] = characters[byte_value & 0x0f]
	}
	return result
}

finish :: proc(code: store.Error) {
	if code != .None do fmt.eprintln("odin-store-native:", store.error_message(code))
}

main :: proc() {
	if len(os.args) != 3 && !(len(os.args) == 4 && os.args[1] == "crash-retract") {
		usage()
		return
	}
	command := os.args[1]
	path := len(os.args) == 4 ? os.args[3] : os.args[2]
	if command == "crash-retract" {
		if crash_error := store.set_harness_crash_point(os.args[2]); crash_error != .None { finish(crash_error); return }
	}
	if command == "init" {
		instance, create_error := store.create(path)
		if create_error != .None { finish(create_error); return }
		store.close(&instance)
		fmt.println("created generation=0")
		return
	}
	instance, open_error := store.open(path)
	if open_error != .None { finish(open_error); return }
	defer store.close(&instance)
	switch command {
	case "assert-demo", "retract-demo", "reassert-demo", "crash-retract":
		transaction, begin_error := store.begin(&instance)
		if begin_error != .None { finish(begin_error); return }
		triple := demo_triple()
		if command == "retract-demo" || command == "crash-retract" {
			if retract_error := store.retract(&transaction, false, {}, triple); retract_error != .None { store.abort(&transaction); finish(retract_error); return }
		} else {
			evidence := command == "assert-demo" ? []store.Evidence_Input{{source = "demo-a", locator = "chunk-a"}} : []store.Evidence_Input{{source = "demo-b", locator = "chunk-b"}}
			if _, assert_error := store.assert(&transaction, false, {}, triple, evidence); assert_error != .None { store.abort(&transaction); finish(assert_error); return }
		}
		generation, commit_error := store.commit(&transaction)
		if commit_error != .None { finish(commit_error); return }
		fmt.println("committed generation=", generation)
	case "status":
		current, status_error := store.status(&instance)
		if status_error != .None { finish(status_error); return }
		dataset, ledger := hex_digest(current.Dataset_Digest), hex_digest(current.Ledger_Digest)
		fmt.println("generation=", current.Generation)
		fmt.println("dataset-sha256=", string(dataset[:]))
		fmt.println("ledger-sha256=", string(ledger[:]))
	case:
		usage()
	}
}
