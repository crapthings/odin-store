// One bounded durable operational commit plus an independent fresh reopen.
// Repetition and raw-result retention are intentionally delegated to the
// companion shell runner so no benchmark store is silently overwritten.
package main

import "core:fmt"
import "core:os"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-operational-commit-bench STORE_PATH DOCUMENT_INDEX CHUNKS QUADS_PER_CHUNK LABEL_CARDINALITY")
}

parse_nonnegative :: proc(value: string) -> (int, bool) {
	result: int
	if len(value) == 0 do return 0, false
	for character in value {
		if character < '0' || character > '9' || result > (max(int) - int(character - '0')) / 10 do return 0, false
		result = result * 10 + int(character - '0')
	}
	return result, true
}

parse_positive :: proc(value: string) -> (int, bool) {
	result, valid := parse_nonnegative(value)
	return result, valid && result > 0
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
	if len(os.args) != 6 { usage(); return }
	document, document_ok := parse_nonnegative(os.args[2])
	chunks, chunks_ok := parse_positive(os.args[3])
	quads, quads_ok := parse_positive(os.args[4])
	labels, labels_ok := parse_positive(os.args[5])
	if !document_ok || !chunks_ok || !quads_ok || !labels_ok || quads < 4 { usage(); return }
	config := store.Operational_Corpus_Config{Documents = 1, Chunks_Per_Document = chunks, Quads_Per_Chunk = quads, Label_Cardinality = labels, Batch_Documents = 1}
	sample, sample_error := store.measure_operational_document_commit(os.args[1], document, config)
	if sample_error != .None { fmt.eprintln("odin-store-operational-commit-bench:", store.error_message(sample_error)); os.exit(1) }
	dataset, ledger, operational := hex_digest(sample.Dataset_Digest), hex_digest(sample.Ledger_Digest), hex_digest(sample.Operational_Digest)
	fmt.printf("{{\"document_index\":%d,\"elapsed_ms\":%.6f,\"result_quads\":%d,\"result_chunks\":%d,\"generation\":%d,\"fresh_reopen_verified\":true,\"dataset_sha256\":\"%s\",\"ledger_sha256\":\"%s\",\"operational_sha256\":\"%s\"}}\n", sample.Document_Index, sample.Elapsed_Millis, sample.Expected_Quads, sample.Expected_Chunks, sample.Generation, string(dataset[:]), string(ledger[:]), string(operational[:]))
}
