// Materialize a deterministic S8 operational corpus outside Git.  It uses the
// native document/chunk/attempt/evidence/review transaction path; it never
// stores generated source text in the Odin Store.
package main

import "core:crypto/hash"
import "core:fmt"
import "core:os"
import "core:strings"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-operational-corpus <smoke|c1|custom> STORE_PATH [documents chunks quads-per-chunk labels batch-documents]")
	fmt.eprintln("  smoke: 5 documents, 3 chunks/document, 6 quads/chunk, 8 labels, one bulk commit")
	fmt.eprintln("  c1:    10,000 documents, 10 chunks/document, 10 quads/chunk, 1,024 labels, one bulk commit")
	fmt.eprintln("  custom requires all five numeric arguments after STORE_PATH")
}

fatal :: proc(message: string, code: store.Error) {
	fmt.eprintln("odin-store-operational-corpus:", message, store.error_message(code))
	os.exit(1)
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

hex_digest :: proc(value: [32]byte) -> [64]byte {
	result: [64]byte
	hex := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = hex[byte_value >> 4]
		result[index * 2 + 1] = hex[byte_value & 0x0f]
	}
	return result
}

config_digest :: proc() -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, store.OPERATIONAL_CORPUS_EXTRACTOR_CONFIG, result[:])
	return result
}

write_manifest :: proc(root, profile: string, config: store.Operational_Corpus_Config, result: store.Operational_Corpus_Result) {
	path := fmt.tprintf("%s.operational-corpus-manifest.json", root)
	dataset, ledger, operational, extractor := hex_digest(result.Dataset_Digest), hex_digest(result.Ledger_Digest), hex_digest(result.Operational_Digest), hex_digest(config_digest())
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	fmt.sbprintf(&builder, "{{\n  \"generator_seed\": \"%s\",\n  \"profile\": \"%s\",\n  \"profile_version\": \"%s\",\n", store.OPERATIONAL_CORPUS_GENERATOR_SEED, profile, store.OPERATIONAL_CORPUS_PROFILE_VERSION)
	fmt.sbprintf(&builder, "  \"extractor_config_source\": \"%s\",\n  \"extractor_config_sha256\": \"%s\",\n", store.OPERATIONAL_CORPUS_EXTRACTOR_CONFIG, string(extractor[:]))
	fmt.sbprintf(&builder, "  \"source_retention\": \"references-only\",\n  \"q8_status\": \"excluded-no-normalization-contract\",\n")
	fmt.sbprintf(&builder, "  \"documents\": %d,\n  \"chunks_per_document\": %d,\n  \"quads_per_chunk\": %d,\n  \"label_cardinality\": %d,\n  \"batch_documents\": %d,\n", config.Documents, config.Chunks_Per_Document, config.Quads_Per_Chunk, config.Label_Cardinality, config.Batch_Documents)
	fmt.sbprintf(&builder, "  \"expected_dataset_quads\": %d,\n  \"expected_chunks\": %d,\n  \"expected_attempts\": %d,\n  \"expected_evidence_links\": %d,\n  \"expected_reviews\": %d,\n", result.Expected_Quads, result.Expected_Chunks, result.Expected_Attempts, result.Expected_Evidence, result.Expected_Reviews)
	fmt.sbprintf(&builder, "  \"duplicate_assertion_operations\": %d,\n  \"commits\": %d,\n  \"generation\": %d,\n  \"terms\": %d,\n  \"memberships\": %d,\n  \"elapsed_ms\": %.3f,\n", result.Expected_Chunks, result.Commits, result.Generation, result.Terms, result.Memberships, result.Elapsed_Millis)
	fmt.sbprintf(&builder, "  \"dataset_sha256\": \"%s\",\n  \"ledger_sha256\": \"%s\",\n  \"operational_sha256\": \"%s\"\n}\n", string(dataset[:]), string(ledger[:]), string(operational[:]))
	if write_error := os.write_entire_file(path, strings.to_string(builder)); write_error != nil do fmt.eprintln("odin-store-operational-corpus: cannot write manifest", path)
}

main :: proc() {
	if len(os.args) < 3 { usage(); return }
	profile, root := os.args[1], os.args[2]
	config: store.Operational_Corpus_Config
	switch profile {
	case "smoke": config = {Documents = 5, Chunks_Per_Document = 3, Quads_Per_Chunk = 6, Label_Cardinality = 8, Batch_Documents = 5}
	case "c1": config = {Documents = 10_000, Chunks_Per_Document = 10, Quads_Per_Chunk = 10, Label_Cardinality = 1_024, Batch_Documents = 10_000}
	case "custom":
		if len(os.args) != 8 { usage(); return }
		values := [5]string{os.args[3], os.args[4], os.args[5], os.args[6], os.args[7]}
		parsed: [5]int
		for value, index in values {
			parsed_value, ok := parse_positive(value)
			if !ok { usage(); return }
			parsed[index] = parsed_value
		}
		config = {Documents = parsed[0], Chunks_Per_Document = parsed[1], Quads_Per_Chunk = parsed[2], Label_Cardinality = parsed[3], Batch_Documents = parsed[4]}
	case: usage(); return
	}
	result, materialize_error := store.materialize_operational_corpus(root, config)
	if materialize_error != .None { fatal("cannot materialize deterministic operational corpus:", materialize_error); return }
	write_manifest(root, profile, config, result)
	fmt.printf("materialized %s operational corpus: %d documents, %d quads, %d chunks, %d attempts, %d evidence links, %d reviews, %d commits, generation %d, %.3f ms\n", profile, result.Documents, result.Expected_Quads, result.Expected_Chunks, result.Expected_Attempts, result.Expected_Evidence, result.Expected_Reviews, result.Commits, result.Generation, result.Elapsed_Millis)
}
