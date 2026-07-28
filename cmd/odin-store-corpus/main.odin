// odin-store-corpus materializes the same deterministic authored workload used
// by the local SQLite control, through the native RDF admission path. It owns
// no source corpus and deliberately writes its store plus manifest outside Git.
package main

import "core:fmt"
import "core:os"
import "core:strings"
import "core:time"
import rdf "odin-rdf:rdf"
import store "../../native"

GENERATOR_SEED :: "odin-store-lab-v1"
PROFILE_VERSION :: "skos-example-v1"
EXTRACTOR_CONFIG_SHA256 :: "fixture-config-v1"

Corpus_Config :: struct {
	Documents:           int,
	Chunks_Per_Document: int,
	Quads_Per_Chunk:     int,
	Label_Cardinality:   int,
	Batch_Documents:     int,
}

Corpus_Result :: struct {
	Documents:        int,
	Commits:          int,
	Expected_Quads:   u64,
	Elapsed_Millis:   f64,
	Generation:       u64,
	Dataset_Digest:   [32]byte,
	Ledger_Digest:    [32]byte,
}

fatal :: proc(message: string, code: store.Error) {
	fmt.eprintln("odin-store-corpus:", message, store.error_message(code))
	os.exit(1)
}

usage :: proc() {
	fmt.eprintln("usage: odin-store-corpus <smoke|c1|custom> STORE_PATH [documents chunks quads-per-chunk labels batch-documents]")
	fmt.eprintln("  smoke: 200 documents, 3 chunks/document, 6 quads/chunk, 64 labels, one bulk commit")
	fmt.eprintln("  c1:    10,000 documents, 10 chunks/document, 10 quads/chunk, 1,024 labels, one bulk commit")
	fmt.eprintln("  custom requires all five numeric arguments after STORE_PATH")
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

expected_quads :: proc(config: Corpus_Config) -> u64 {
	return u64(config.Documents) * (u64(config.Chunks_Per_Document) * u64(config.Quads_Per_Chunk) + 3)
}

label_for :: proc(document, chunk, cardinality: int) -> string {
	return fmt.tprintf("concept-%06d", (document * 17 + chunk) % cardinality)
}

assert_quad :: proc(transaction: ^store.Transaction, graph: rdf.Term, subject, predicate, object: rdf.Term, evidence: []store.Evidence_Input = nil) -> store.Error {
	_, assert_error := store.assert(transaction, true, graph, {subject = subject, predicate = predicate, object = object}, evidence)
	return assert_error
}

// admit_document mirrors odin-store-lab/lab.py's authored RDF workload:
// candidate run graph, chunk-level SKOS facts, deliberate duplicate label,
// label collisions, explicit evidence, and reviewed canonical facts.
admit_document :: proc(transaction: ^store.Transaction, document: int, config: Corpus_Config) -> store.Error {
	rdf_type := rdf.iri("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
	skos_concept := rdf.iri("http://www.w3.org/2004/02/skos/core#Concept")
	pref_label := rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	evidence_predicate := rdf.iri("urn:odin:lab:evidence")
	definition := rdf.iri("http://www.w3.org/2004/02/skos/core#definition")
	reviewed_from := rdf.iri("urn:odin:lab:reviewedFrom")
	run_text := fmt.tprintf("urn:odin:lab:run:%d:v:1", document)
	run_graph := rdf.iri(run_text)
	for chunk in 0..<config.Chunks_Per_Document {
		candidate_text := fmt.tprintf("urn:odin:lab:candidate:%d:chunk:%d", document, chunk)
		chunk_text := fmt.tprintf("urn:odin:lab:chunk:%d:v:1:%d", document, chunk)
		label_text := label_for(document, chunk, config.Label_Cardinality)
		definition_text := fmt.tprintf("Synthetic definition %06d", (document * 17 + chunk) % (config.Label_Cardinality * 4))
		candidate := rdf.iri(candidate_text)
		chunk_term := rdf.iri(chunk_text)
		label := rdf.language_literal(label_text, "zh")
		definition_value := rdf.language_literal(definition_text, "en")
		evidence := [1]store.Evidence_Input{{source = GENERATOR_SEED + ":" + PROFILE_VERSION + ":" + EXTRACTOR_CONFIG_SHA256, locator = chunk_text}}
		if error := assert_quad(transaction, run_graph, candidate, rdf_type, skos_concept); error != .None do return error
		if error := assert_quad(transaction, run_graph, candidate, pref_label, label, evidence[:]); error != .None do return error
		// The second assertion must remain an RDF Dataset no-op and evidence no-op.
		if error := assert_quad(transaction, run_graph, candidate, pref_label, label, evidence[:]); error != .None do return error
		if error := assert_quad(transaction, run_graph, candidate, evidence_predicate, chunk_term); error != .None do return error
		if error := assert_quad(transaction, run_graph, candidate, definition, definition_value); error != .None do return error
		for extra in 4..<config.Quads_Per_Chunk {
			predicate_text := fmt.tprintf("urn:odin:lab:facet:%d", extra)
			object_text := fmt.tprintf("facet-%d-%06d", extra, (document * 17 + chunk) % config.Label_Cardinality)
			predicate := rdf.iri(predicate_text)
			object := rdf.literal(object_text)
			error := assert_quad(transaction, run_graph, candidate, predicate, object)
			if error != .None do return error
		}
	}
	canonical_text := fmt.tprintf("urn:odin:lab:canonical:%d", document)
	canonical := rdf.iri(canonical_text)
	canonical_graph := rdf.iri("urn:odin:lab:main")
	canonical_label_text := label_for(document, 0, config.Label_Cardinality)
	canonical_label := rdf.language_literal(canonical_label_text, "zh")
	if error := assert_quad(transaction, canonical_graph, canonical, rdf_type, skos_concept); error != .None do return error
	if error := assert_quad(transaction, canonical_graph, canonical, pref_label, canonical_label); error != .None do return error
	return assert_quad(transaction, canonical_graph, canonical, reviewed_from, run_graph)
}

materialize :: proc(root: string, config: Corpus_Config) -> (Corpus_Result, store.Error) {
	if config.Documents <= 0 || config.Chunks_Per_Document <= 0 || config.Quads_Per_Chunk < 4 || config.Label_Cardinality <= 0 || config.Batch_Documents <= 0 do return {}, .Invalid_Transaction
	instance, create_error := store.create(root)
	if create_error != .None do return {}, create_error
	defer store.close(&instance)
	started := time.tick_now()
	result := Corpus_Result{Documents = config.Documents, Expected_Quads = expected_quads(config)}
	for first := 0; first < config.Documents; first += config.Batch_Documents {
		last := min(first + config.Batch_Documents, config.Documents)
		transaction, begin_error := store.begin(&instance)
		if begin_error != .None do return {}, begin_error
		for document in first..<last {
			if admission_error := admit_document(&transaction, document, config); admission_error != .None {
				store.abort(&transaction)
				return {}, admission_error
			}
		}
		if _, commit_error := store.commit(&transaction); commit_error != .None do return {}, commit_error
		result.Commits += 1
	}
	status, status_error := store.status(&instance)
	if status_error != .None do return {}, status_error
	result.Elapsed_Millis = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	result.Generation = status.Generation
	result.Dataset_Digest = status.Dataset_Digest
	result.Ledger_Digest = status.Ledger_Digest
	return result, .None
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

write_manifest :: proc(root, profile: string, config: Corpus_Config, result: Corpus_Result) {
	path := fmt.tprintf("%s.corpus-manifest.json", root)
	dataset, ledger := hex_digest(result.Dataset_Digest), hex_digest(result.Ledger_Digest)
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	fmt.sbprintf(&builder, "{{\n  \"generator_seed\": \"%s\",\n  \"profile\": \"%s\",\n  \"profile_version\": \"%s\",\n  \"extractor_config_sha256\": \"%s\",\n", GENERATOR_SEED, profile, PROFILE_VERSION, EXTRACTOR_CONFIG_SHA256)
	fmt.sbprintf(&builder, "  \"documents\": %d,\n  \"chunks_per_document\": %d,\n  \"quads_per_chunk\": %d,\n  \"label_cardinality\": %d,\n  \"batch_documents\": %d,\n", config.Documents, config.Chunks_Per_Document, config.Quads_Per_Chunk, config.Label_Cardinality, config.Batch_Documents)
	fmt.sbprintf(&builder, "  \"expected_dataset_quads\": %d,\n  \"commits\": %d,\n  \"generation\": %d,\n  \"elapsed_ms\": %.3f,\n", result.Expected_Quads, result.Commits, result.Generation, result.Elapsed_Millis)
	fmt.sbprintf(&builder, "  \"dataset_sha256\": \"%s\",\n  \"ledger_sha256\": \"%s\"\n}\n", string(dataset[:]), string(ledger[:]))
	if write_error := os.write_entire_file(path, strings.to_string(builder)); write_error != nil {
		fmt.eprintln("odin-store-corpus: cannot write manifest", path)
	}
}

main :: proc() {
	if len(os.args) < 3 { usage(); return }
	profile, root := os.args[1], os.args[2]
	config: Corpus_Config
	switch profile {
	case "smoke": config = {Documents = 200, Chunks_Per_Document = 3, Quads_Per_Chunk = 6, Label_Cardinality = 64, Batch_Documents = 200}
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
	result, materialize_error := materialize(root, config)
	if materialize_error != .None { fatal("cannot materialize deterministic corpus:", materialize_error); return }
	write_manifest(root, profile, config, result)
	fmt.printf("materialized %s corpus: %d documents, %d quads, %d commits, generation %d, %.3f ms\n", profile, result.Documents, result.Expected_Quads, result.Commits, result.Generation, result.Elapsed_Millis)
}
