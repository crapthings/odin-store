// Deterministic S8 workload materialization through the real S6 operational
// transaction path.  This is local qualification tooling, not a public store
// API and not an application source scanner.
package native

import "core:crypto/hash"
import "core:fmt"
import "core:time"
import rdf "odin-rdf:rdf"

OPERATIONAL_CORPUS_GENERATOR_SEED :: "odin-store-lab-v1"
OPERATIONAL_CORPUS_PROFILE_VERSION :: "skos-example-v1"
OPERATIONAL_CORPUS_EXTRACTOR_CONFIG :: "fixture-config-v1"

Operational_Corpus_Config :: struct {
	Documents:           int,
	Chunks_Per_Document: int,
	Quads_Per_Chunk:     int,
	Label_Cardinality:   int,
	Batch_Documents:     int,
}

Operational_Corpus_Result :: struct {
	Documents:          int,
	Commits:            int,
	Expected_Quads:     u64,
	Expected_Chunks:    u64,
	Expected_Attempts:  u64,
	Expected_Evidence:  u64,
	Expected_Reviews:   u64,
	Elapsed_Millis:     f64,
	Generation:         u64,
	Dataset_Digest:     [32]byte,
	Ledger_Digest:      [32]byte,
	Operational_Digest: [32]byte,
	Terms:              u64,
	Memberships:        u64,
}

Operational_Commit_Sample :: struct {
	Document_Index:     int,
	Expected_Quads:     u64,
	Expected_Chunks:    u64,
	Elapsed_Millis:     f64,
	Generation:         u64,
	Dataset_Digest:     [32]byte,
	Ledger_Digest:      [32]byte,
	Operational_Digest: [32]byte,
}

@(private) operational_corpus_expected_quads :: proc(config: Operational_Corpus_Config) -> u64 {
	return u64(config.Documents) * (u64(config.Chunks_Per_Document) * u64(config.Quads_Per_Chunk) + 3)
}

@(private) operational_corpus_valid_config :: proc(config: Operational_Corpus_Config) -> bool {
	return config.Documents > 0 && config.Chunks_Per_Document > 0 && config.Quads_Per_Chunk >= 4 && config.Label_Cardinality > 0 && config.Batch_Documents > 0
}

@(private) operational_corpus_hash_string :: proc(value: string) -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, value, result[:])
	return result
}

@(private) operational_corpus_digest_hex :: proc(value: [32]byte) -> [64]byte {
	result: [64]byte
	hex := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = hex[byte_value >> 4]
		result[index * 2 + 1] = hex[byte_value & 0x0f]
	}
	return result
}

// This is byte-for-byte the synthetic source text used by odin-store-lab.
// The text exists only long enough to calculate its content identity; callers
// must never write it into the Store.
@(private) operational_corpus_document_bytes :: proc(document: int) -> string {
	return fmt.tprintf("Odin store lab %s document %08d. It is deterministic synthetic source content for index measurement.\n", OPERATIONAL_CORPUS_GENERATOR_SEED, document)
}

@(private) operational_corpus_label :: proc(document, chunk, cardinality: int) -> string {
	return fmt.tprintf("concept-%06d", (document * 17 + chunk) % cardinality)
}

@(private) operational_corpus_admit_document :: proc(transaction: ^Transaction, document: int, config: Operational_Corpus_Config, extractor_digest: [32]byte) -> Error {
	source_bytes := operational_corpus_document_bytes(document)
	document_digest := operational_corpus_hash_string(source_bytes)
	document_hex := operational_corpus_digest_hex(document_digest)

	chunks := make([dynamic]Operational_Chunk_Input)
	defer delete(chunks)
	for ordinal in 0..<config.Chunks_Per_Document {
		chunk_seed := fmt.tprintf("%s:chunk:%d", string(document_hex[:]), ordinal)
		chunk_digest := operational_corpus_hash_string(chunk_seed)
		start := u64(len(source_bytes) * ordinal / config.Chunks_Per_Document)
		end := u64(len(source_bytes) * (ordinal + 1) / config.Chunks_Per_Document)
		if _, append_error := append(&chunks, Operational_Chunk_Input{ordinal = u32(ordinal), digest = chunk_digest, start = start, end = end}); append_error != nil do return .Out_Of_Memory
	}

	source_locator := fmt.tprintf("urn:odin:lab:source:%d", document)
	document_id, locator_id, created, admission_error := admit_document_version(transaction, {
		digest = document_digest, byte_count = u64(len(source_bytes)), source_locator = source_locator, chunks = chunks[:],
	})
	if admission_error != .None || !created do return admission_error != .None ? admission_error : .Corruption

	rdf_type := rdf.iri("http://www.w3.org/1999/02/22-rdf-syntax-ns#type")
	skos_concept := rdf.iri("http://www.w3.org/2004/02/skos/core#Concept")
	pref_label := rdf.iri("http://www.w3.org/2004/02/skos/core#prefLabel")
	evidence_predicate := rdf.iri("urn:odin:lab:evidence")
	definition := rdf.iri("http://www.w3.org/2004/02/skos/core#definition")
	run_graph := rdf.iri(fmt.tprintf("urn:odin:lab:run:%d:v:1", document))

	first_label_membership, first_evidence_membership, first_evidence_link: u64
	for ordinal in 0..<config.Chunks_Per_Document {
		chunk_id := transaction_chunk_id_for(transaction, document_id, u32(ordinal))
		if chunk_id == 0 do return .Corruption
		attempt, attempt_created, attempt_error := admit_extraction_attempt(transaction, {
			chunk = chunk_id, profile_version = OPERATIONAL_CORPUS_PROFILE_VERSION, extractor_config_digest = extractor_digest, candidate_graph = run_graph,
		})
		if attempt_error != .None || !attempt_created do return attempt_error != .None ? attempt_error : .Corruption

		candidate := rdf.iri(fmt.tprintf("urn:odin:lab:candidate:%d:chunk:%d", document, ordinal))
		chunk_term := rdf.iri(fmt.tprintf("urn:odin:lab:chunk:%d:v:1:%d", document, ordinal))
		label_text := operational_corpus_label(document, ordinal, config.Label_Cardinality)
		definition_text := fmt.tprintf("Synthetic definition %06d", (document * 17 + ordinal) % (config.Label_Cardinality * 4))
		label := rdf.language_literal(label_text, "zh")
		definition_value := rdf.language_literal(definition_text, "en")

		_, type_error := assert(transaction, true, run_graph, {subject = candidate, predicate = rdf_type, object = skos_concept})
		label_membership, label_error := assert(transaction, true, run_graph, {subject = candidate, predicate = pref_label, object = label})
		duplicate_membership, duplicate_error := assert(transaction, true, run_graph, {subject = candidate, predicate = pref_label, object = label})
		evidence_membership, evidence_error := assert(transaction, true, run_graph, {subject = candidate, predicate = evidence_predicate, object = chunk_term})
		_, definition_error := assert(transaction, true, run_graph, {subject = candidate, predicate = definition, object = definition_value})
		if type_error != .None || label_error != .None || duplicate_error != .None || evidence_error != .None || definition_error != .None || label_membership != duplicate_membership {
			return type_error != .None ? type_error : label_error != .None ? label_error : duplicate_error != .None ? duplicate_error : evidence_error != .None ? evidence_error : definition_error != .None ? definition_error : .Corruption
		}
		for extra in 4..<config.Quads_Per_Chunk {
			predicate_text := fmt.tprintf("urn:odin:lab:facet:%d", extra)
			object_text := fmt.tprintf("facet-%d-%06d", extra, (document * 17 + ordinal) % config.Label_Cardinality)
			_, extra_error := assert(transaction, true, run_graph, {subject = candidate, predicate = rdf.iri(predicate_text), object = rdf.literal(object_text)})
			if extra_error != .None do return extra_error
		}
		link, link_created, link_error := attach_evidence_link(transaction, {membership = evidence_membership, document = document_id, locator = locator_id, chunk = chunk_id, attempt = attempt})
		if link_error != .None || !link_created do return link_error != .None ? link_error : .Corruption
		if ordinal == 0 {
			first_label_membership, first_evidence_membership, first_evidence_link = label_membership, evidence_membership, link
		}
	}
	if first_label_membership == 0 || first_evidence_membership == 0 || first_evidence_link == 0 do return .Corruption

	canonical := rdf.iri(fmt.tprintf("urn:odin:lab:canonical:%d", document))
	canonical_label_text := operational_corpus_label(document, 0, config.Label_Cardinality)
	canonical_label := rdf.language_literal(canonical_label_text, "zh")
	canonical_graph := rdf.iri("urn:odin:lab:main")
	review_key := fmt.tprintf("urn:odin:lab:review:%d:v:1", document)
	canonical_facts := [3]rdf.Triple{
		{subject = canonical, predicate = rdf_type, object = skos_concept},
		{subject = canonical, predicate = pref_label, object = canonical_label},
		{subject = canonical, predicate = rdf.iri("urn:odin:lab:reviewedFrom"), object = run_graph},
	}
	review_memberships := [2]u64{first_label_membership, first_evidence_membership}
	review_links := [1]u64{first_evidence_link}
	_, review_created, review_error := apply_review(transaction, {
		key = review_key, candidate_graph = run_graph, canonical_graph = canonical_graph, action = .Approve, reviewed_at = "2026-07-28T00:00:00Z",
		candidate_memberships = review_memberships[:], evidence_links = review_links[:], canonical_facts = canonical_facts[:],
	})
	if review_error != .None || !review_created do return review_error != .None ? review_error : .Corruption
	return .None
}

// materialize_operational_corpus creates a new S6 store and submits the full
// deterministic workload through operational admission.  It finishes with an
// independent fresh open via check before returning any result.
materialize_operational_corpus :: proc(root: string, config: Operational_Corpus_Config) -> (Operational_Corpus_Result, Error) {
	if !operational_corpus_valid_config(config) do return {}, .Invalid_Transaction
	instance, create_error := create_operational(root)
	if create_error != .None do return {}, create_error
	defer close(&instance)
	extractor_digest := operational_corpus_hash_string(OPERATIONAL_CORPUS_EXTRACTOR_CONFIG)
	started := time.tick_now()
	result := Operational_Corpus_Result{
		Documents = config.Documents,
		Expected_Quads = operational_corpus_expected_quads(config),
		Expected_Chunks = u64(config.Documents) * u64(config.Chunks_Per_Document),
		Expected_Attempts = u64(config.Documents) * u64(config.Chunks_Per_Document),
		Expected_Evidence = u64(config.Documents) * u64(config.Chunks_Per_Document),
		Expected_Reviews = u64(config.Documents),
	}
	for first := 0; first < config.Documents; first += config.Batch_Documents {
		last := min(first + config.Batch_Documents, config.Documents)
		transaction, begin_error := begin_operational(&instance)
		if begin_error != .None do return {}, begin_error
		for document in first..<last {
			if admission_error := operational_corpus_admit_document(&transaction, document, config, extractor_digest); admission_error != .None {
				abort(&transaction)
				return {}, admission_error
			}
		}
		if _, commit_error := commit(&transaction); commit_error != .None do return {}, commit_error
		result.Commits += 1
	}
	result.Elapsed_Millis = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	if close_error := try_close(&instance); close_error != .None do return {}, close_error
	verified, check_error := check(root)
	if check_error != .None || !verified.Operational_Ledger || verified.Memberships != result.Expected_Quads || verified.Documents != u64(config.Documents) || verified.Chunks != result.Expected_Chunks || verified.Attempts != result.Expected_Attempts || verified.Evidence_Links != result.Expected_Evidence || verified.Evidence != result.Expected_Evidence || verified.Reviews != result.Expected_Reviews {
		return {}, check_error != .None ? check_error : .Corruption
	}
	result.Generation = verified.Generation
	result.Dataset_Digest = verified.Dataset_Digest
	result.Ledger_Digest = verified.Ledger_Digest
	result.Operational_Digest = verified.Operational_Digest
	result.Terms = verified.Terms
	result.Memberships = verified.Memberships
	return result, .None
}

// measure_operational_document_commit times one bounded operational ingestion
// on a newly bootstrapped S6 Store. Bootstrap creation and the independent
// post-commit reopen are deliberately outside Elapsed_Millis; the interval is
// begin -> document/chunk/attempt/evidence/review admission -> durable commit.
// The caller owns the temporary root and must provide a path that does not
// already exist.
measure_operational_document_commit :: proc(root: string, document: int, config: Operational_Corpus_Config) -> (Operational_Commit_Sample, Error) {
	if !operational_corpus_valid_config(config) || config.Documents != 1 || document < 0 do return {}, .Invalid_Transaction
	instance, create_error := create_operational(root)
	if create_error != .None do return {}, create_error
	defer close(&instance)
	extractor_digest := operational_corpus_hash_string(OPERATIONAL_CORPUS_EXTRACTOR_CONFIG)
	started := time.tick_now()
	transaction, begin_error := begin_operational(&instance)
	if begin_error != .None do return {}, begin_error
	if admission_error := operational_corpus_admit_document(&transaction, document, config, extractor_digest); admission_error != .None {
		abort(&transaction)
		return {}, admission_error
	}
	if _, commit_error := commit(&transaction); commit_error != .None do return {}, commit_error
	elapsed := time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	if close_error := try_close(&instance); close_error != .None do return {}, close_error
	verified, check_error := check(root)
	expected_quads := u64(config.Chunks_Per_Document) * u64(config.Quads_Per_Chunk) + 3
	expected_chunks := u64(config.Chunks_Per_Document)
	if check_error != .None || verified.Generation != 1 || !verified.Operational_Ledger || verified.Memberships != expected_quads || verified.Documents != 1 || verified.Chunks != expected_chunks || verified.Attempts != expected_chunks || verified.Evidence != expected_chunks || verified.Evidence_Links != expected_chunks || verified.Reviews != 1 {
		return {}, check_error != .None ? check_error : .Corruption
	}
	return {
		Document_Index = document, Expected_Quads = expected_quads, Expected_Chunks = expected_chunks, Elapsed_Millis = elapsed,
		Generation = verified.Generation, Dataset_Digest = verified.Dataset_Digest, Ledger_Digest = verified.Ledger_Digest, Operational_Digest = verified.Operational_Digest,
	}, .None
}
