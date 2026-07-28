// Native S6 writer-side admission rules. The records mirror the reference
// oracle's contract exactly; the separate commit path will encode and publish
// both authority planes together.
package native

import "core:strings"
import rdf "odin-rdf:rdf"

Operational_Chunk_Input :: struct {
	ordinal: u32,
	digest:  [32]byte,
	start:   u64,
	end:     u64,
}

Document_Admission_Input :: struct {
	digest:         [32]byte,
	byte_count:     u64,
	source_locator: string,
	chunks:         []Operational_Chunk_Input,
}

Extraction_Attempt_Input :: struct {
	chunk:                   u64,
	profile_version:         string,
	extractor_config_digest: [32]byte,
	candidate_graph:         rdf.Term,
}

Evidence_Link_Input :: struct {
	membership: u64,
	document:   u64,
	locator:    u64,
	chunk:      u64,
	attempt:    u64,
}

Review_Action :: enum u8 { Approve, Reject, Relate }

Review_Input :: struct {
	key:                   string,
	candidate_graph:       rdf.Term,
	canonical_graph:       rdf.Term,
	action:                Review_Action,
	reviewed_at:           string,
	candidate_memberships: []u64,
	evidence_links:        []u64,
	canonical_facts:       []rdf.Triple,
}

@(private) operational_digest_present :: proc(value: [32]byte) -> bool {
	for part in value do if part != 0 do return true
	return false
}

@(private) valid_operational_named_graph :: proc(value: rdf.Term) -> bool {
	return (value.kind == .IRI || value.kind == .Blank_Node) && rdf.validate_term_structure(value) == .None
}

@(private) operational_document_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Document_Entry, bool) {
	return operational_document_at(state, id)
}

@(private) transaction_chunk_id_for :: proc(transaction: ^Transaction, document: u64, ordinal: u32) -> u64 {
	if transaction == nil do return 0
	return transaction.operational_chunk_index[{document = document, ordinal = ordinal}]
}

@(private) operational_locator_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Locator_Entry, bool) {
	if state == nil || id == 0 || id > u64(len(state.locators)) do return nil, false
	return &state.locators[int(id - 1)], true
}

@(private) operational_attempt_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Attempt_Entry, bool) {
	if state == nil || id == 0 || id > u64(len(state.attempts)) do return nil, false
	return &state.attempts[int(id - 1)], true
}

@(private) operational_link_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Evidence_Link_Entry, bool) {
	if state == nil || id == 0 || id > u64(len(state.evidence_links)) do return nil, false
	return &state.evidence_links[int(id - 1)], true
}

@(private) operational_review_for_key :: proc(state: ^Operational_State, key: string) -> (^Operational_Review_Entry, bool) {
	if state == nil do return nil, false
	for index in 0..<len(state.reviews) do if state.reviews[index].key == key do return &state.reviews[index], true
	return nil, false
}

@(private) operational_locator_id_for :: proc(state: ^Operational_State, document: u64, locator: string) -> u64 {
	if state == nil do return 0
	for value in state.locators do if value.document == document && value.locator == locator do return value.id
	return 0
}

@(private) operational_chunk_id_for :: proc(state: ^Operational_State, document: u64, ordinal: u32) -> u64 {
	if state == nil do return 0
	for value in state.chunks do if value.document == document && value.ordinal == ordinal do return value.id
	return 0
}

@(private) operational_attempt_id_for :: proc(state: ^Operational_State, chunk: u64, profile: string, digest: [32]byte) -> u64 {
	if state == nil do return 0
	for value in state.attempts do if value.chunk == chunk && value.profile == profile && digest_equal(value.config_digest, digest) do return value.id
	return 0
}

@(private) operational_link_id_for :: proc(state: ^Operational_State, input: Evidence_Link_Input) -> u64 {
	if state == nil do return 0
	for value in state.evidence_links {
		if value.membership == input.membership && value.document == input.document && value.locator == input.locator && value.chunk == input.chunk && value.attempt == input.attempt do return value.id
	}
	return 0
}

@(private) operational_contains_u64 :: proc(values: []u64, target: u64) -> bool {
	for value in values do if value == target do return true
	return false
}

@(private) operational_review_has_member :: proc(state: ^Operational_State, review, membership: u64) -> bool {
	for value in state.review_members do if value.review == review && value.membership == membership do return true
	return false
}

@(private) operational_review_has_evidence :: proc(state: ^Operational_State, review, evidence_link: u64) -> bool {
	for value in state.review_evidence do if value.review == review && value.evidence_link == evidence_link do return true
	return false
}

@(private) operational_review_has_canonical :: proc(state: ^Operational_State, review, membership: u64) -> bool {
	for value in state.review_canonical do if value.review == review && value.membership == membership do return true
	return false
}

@(private) operational_live_membership_in_graph :: proc(state: ^Semantic_State, membership, graph: u64) -> bool {
	value, found := membership_at(state, membership)
	return found && value.graph == graph && value.until == 0
}

@(private) operational_evidence_id_for :: proc(state: ^Semantic_State, membership: u64, source, locator: string) -> u64 {
	if state == nil do return 0
	for value in state.evidence do if value.membership == membership && value.source == source && value.locator == locator do return value.id
	return 0
}

@(private) operational_document_evidence_key :: proc(document: Operational_Document_Entry, chunk: Operational_Chunk_Entry) -> (source, locator: string, error: Error) {
	source_builder, locator_builder := strings.builder_make(), strings.builder_make()
	defer strings.builder_destroy(&source_builder)
	defer strings.builder_destroy(&locator_builder)
	if strings.write_string(&source_builder, "sha256:") != len("sha256:") do return "", "", .Out_Of_Memory
	hex := "0123456789abcdef"
	for part in document.digest {
		if strings.write_byte(&source_builder, hex[part >> 4]) != 1 || strings.write_byte(&source_builder, hex[part & 0x0f]) != 1 do return "", "", .Out_Of_Memory
	}
	if strings.write_int(&locator_builder, int(chunk.ordinal)) == 0 do return "", "", .Out_Of_Memory
	source_value, source_error := strings.clone(strings.to_string(source_builder))
	if source_error != nil do return "", "", .Out_Of_Memory
	locator_value, locator_error := strings.clone(strings.to_string(locator_builder))
	if locator_error != nil {
		delete(source_value)
		return "", "", .Out_Of_Memory
	}
	source, locator = source_value, locator_value
	return source, locator, .None
}

// begin_operational shares the semantic transaction staging/indexes with the
// S5 writer, while adding the independently-owned operational ledger state.
// The old begin remains deliberately unavailable on an S6 container.
begin_operational :: proc(store: ^Store) -> (Transaction, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	if !store.operational_ledger do return {}, .Unsupported_Format
	if store.writer_active do return {}, .Writer_Busy
	lock, lock_error := acquire_writer_lock(store.root)
	if lock_error != .None do return {}, lock_error
	staged_semantic: Semantic_State
	if clone_error := clone_semantic_state(&store.state, &staged_semantic); clone_error != .None {
		release_writer_lock(&lock)
		return {}, clone_error
	}
	staged_operational: Operational_State
	if clone_error := clone_operational_state(&store.operational_state, &staged_operational); clone_error != .None {
		destroy_semantic_state(&staged_semantic)
		release_writer_lock(&lock)
		return {}, clone_error
	}
	store.writer_active = true
	result := Transaction{base = store, state = staged_semantic, operational_state = staged_operational, lock = lock, next = store.generation + 1, operational_ledger = true, active = true}
	init_transaction_indexes(&result)
	return result, .None
}

// admitted_chunk_id exposes only the stable chunk identity created by an
// already-validated document admission. It deliberately works on the active
// transaction rather than exposing Operational_State or any storage layout to
// a public consumer.
admitted_chunk_id :: proc(transaction: ^Transaction, document: u64, ordinal: u32) -> (u64, Error) {
	if transaction == nil || !transaction.active || !transaction.operational_ledger do return 0, .Invalid_Transaction
	if _, found := operational_document_for(&transaction.operational_state, document); !found do return 0, .Invalid_Document
	chunk := transaction_chunk_id_for(transaction, document, ordinal)
	if chunk == 0 do return 0, .Invalid_Chunk
	if value, found := operational_chunk_at(&transaction.operational_state, chunk); !found || value.document != document || value.ordinal != ordinal do return 0, .Corruption
	return chunk, .None
}

@(private) validate_document_admission :: proc(input: Document_Admission_Input) -> Error {
	if !operational_digest_present(input.digest) || len(input.source_locator) == 0 || len(input.source_locator) > 8 * 1024 * 1024 do return .Invalid_Document
	for chunk, index in input.chunks {
		if chunk.ordinal != u32(index) || !operational_digest_present(chunk.digest) || chunk.end < chunk.start || chunk.end > input.byte_count do return .Invalid_Chunk
	}
	return .None
}

@(private) chunk_matches_admission :: proc(value: Operational_Chunk_Entry, input: Operational_Chunk_Input) -> bool {
	return value.ordinal == input.ordinal && digest_equal(value.digest, input.digest) && value.start == input.start && value.end == input.end
}

// admit_document_version makes source content identity authoritative while
// retaining every distinct permitted locator. Repeating a complete payload is
// a no-op; a divergent chunk layout for the same digest is rejected.
admit_document_version :: proc(transaction: ^Transaction, input: Document_Admission_Input) -> (document, locator: u64, created: bool, error: Error) {
	if transaction == nil || !transaction.active || !transaction.operational_ledger do return 0, 0, false, .Invalid_Transaction
	if input_error := validate_document_admission(input); input_error != .None do return 0, 0, false, input_error
	if existing_document := transaction.operational_document_index[input.digest]; existing_document != 0 {
		document = existing_document
		value, found := operational_document_for(&transaction.operational_state, document)
		if !found do return 0, 0, false, .Corruption
		if value.byte_count != input.byte_count do return 0, 0, false, .Invalid_Document
		if transaction.operational_document_chunk_count[document] != u32(len(input.chunks)) do return 0, 0, false, .Invalid_Document
		for chunk in input.chunks {
			chunk_id := transaction_chunk_id_for(transaction, document, chunk.ordinal)
			existing, chunk_found := operational_chunk_at(&transaction.operational_state, chunk_id)
			if !chunk_found || !chunk_matches_admission(existing^, chunk) do return 0, 0, false, .Invalid_Chunk
		}
	}
	if document == 0 {
		document = u64(len(transaction.operational_state.documents) + 1)
		if _, append_error := append(&transaction.operational_state.documents, Operational_Document_Entry{id = document, digest = input.digest, byte_count = input.byte_count, from = transaction.next}); append_error != nil do return 0, 0, false, .Out_Of_Memory
		transaction.operational_document_index[input.digest] = document
		for chunk in input.chunks {
			id := u64(len(transaction.operational_state.chunks) + 1)
			if _, append_error := append(&transaction.operational_state.chunks, Operational_Chunk_Entry{id = id, document = document, ordinal = chunk.ordinal, digest = chunk.digest, start = chunk.start, end = chunk.end, from = transaction.next}); append_error != nil do return 0, 0, false, .Out_Of_Memory
			transaction.operational_chunk_index[{document = document, ordinal = chunk.ordinal}] = id
		}
		transaction.operational_document_chunk_count[document] = u32(len(input.chunks))
		created = true
		transaction.changed = true
	}
	locator = transaction.operational_locator_index[{document = document, locator = input.source_locator}]
	if locator != 0 do return document, locator, created, .None
	owned, own_error := own_operational_string(&transaction.operational_state, input.source_locator)
	if own_error != .None do return 0, 0, false, own_error
	locator = u64(len(transaction.operational_state.locators) + 1)
	if _, append_error := append(&transaction.operational_state.locators, Operational_Locator_Entry{id = locator, document = document, locator = owned, from = transaction.next}); append_error != nil do return 0, 0, false, .Out_Of_Memory
	transaction.operational_locator_index[{document = document, locator = owned}] = locator
	transaction.changed = true
	return document, locator, created, .None
}

// admit_extraction_attempt enforces the exact retry key. A retry is accepted
// only if it binds the same already-known candidate graph.
admit_extraction_attempt :: proc(transaction: ^Transaction, input: Extraction_Attempt_Input) -> (attempt: u64, created: bool, error: Error) {
	if transaction == nil || !transaction.active || !transaction.operational_ledger do return 0, false, .Invalid_Transaction
	if !valid_operational_named_graph(input.candidate_graph) || len(input.profile_version) == 0 || len(input.profile_version) > 8 * 1024 * 1024 || !operational_digest_present(input.extractor_config_digest) do return 0, false, .Invalid_Attempt
	if _, found := operational_chunk_at(&transaction.operational_state, input.chunk); !found do return 0, false, .Invalid_Attempt
	attempt_key := Operational_Attempt_Key{chunk = input.chunk, profile = input.profile_version, config_digest = input.extractor_config_digest}
	if existing := transaction.operational_attempt_index[attempt_key]; existing != 0 {
		value, found := operational_attempt_for(&transaction.operational_state, existing)
		graph := term_id_for(&transaction.state, input.candidate_graph)
		if !found || graph == 0 || value.candidate_graph != graph do return 0, false, .Invalid_Attempt
		return existing, false, .None
	}
	term_count := len(transaction.state.terms)
	graph, graph_error := intern_transaction_graph(transaction, true, input.candidate_graph)
	if graph_error != .None || graph == 0 do return 0, false, graph_error != .None ? graph_error : .Invalid_Attempt
	profile, profile_error := own_operational_string(&transaction.operational_state, input.profile_version)
	if profile_error != .None do return 0, false, profile_error
	attempt = u64(len(transaction.operational_state.attempts) + 1)
	if _, append_error := append(&transaction.operational_state.attempts, Operational_Attempt_Entry{id = attempt, chunk = input.chunk, profile = profile, config_digest = input.extractor_config_digest, candidate_graph = graph, from = transaction.next}); append_error != nil do return 0, false, .Out_Of_Memory
	transaction.operational_attempt_index[Operational_Attempt_Key{chunk = input.chunk, profile = profile, config_digest = input.extractor_config_digest}] = attempt
	if len(transaction.state.terms) != term_count do transaction.changed = true
	transaction.changed = true
	return attempt, true, .None
}

// attach_evidence_link binds an RDF Membership to an exact source revision,
// chunk, and attempt. It derives the same generic Evidence key as the
// reference oracle before allocating the structured link.
attach_evidence_link :: proc(transaction: ^Transaction, input: Evidence_Link_Input) -> (link: u64, created: bool, error: Error) {
	if transaction == nil || !transaction.active || !transaction.operational_ledger do return 0, false, .Invalid_Transaction
	membership, membership_found := membership_at(&transaction.state, input.membership)
	document, document_found := operational_document_for(&transaction.operational_state, input.document)
	locator, locator_found := operational_locator_for(&transaction.operational_state, input.locator)
	chunk, chunk_found := operational_chunk_at(&transaction.operational_state, input.chunk)
	attempt, attempt_found := operational_attempt_for(&transaction.operational_state, input.attempt)
	if !membership_found || membership.until != 0 || !document_found || !locator_found || !chunk_found || !attempt_found || locator.document != document.id || chunk.document != document.id || attempt.chunk != chunk.id do return 0, false, .Invalid_Evidence_Link
	link_key := Operational_Link_Key{membership = input.membership, document = input.document, locator = input.locator, chunk = input.chunk, attempt = input.attempt}
	if existing := transaction.operational_link_index[link_key]; existing != 0 do return existing, false, .None
	source, locator_key, key_error := operational_document_evidence_key(document^, chunk^)
	if key_error != .None do return 0, false, key_error
	defer delete(source)
	defer delete(locator_key)
	_, evidence_error := append_transaction_evidence(transaction, membership.id, transaction.next, {source = source, locator = locator_key})
	if evidence_error != .None do return 0, false, evidence_error
	evidence := transaction.evidence_index[{membership = membership.id, source = source, locator = locator_key}]
	if evidence == 0 do return 0, false, .Invalid_Evidence_Link
	link = u64(len(transaction.operational_state.evidence_links) + 1)
	if _, append_error := append(&transaction.operational_state.evidence_links, Operational_Evidence_Link_Entry{id = link, evidence = evidence, membership = membership.id, document = document.id, locator = locator.id, chunk = chunk.id, attempt = attempt.id, from = transaction.next}); append_error != nil do return 0, false, .Out_Of_Memory
	transaction.operational_link_index[link_key] = link
	transaction.changed = true
	return link, true, .None
}

// apply_review records only caller-supplied candidate links and canonical RDF
// facts. It never inspects labels or merges RDF terms.
apply_review :: proc(transaction: ^Transaction, input: Review_Input) -> (review: u64, created: bool, error: Error) {
	if transaction == nil || !transaction.active || !transaction.operational_ledger do return 0, false, .Invalid_Transaction
	if len(input.key) == 0 || len(input.key) > 8 * 1024 * 1024 || len(input.reviewed_at) == 0 || len(input.reviewed_at) > 8 * 1024 * 1024 || !valid_operational_named_graph(input.candidate_graph) || !valid_operational_named_graph(input.canonical_graph) do return 0, false, .Invalid_Review
	candidate_graph := term_id_for(&transaction.state, input.candidate_graph)
	if candidate_graph == 0 do return 0, false, .Invalid_Review
	for membership, index in input.candidate_memberships {
		if operational_contains_u64(input.candidate_memberships[:index], membership) || !operational_live_membership_in_graph(&transaction.state, membership, candidate_graph) do return 0, false, .Invalid_Review
	}
	for link, index in input.evidence_links {
		value, found := operational_link_for(&transaction.operational_state, link)
		if operational_contains_u64(input.evidence_links[:index], link) || !found || !operational_live_membership_in_graph(&transaction.state, value.membership, candidate_graph) || !operational_contains_u64(input.candidate_memberships, value.membership) do return 0, false, .Invalid_Review
	}
	for fact in input.canonical_facts do if rdf.validate_triple_structure(fact) != .None do return 0, false, .Invalid_Review
	if input.action == .Reject && len(input.canonical_facts) != 0 do return 0, false, .Invalid_Review
	if existing_id := transaction.operational_review_index[input.key]; existing_id != 0 {
		existing, found := operational_review_for_key(&transaction.operational_state, input.key)
		if !found || existing.id != existing_id do return 0, false, .Corruption
		canonical_graph := term_id_for(&transaction.state, input.canonical_graph)
		if canonical_graph == 0 || existing.candidate_graph != candidate_graph || existing.canonical_graph != canonical_graph || existing.action != u8(input.action) || existing.reviewed_at != input.reviewed_at {
			return 0, false, .Invalid_Review
		}
		if len(input.candidate_memberships) != count_operational_review_members(&transaction.operational_state, existing.id) ||
			len(input.evidence_links) != count_operational_review_evidence(&transaction.operational_state, existing.id) ||
			len(input.canonical_facts) != count_operational_review_canonical(&transaction.operational_state, existing.id) {
			return 0, false, .Invalid_Review
		}
		for membership in input.candidate_memberships do if !operational_review_has_member(&transaction.operational_state, existing.id, membership) do return 0, false, .Invalid_Review
		for link in input.evidence_links do if !operational_review_has_evidence(&transaction.operational_state, existing.id, link) do return 0, false, .Invalid_Review
		for fact in input.canonical_facts {
			triple := triple_id_for(&transaction.state, fact)
			membership, _ := live_membership(&transaction.state, canonical_graph, triple)
			if triple == 0 || membership == 0 || !operational_review_has_canonical(&transaction.operational_state, existing.id, membership) do return 0, false, .Invalid_Review
		}
		return existing.id, false, .None
	}
	term_count := len(transaction.state.terms)
	canonical_graph, canonical_error := intern_transaction_graph(transaction, true, input.canonical_graph)
	if canonical_error != .None || canonical_graph == 0 || canonical_graph == candidate_graph do return 0, false, canonical_error != .None ? canonical_error : .Invalid_Review
	canonical_memberships := make([dynamic]u64)
	defer delete(canonical_memberships)
	for fact in input.canonical_facts {
		membership, assert_error := assert(transaction, true, input.canonical_graph, fact)
		if assert_error != .None || operational_contains_u64(canonical_memberships[:], membership) do return 0, false, assert_error != .None ? assert_error : .Invalid_Review
		if _, append_error := append(&canonical_memberships, membership); append_error != nil do return 0, false, .Out_Of_Memory
	}
	key, key_error := own_operational_string(&transaction.operational_state, input.key)
	if key_error != .None do return 0, false, key_error
	reviewed_at, reviewed_at_error := own_operational_string(&transaction.operational_state, input.reviewed_at)
	if reviewed_at_error != .None do return 0, false, reviewed_at_error
	review = u64(len(transaction.operational_state.reviews) + 1)
	if _, append_error := append(&transaction.operational_state.reviews, Operational_Review_Entry{id = review, key = key, candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = u8(input.action), reviewed_at = reviewed_at, from = transaction.next}); append_error != nil do return 0, false, .Out_Of_Memory
	transaction.operational_review_index[key] = review
	for membership in input.candidate_memberships do if _, append_error := append(&transaction.operational_state.review_members, Operational_Review_Member_Entry{review = review, membership = membership}); append_error != nil do return 0, false, .Out_Of_Memory
	for link in input.evidence_links do if _, append_error := append(&transaction.operational_state.review_evidence, Operational_Review_Evidence_Entry{review = review, evidence_link = link}); append_error != nil do return 0, false, .Out_Of_Memory
	for membership in canonical_memberships do if _, append_error := append(&transaction.operational_state.review_canonical, Operational_Review_Canonical_Entry{review = review, membership = membership}); append_error != nil do return 0, false, .Out_Of_Memory
	if len(transaction.state.terms) != term_count do transaction.changed = true
	transaction.changed = true
	return review, true, .None
}

@(private) count_operational_review_members :: proc(state: ^Operational_State, review: u64) -> int {
	count := 0
	for value in state.review_members do if value.review == review do count += 1
	return count
}

@(private) count_operational_review_evidence :: proc(state: ^Operational_State, review: u64) -> int {
	count := 0
	for value in state.review_evidence do if value.review == review do count += 1
	return count
}

@(private) count_operational_review_canonical :: proc(state: ^Operational_State, review: u64) -> int {
	count := 0
	for value in state.review_canonical do if value.review == review do count += 1
	return count
}
