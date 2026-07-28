// The S6 operational ledger is deliberately separate from RDF Membership
// identity. It is an independent authoritative plane that will later be
// persisted and committed atomically with semantic records.
package reference

import "core:strings"
import rdf "odin-rdf:rdf"

Document_Version_ID :: distinct u64
Source_Locator_ID   :: distinct u64
Chunk_ID            :: distinct u64
Attempt_ID          :: distinct u64
Evidence_Link_ID    :: distinct u64
Review_ID           :: distinct u64

INVALID_DOCUMENT_VERSION_ID :: Document_Version_ID(0)
INVALID_SOURCE_LOCATOR_ID   :: Source_Locator_ID(0)
INVALID_CHUNK_ID            :: Chunk_ID(0)
INVALID_ATTEMPT_ID          :: Attempt_ID(0)
INVALID_EVIDENCE_LINK_ID    :: Evidence_Link_ID(0)
INVALID_REVIEW_ID           :: Review_ID(0)

Document_Version_Record :: struct {
	id:         Document_Version_ID,
	digest:     [32]byte,
	byte_count: u64,
	from:       Generation,
}

Source_Locator_Record :: struct {
	id:       Source_Locator_ID,
	document: Document_Version_ID,
	locator:  string,
	from:     Generation,
}

Chunk_Record :: struct {
	id:       Chunk_ID,
	document: Document_Version_ID,
	ordinal:  u32,
	digest:   [32]byte,
	start:    u64,
	end:      u64,
	from:     Generation,
}

Extraction_Attempt_Record :: struct {
	id:                      Attempt_ID,
	chunk:                   Chunk_ID,
	profile_version:         string,
	extractor_config_digest: [32]byte,
	candidate_graph:         Graph_ID,
	from:                    Generation,
}

Evidence_Link_Record :: struct {
	id:        Evidence_Link_ID,
	evidence:  Evidence_ID,
	membership: Membership_ID,
	document:  Document_Version_ID,
	locator:   Source_Locator_ID,
	chunk:     Chunk_ID,
	attempt:   Attempt_ID,
	from:      Generation,
}

Review_Action :: enum { Approve, Reject, Relate }

Review_Decision_Record :: struct {
	id:              Review_ID,
	key:             string,
	candidate_graph: Graph_ID,
	canonical_graph: Graph_ID,
	action:          Review_Action,
	reviewed_at:     string,
	from:            Generation,
}

Review_Membership_Record :: struct {
	review:     Review_ID,
	membership: Membership_ID,
}

Review_Evidence_Record :: struct {
	review:        Review_ID,
	evidence_link: Evidence_Link_ID,
}

Review_Canonical_Record :: struct {
	review:     Review_ID,
	membership: Membership_ID,
}

Chunk_Input :: struct {
	ordinal: u32,
	digest:  [32]byte,
	start:   u64,
	end:     u64,
}

Document_Admission_Input :: struct {
	digest:         [32]byte,
	byte_count:     u64,
	source_locator: string,
	chunks:         []Chunk_Input,
}

Extraction_Attempt_Input :: struct {
	chunk:                   Chunk_ID,
	profile_version:         string,
	extractor_config_digest: [32]byte,
	candidate_graph:         rdf.Term,
}

Evidence_Link_Input :: struct {
	membership: Membership_ID,
	document:   Document_Version_ID,
	locator:    Source_Locator_ID,
	chunk:      Chunk_ID,
	attempt:    Attempt_ID,
}

Review_Input :: struct {
	key:                   string,
	candidate_graph:       rdf.Term,
	canonical_graph:       rdf.Term,
	action:                Review_Action,
	reviewed_at:           string,
	candidate_memberships: []Membership_ID,
	evidence_links:        []Evidence_Link_ID,
	canonical_facts:       []rdf.Triple,
}

init_operational_state :: proc(store: ^Store) -> Error {
	if store == nil do return .Invalid_Transaction
	store.documents = make([dynamic]Document_Version_Record)
	store.locators = make([dynamic]Source_Locator_Record)
	store.chunks = make([dynamic]Chunk_Record)
	store.attempts = make([dynamic]Extraction_Attempt_Record)
	store.evidence_links = make([dynamic]Evidence_Link_Record)
	store.reviews = make([dynamic]Review_Decision_Record)
	store.review_members = make([dynamic]Review_Membership_Record)
	store.review_evidence = make([dynamic]Review_Evidence_Record)
	store.review_canonical = make([dynamic]Review_Canonical_Record)
	store.next_document = Document_Version_ID(1)
	store.next_locator = Source_Locator_ID(1)
	store.next_chunk = Chunk_ID(1)
	store.next_attempt = Attempt_ID(1)
	store.next_evidence_link = Evidence_Link_ID(1)
	store.next_review = Review_ID(1)
	return .None
}

destroy_operational_state :: proc(store: ^Store) {
	if store == nil do return
	delete(store.review_evidence)
	delete(store.review_members)
	delete(store.review_canonical)
	delete(store.reviews)
	delete(store.evidence_links)
	delete(store.attempts)
	delete(store.chunks)
	delete(store.locators)
	delete(store.documents)
	store.documents, store.locators, store.chunks, store.attempts = nil, nil, nil, nil
	store.evidence_links, store.reviews, store.review_members, store.review_evidence, store.review_canonical = nil, nil, nil, nil, nil
}

@(private) clone_operational_state :: proc(source, destination: ^Store) -> Error {
	for record in source.documents do if _, append_error := append(&destination.documents, record); append_error != nil do return .Out_Of_Memory
	for record in source.locators {
		locator, clone_error := clone_string(destination, record.locator)
		if clone_error != .None do return clone_error
		if _, append_error := append(&destination.locators, Source_Locator_Record{id = record.id, document = record.document, locator = locator, from = record.from}); append_error != nil do return .Out_Of_Memory
	}
	for record in source.chunks do if _, append_error := append(&destination.chunks, record); append_error != nil do return .Out_Of_Memory
	for record in source.attempts {
		profile, clone_error := clone_string(destination, record.profile_version)
		if clone_error != .None do return clone_error
		if _, append_error := append(&destination.attempts, Extraction_Attempt_Record{id = record.id, chunk = record.chunk, profile_version = profile, extractor_config_digest = record.extractor_config_digest, candidate_graph = record.candidate_graph, from = record.from}); append_error != nil do return .Out_Of_Memory
	}
	for record in source.evidence_links do if _, append_error := append(&destination.evidence_links, record); append_error != nil do return .Out_Of_Memory
	for record in source.reviews {
		key, clone_error := clone_string(destination, record.key)
		if clone_error != .None do return clone_error
		reviewed_at, reviewed_at_error := clone_string(destination, record.reviewed_at)
		if reviewed_at_error != .None do return reviewed_at_error
		if _, append_error := append(&destination.reviews, Review_Decision_Record{id = record.id, key = key, candidate_graph = record.candidate_graph, canonical_graph = record.canonical_graph, action = record.action, reviewed_at = reviewed_at, from = record.from}); append_error != nil do return .Out_Of_Memory
	}
	for record in source.review_members do if _, append_error := append(&destination.review_members, record); append_error != nil do return .Out_Of_Memory
	for record in source.review_evidence do if _, append_error := append(&destination.review_evidence, record); append_error != nil do return .Out_Of_Memory
	for record in source.review_canonical do if _, append_error := append(&destination.review_canonical, record); append_error != nil do return .Out_Of_Memory
	destination.next_document = source.next_document
	destination.next_locator = source.next_locator
	destination.next_chunk = source.next_chunk
	destination.next_attempt = source.next_attempt
	destination.next_evidence_link = source.next_evidence_link
	destination.next_review = source.next_review
	return .None
}

@(private) digest_equal :: proc(left, right: [32]byte) -> bool {
	for index in 0..<len(left) do if left[index] != right[index] do return false
	return true
}

@(private) digest_present :: proc(value: [32]byte) -> bool {
	for part in value do if part != 0 do return true
	return false
}

@(private) document_record :: proc(store: ^Store, id: Document_Version_ID) -> (Document_Version_Record, bool) {
	for record in store.documents do if record.id == id do return record, true
	return {}, false
}

@(private) locator_record :: proc(store: ^Store, id: Source_Locator_ID) -> (Source_Locator_Record, bool) {
	for record in store.locators do if record.id == id do return record, true
	return {}, false
}

@(private) chunk_record :: proc(store: ^Store, id: Chunk_ID) -> (Chunk_Record, bool) {
	for record in store.chunks do if record.id == id do return record, true
	return {}, false
}

@(private) attempt_record :: proc(store: ^Store, id: Attempt_ID) -> (Extraction_Attempt_Record, bool) {
	for record in store.attempts do if record.id == id do return record, true
	return {}, false
}

@(private) evidence_link_record :: proc(store: ^Store, id: Evidence_Link_ID) -> (Evidence_Link_Record, bool) {
	for record in store.evidence_links do if record.id == id do return record, true
	return {}, false
}

@(private) membership_record :: proc(store: ^Store, id: Membership_ID) -> (Membership_Record, bool) {
	for record in store.memberships do if record.id == id do return record, true
	return {}, false
}

@(private) document_id_for :: proc(store: ^Store, digest: [32]byte) -> Document_Version_ID {
	for record in store.documents do if digest_equal(record.digest, digest) do return record.id
	return INVALID_DOCUMENT_VERSION_ID
}

@(private) locator_id_for :: proc(store: ^Store, document: Document_Version_ID, locator: string) -> Source_Locator_ID {
	for record in store.locators do if record.document == document && record.locator == locator do return record.id
	return INVALID_SOURCE_LOCATOR_ID
}

@(private) chunk_id_for :: proc(store: ^Store, document: Document_Version_ID, ordinal: u32) -> Chunk_ID {
	for record in store.chunks do if record.document == document && record.ordinal == ordinal do return record.id
	return INVALID_CHUNK_ID
}

@(private) attempt_id_for :: proc(store: ^Store, chunk: Chunk_ID, profile_version: string, config_digest: [32]byte) -> Attempt_ID {
	for record in store.attempts do if record.chunk == chunk && record.profile_version == profile_version && digest_equal(record.extractor_config_digest, config_digest) do return record.id
	return INVALID_ATTEMPT_ID
}

@(private) evidence_link_id_for :: proc(store: ^Store, input: Evidence_Link_Input) -> Evidence_Link_ID {
	for record in store.evidence_links {
		if record.membership == input.membership && record.document == input.document && record.locator == input.locator && record.chunk == input.chunk && record.attempt == input.attempt do return record.id
	}
	return INVALID_EVIDENCE_LINK_ID
}

@(private) review_record_for_key :: proc(store: ^Store, key: string) -> (Review_Decision_Record, bool) {
	for record in store.reviews do if record.key == key do return record, true
	return {}, false
}

@(private) review_record :: proc(store: ^Store, id: Review_ID) -> (Review_Decision_Record, bool) {
	for record in store.reviews do if record.id == id do return record, true
	return {}, false
}

@(private) evidence_record :: proc(store: ^Store, id: Evidence_ID) -> (Evidence_Record, bool) {
	for record in store.evidence do if record.id == id do return record, true
	return {}, false
}

@(private) valid_named_graph :: proc(term: rdf.Term) -> bool {
	return (term.kind == .IRI || term.kind == .Blank_Node) && rdf.validate_term_structure(term) == .None
}

@(private) validate_document_input :: proc(input: Document_Admission_Input) -> Error {
	if !digest_present(input.digest) || len(input.source_locator) == 0 do return .Invalid_Document
	for chunk, index in input.chunks {
		if chunk.ordinal != u32(index) || !digest_present(chunk.digest) || chunk.end < chunk.start || chunk.end > input.byte_count do return .Invalid_Chunk
	}
	return .None
}

@(private) chunk_matches_input :: proc(record: Chunk_Record, input: Chunk_Input) -> bool {
	return record.ordinal == input.ordinal && digest_equal(record.digest, input.digest) && record.start == input.start && record.end == input.end
}

@(private) document_chunk_count :: proc(store: ^Store, document: Document_Version_ID) -> int {
	count := 0
	for record in store.chunks do if record.document == document do count += 1
	return count
}

// admit_document_version admits an immutable source identity and its complete,
// application-supplied chunk list. Equal source bytes return the existing
// version; a new permitted locator is still recorded transactionally.
admit_document_version :: proc(transaction: ^Transaction, input: Document_Admission_Input) -> (Document_Version_ID, Source_Locator_ID, bool, Error) {
	if transaction == nil || !transaction.active do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, .Invalid_Transaction
	if input_error := validate_document_input(input); input_error != .None do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, input_error
	document := document_id_for(&transaction.state, input.digest)
	created := document == INVALID_DOCUMENT_VERSION_ID
	if created {
		document = transaction.state.next_document
		transaction.state.next_document += 1
		if _, append_error := append(&transaction.state.documents, Document_Version_Record{id = document, digest = input.digest, byte_count = input.byte_count, from = transaction.next}); append_error != nil do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, .Out_Of_Memory
		for chunk in input.chunks {
			id := transaction.state.next_chunk
			transaction.state.next_chunk += 1
			if _, append_error := append(&transaction.state.chunks, Chunk_Record{id = id, document = document, ordinal = chunk.ordinal, digest = chunk.digest, start = chunk.start, end = chunk.end, from = transaction.next}); append_error != nil do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, .Out_Of_Memory
		}
		transaction.changed = true
	} else {
		record, found := document_record(&transaction.state, document)
		if !found || record.byte_count != input.byte_count || document_chunk_count(&transaction.state, document) != len(input.chunks) do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, .Invalid_Document
		for chunk in input.chunks {
			id := chunk_id_for(&transaction.state, document, chunk.ordinal)
			chunk_value, chunk_found := chunk_record(&transaction.state, id)
			if !chunk_found || !chunk_matches_input(chunk_value, chunk) do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, .Invalid_Chunk
		}
	}
	locator := locator_id_for(&transaction.state, document, input.source_locator)
	if locator == INVALID_SOURCE_LOCATOR_ID {
		owned, own_error := clone_string(&transaction.state, input.source_locator)
		if own_error != .None do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, own_error
		locator = transaction.state.next_locator
		transaction.state.next_locator += 1
		if _, append_error := append(&transaction.state.locators, Source_Locator_Record{id = locator, document = document, locator = owned, from = transaction.next}); append_error != nil do return INVALID_DOCUMENT_VERSION_ID, INVALID_SOURCE_LOCATOR_ID, false, .Out_Of_Memory
		transaction.changed = true
	}
	return document, locator, created, .None
}

// admit_extraction_attempt enforces the exact S6 retry key. A completed retry
// never creates a second attempt, graph term, or candidate Membership.
admit_extraction_attempt :: proc(transaction: ^Transaction, input: Extraction_Attempt_Input) -> (Attempt_ID, bool, Error) {
	if transaction == nil || !transaction.active do return INVALID_ATTEMPT_ID, false, .Invalid_Transaction
	if !valid_named_graph(input.candidate_graph) || len(input.profile_version) == 0 || !digest_present(input.extractor_config_digest) do return INVALID_ATTEMPT_ID, false, .Invalid_Attempt
	if _, found := chunk_record(&transaction.state, input.chunk); !found do return INVALID_ATTEMPT_ID, false, .Invalid_Attempt
	if existing := attempt_id_for(&transaction.state, input.chunk, input.profile_version, input.extractor_config_digest); existing != INVALID_ATTEMPT_ID {
		record, found := attempt_record(&transaction.state, existing)
		graph := graph_id_for(&transaction.state, true, input.candidate_graph)
		if !found || graph == DEFAULT_GRAPH_ID || record.candidate_graph != graph do return INVALID_ATTEMPT_ID, false, .Invalid_Attempt
		return existing, false, .None
	}
	term_before := len(transaction.state.terms)
	graph, graph_error := intern_graph(&transaction.state, true, input.candidate_graph)
	if graph_error != .None do return INVALID_ATTEMPT_ID, false, graph_error
	profile, clone_error := clone_string(&transaction.state, input.profile_version)
	if clone_error != .None do return INVALID_ATTEMPT_ID, false, clone_error
	attempt := transaction.state.next_attempt
	transaction.state.next_attempt += 1
	if _, append_error := append(&transaction.state.attempts, Extraction_Attempt_Record{id = attempt, chunk = input.chunk, profile_version = profile, extractor_config_digest = input.extractor_config_digest, candidate_graph = graph, from = transaction.next}); append_error != nil do return INVALID_ATTEMPT_ID, false, .Out_Of_Memory
	if len(transaction.state.terms) != term_before do transaction.changed = true
	transaction.changed = true
	return attempt, true, .None
}

@(private) evidence_id_for :: proc(store: ^Store, membership: Membership_ID, input: Evidence_Input) -> Evidence_ID {
	for record in store.evidence do if record.membership == membership && record.source_revision == input.source_revision && record.chunk == input.chunk do return record.id
	return Evidence_ID(0)
}

@(private) append_document_evidence :: proc(store: ^Store, membership: Membership_ID, document: Document_Version_Record, chunk: Chunk_Record, born: Generation) -> (Evidence_ID, bool, Error) {
	revision := strings.builder_make()
	defer strings.builder_destroy(&revision)
	chunk_key := strings.builder_make()
	defer strings.builder_destroy(&chunk_key)
	if strings.write_string(&revision, "sha256:") != len("sha256:") || strings.write_int(&chunk_key, int(chunk.ordinal)) == 0 do return Evidence_ID(0), false, .Out_Of_Memory
	hex := "0123456789abcdef"
	for part in document.digest {
		if strings.write_byte(&revision, hex[part >> 4]) != 1 || strings.write_byte(&revision, hex[part & 0xf]) != 1 do return Evidence_ID(0), false, .Out_Of_Memory
	}
	input := Evidence_Input{source_revision = strings.to_string(revision), chunk = strings.to_string(chunk_key)}
	created, evidence_error := append_evidence(store, membership, input, born)
	if evidence_error != .None do return Evidence_ID(0), false, evidence_error
	id := evidence_id_for(store, membership, input)
	if id == Evidence_ID(0) do return Evidence_ID(0), false, .Invalid_Evidence_Link
	return id, created, .None
}

// attach_evidence_link adds a machine-checkable grounding to a Membership. It
// also ensures one compatible generic RDF Evidence occurrence exists, while
// retaining the attempt and locator distinctions in the operational record.
attach_evidence_link :: proc(transaction: ^Transaction, input: Evidence_Link_Input) -> (Evidence_Link_ID, bool, Error) {
	if transaction == nil || !transaction.active do return INVALID_EVIDENCE_LINK_ID, false, .Invalid_Transaction
	if _, found := membership_record(&transaction.state, input.membership); !found do return INVALID_EVIDENCE_LINK_ID, false, .Invalid_Evidence_Link
	document, document_found := document_record(&transaction.state, input.document)
	locator, locator_found := locator_record(&transaction.state, input.locator)
	chunk, chunk_found := chunk_record(&transaction.state, input.chunk)
	attempt, attempt_found := attempt_record(&transaction.state, input.attempt)
	if !document_found || !locator_found || !chunk_found || !attempt_found || locator.document != document.id || chunk.document != document.id || attempt.chunk != chunk.id do return INVALID_EVIDENCE_LINK_ID, false, .Invalid_Evidence_Link
	if existing := evidence_link_id_for(&transaction.state, input); existing != INVALID_EVIDENCE_LINK_ID do return existing, false, .None
	evidence, _, evidence_error := append_document_evidence(&transaction.state, input.membership, document, chunk, transaction.next)
	if evidence_error != .None do return INVALID_EVIDENCE_LINK_ID, false, evidence_error
	link := transaction.state.next_evidence_link
	transaction.state.next_evidence_link += 1
	if _, append_error := append(&transaction.state.evidence_links, Evidence_Link_Record{id = link, evidence = evidence, membership = input.membership, document = input.document, locator = input.locator, chunk = input.chunk, attempt = input.attempt, from = transaction.next}); append_error != nil do return INVALID_EVIDENCE_LINK_ID, false, .Out_Of_Memory
	transaction.changed = true
	return link, true, .None
}

@(private) membership_in_graph :: proc(store: ^Store, id: Membership_ID, graph: Graph_ID) -> bool {
	record, found := membership_record(store, id)
	return found && record.graph == graph && record.until == Generation(0)
}

@(private) evidence_link_in_graph :: proc(store: ^Store, id: Evidence_Link_ID, graph: Graph_ID) -> bool {
	record, found := evidence_link_record(store, id)
	return found && membership_in_graph(store, record.membership, graph)
}

@(private) contains_membership :: proc(values: []Membership_ID, target: Membership_ID) -> bool {
	for value in values do if value == target do return true
	return false
}

@(private) contains_evidence_link :: proc(values: []Evidence_Link_ID, target: Evidence_Link_ID) -> bool {
	for value in values do if value == target do return true
	return false
}

@(private) review_member_count :: proc(store: ^Store, review: Review_ID) -> int {
	count := 0
	for record in store.review_members do if record.review == review do count += 1
	return count
}

@(private) review_has_member :: proc(store: ^Store, review: Review_ID, membership: Membership_ID) -> bool {
	for record in store.review_members do if record.review == review && record.membership == membership do return true
	return false
}

@(private) review_evidence_count :: proc(store: ^Store, review: Review_ID) -> int {
	count := 0
	for record in store.review_evidence do if record.review == review do count += 1
	return count
}

@(private) review_has_evidence :: proc(store: ^Store, review: Review_ID, evidence_link: Evidence_Link_ID) -> bool {
	for record in store.review_evidence do if record.review == review && record.evidence_link == evidence_link do return true
	return false
}

@(private) review_canonical_count :: proc(store: ^Store, review: Review_ID) -> int {
	count := 0
	for record in store.review_canonical do if record.review == review do count += 1
	return count
}

@(private) review_has_canonical :: proc(store: ^Store, review: Review_ID, membership: Membership_ID) -> bool {
	for record in store.review_canonical do if record.review == review && record.membership == membership do return true
	return false
}

// apply_review records an idempotent explicit human decision and only the
// caller-supplied canonical facts. It contains no label, SKOS, or merge logic.
apply_review :: proc(transaction: ^Transaction, input: Review_Input) -> (Review_ID, bool, Error) {
	if transaction == nil || !transaction.active do return INVALID_REVIEW_ID, false, .Invalid_Transaction
	if len(input.key) == 0 || len(input.reviewed_at) == 0 || !valid_named_graph(input.candidate_graph) || !valid_named_graph(input.canonical_graph) do return INVALID_REVIEW_ID, false, .Invalid_Review
	candidate_graph := graph_id_for(&transaction.state, true, input.candidate_graph)
	if candidate_graph == DEFAULT_GRAPH_ID do return INVALID_REVIEW_ID, false, .Invalid_Review
	for membership, index in input.candidate_memberships {
		if contains_membership(input.candidate_memberships[:index], membership) || !membership_in_graph(&transaction.state, membership, candidate_graph) do return INVALID_REVIEW_ID, false, .Invalid_Review
	}
	for evidence_link, index in input.evidence_links {
		record, found := evidence_link_record(&transaction.state, evidence_link)
		if contains_evidence_link(input.evidence_links[:index], evidence_link) || !found || !evidence_link_in_graph(&transaction.state, evidence_link, candidate_graph) || !contains_membership(input.candidate_memberships, record.membership) do return INVALID_REVIEW_ID, false, .Invalid_Review
	}
	for fact in input.canonical_facts do if rdf.validate_triple_structure(fact) != .None do return INVALID_REVIEW_ID, false, .Invalid_Review
	if input.action == .Reject && len(input.canonical_facts) != 0 do return INVALID_REVIEW_ID, false, .Invalid_Review
	if existing, found := review_record_for_key(&transaction.state, input.key); found {
		canonical_graph := graph_id_for(&transaction.state, true, input.canonical_graph)
		if existing.candidate_graph != candidate_graph || existing.canonical_graph != canonical_graph || existing.action != input.action || existing.reviewed_at != input.reviewed_at do return INVALID_REVIEW_ID, false, .Invalid_Review
		if review_member_count(&transaction.state, existing.id) != len(input.candidate_memberships) || review_evidence_count(&transaction.state, existing.id) != len(input.evidence_links) || review_canonical_count(&transaction.state, existing.id) != len(input.canonical_facts) do return INVALID_REVIEW_ID, false, .Invalid_Review
		for membership in input.candidate_memberships do if !review_has_member(&transaction.state, existing.id, membership) do return INVALID_REVIEW_ID, false, .Invalid_Review
		for evidence_link in input.evidence_links do if !review_has_evidence(&transaction.state, existing.id, evidence_link) do return INVALID_REVIEW_ID, false, .Invalid_Review
		for fact in input.canonical_facts {
			triple := triple_id_for(&transaction.state, fact)
			membership, _ := live_membership(&transaction.state, canonical_graph, triple)
			if triple == INVALID_TRIPLE_ID || membership == INVALID_MEMBERSHIP_ID || !review_has_canonical(&transaction.state, existing.id, membership) do return INVALID_REVIEW_ID, false, .Invalid_Review
		}
		return existing.id, false, .None
	}
	term_before := len(transaction.state.terms)
	canonical_graph, canonical_error := intern_graph(&transaction.state, true, input.canonical_graph)
	if canonical_error != .None || canonical_graph == candidate_graph do return INVALID_REVIEW_ID, false, canonical_error != .None ? canonical_error : .Invalid_Review
	canonical_memberships := make([dynamic]Membership_ID)
	defer delete(canonical_memberships)
	for fact in input.canonical_facts {
		membership, assert_error := assert(transaction, true, input.canonical_graph, fact)
		if assert_error != .None || contains_membership(canonical_memberships[:], membership) do return INVALID_REVIEW_ID, false, assert_error != .None ? assert_error : .Invalid_Review
		if _, append_error := append(&canonical_memberships, membership); append_error != nil do return INVALID_REVIEW_ID, false, .Out_Of_Memory
	}
	key, clone_error := clone_string(&transaction.state, input.key)
	if clone_error != .None do return INVALID_REVIEW_ID, false, clone_error
	reviewed_at, reviewed_at_error := clone_string(&transaction.state, input.reviewed_at)
	if reviewed_at_error != .None do return INVALID_REVIEW_ID, false, reviewed_at_error
	review := transaction.state.next_review
	transaction.state.next_review += 1
	if _, append_error := append(&transaction.state.reviews, Review_Decision_Record{id = review, key = key, candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = input.action, reviewed_at = reviewed_at, from = transaction.next}); append_error != nil do return INVALID_REVIEW_ID, false, .Out_Of_Memory
	for membership in input.candidate_memberships do if _, append_error := append(&transaction.state.review_members, Review_Membership_Record{review = review, membership = membership}); append_error != nil do return INVALID_REVIEW_ID, false, .Out_Of_Memory
	for evidence_link in input.evidence_links do if _, append_error := append(&transaction.state.review_evidence, Review_Evidence_Record{review = review, evidence_link = evidence_link}); append_error != nil do return INVALID_REVIEW_ID, false, .Out_Of_Memory
	for membership in canonical_memberships do if _, append_error := append(&transaction.state.review_canonical, Review_Canonical_Record{review = review, membership = membership}); append_error != nil do return INVALID_REVIEW_ID, false, .Out_Of_Memory
	if len(transaction.state.terms) != term_before do transaction.changed = true
	transaction.changed = true
	return review, true, .None
}

document_version_count :: proc(snapshot: ^Snapshot) -> int { return snapshot != nil && snapshot.valid ? len(snapshot.state.documents) : 0 }
source_locator_count :: proc(snapshot: ^Snapshot) -> int { return snapshot != nil && snapshot.valid ? len(snapshot.state.locators) : 0 }
chunk_count :: proc(snapshot: ^Snapshot) -> int { return snapshot != nil && snapshot.valid ? len(snapshot.state.chunks) : 0 }
attempt_count :: proc(snapshot: ^Snapshot) -> int { return snapshot != nil && snapshot.valid ? len(snapshot.state.attempts) : 0 }
evidence_link_count :: proc(snapshot: ^Snapshot) -> int { return snapshot != nil && snapshot.valid ? len(snapshot.state.evidence_links) : 0 }
review_decision_count :: proc(snapshot: ^Snapshot) -> int { return snapshot != nil && snapshot.valid ? len(snapshot.state.reviews) : 0 }

document_version_for_digest :: proc(snapshot: ^Snapshot, digest: [32]byte) -> Document_Version_ID {
	if snapshot == nil || !snapshot.valid do return INVALID_DOCUMENT_VERSION_ID
	return document_id_for(&snapshot.state, digest)
}

chunk_for_document_ordinal :: proc(snapshot: ^Snapshot, document: Document_Version_ID, ordinal: u32) -> Chunk_ID {
	if snapshot == nil || !snapshot.valid do return INVALID_CHUNK_ID
	return chunk_id_for(&snapshot.state, document, ordinal)
}

attempt_for_key :: proc(snapshot: ^Snapshot, chunk: Chunk_ID, profile_version: string, config_digest: [32]byte) -> Attempt_ID {
	if snapshot == nil || !snapshot.valid do return INVALID_ATTEMPT_ID
	return attempt_id_for(&snapshot.state, chunk, profile_version, config_digest)
}

@(private) write_digest_key :: proc(output: ^strings.Builder, value: [32]byte) -> bool {
	hex := "0123456789abcdef"
	for part in value {
		if strings.write_byte(output, hex[part >> 4]) != 1 || strings.write_byte(output, hex[part & 0xf]) != 1 do return false
	}
	return true
}

@(private) write_document_key :: proc(output: ^strings.Builder, record: Document_Version_Record) -> bool {
	return write_digest_key(output, record.digest) && write_byte(output, '|') && write_u64(output, record.byte_count)
}

@(private) write_chunk_key :: proc(output: ^strings.Builder, state: ^Store, record: Chunk_Record) -> bool {
	document, found := document_record(state, record.document)
	return found && write_document_key(output, document) && write_byte(output, '|') &&
		write_u64(output, u64(record.ordinal)) && write_byte(output, '|') &&
		write_digest_key(output, record.digest) && write_byte(output, '|') &&
		write_u64(output, record.start) && write_byte(output, '|') && write_u64(output, record.end)
}

@(private) write_graph_key :: proc(output: ^strings.Builder, state: ^Store, graph: Graph_ID) -> bool {
	if graph == DEFAULT_GRAPH_ID do return write_text(output, "D")
	term, found := term_at(state, Term_ID(graph))
	return found && write_term_key(output, term)
}

@(private) write_attempt_key :: proc(output: ^strings.Builder, state: ^Store, record: Extraction_Attempt_Record) -> bool {
	chunk, chunk_found := chunk_record(state, record.chunk)
	return chunk_found && write_chunk_key(output, state, chunk) && write_byte(output, '|') &&
		write_field(output, record.profile_version) && write_byte(output, '|') &&
		write_digest_key(output, record.extractor_config_digest) && write_byte(output, '|') &&
		write_graph_key(output, state, record.candidate_graph)
}

@(private) write_evidence_link_key :: proc(output: ^strings.Builder, state: ^Store, record: Evidence_Link_Record) -> bool {
	membership, membership_found := membership_record(state, record.membership)
	document, document_found := document_record(state, record.document)
	locator, locator_found := locator_record(state, record.locator)
	chunk, chunk_found := chunk_record(state, record.chunk)
	attempt, attempt_found := attempt_record(state, record.attempt)
	evidence, evidence_found := evidence_record(state, record.evidence)
	return membership_found && document_found && locator_found && chunk_found && attempt_found && evidence_found &&
		locator.document == document.id && chunk.document == document.id && attempt.chunk == chunk.id && evidence.membership == membership.id &&
		write_membership_key(output, state, membership) && write_byte(output, '|') &&
		write_document_key(output, document) && write_byte(output, '|') && write_field(output, locator.locator) && write_byte(output, '|') &&
		write_chunk_key(output, state, chunk) && write_byte(output, '|') && write_attempt_key(output, state, attempt) && write_byte(output, '|') &&
		write_field(output, evidence.source_revision) && write_byte(output, '|') && write_field(output, evidence.chunk)
}

@(private) append_operational_line :: proc(lines: ^[dynamic]string, builder: ^strings.Builder) -> State_Digest_Error {
	if !write_byte(builder, '\n') do return .Out_Of_Memory
	return append_line(lines, builder)
}

// operational_state_digest covers the non-RDF authoritative records needed to
// resume an ingestion workflow. It intentionally omits local IDs and record
// order, but includes Generation and every immutable relationship.
operational_state_digest :: proc(snapshot: ^Snapshot, output: ^strings.Builder) -> State_Digest_Error {
	if snapshot == nil || !snapshot.valid || output == nil do return .Invalid_Snapshot
	lines := make([dynamic]string)
	defer destroy_lines(&lines)
	for record in snapshot.state.documents {
		builder := strings.builder_make()
		if !write_text(&builder, "D|") || !write_document_key(&builder, record) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.locators {
		document, found := document_record(&snapshot.state, record.document)
		builder := strings.builder_make()
		if !found || !write_text(&builder, "L|") || !write_document_key(&builder, document) || !write_byte(&builder, '|') || !write_field(&builder, record.locator) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.chunks {
		builder := strings.builder_make()
		if !write_text(&builder, "C|") || !write_chunk_key(&builder, &snapshot.state, record) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.attempts {
		builder := strings.builder_make()
		if !write_text(&builder, "A|") || !write_attempt_key(&builder, &snapshot.state, record) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.evidence_links {
		builder := strings.builder_make()
		if !write_text(&builder, "X|") || !write_evidence_link_key(&builder, &snapshot.state, record) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.reviews {
		builder := strings.builder_make()
		if !write_text(&builder, "R|") || !write_field(&builder, record.key) || !write_byte(&builder, '|') || !write_graph_key(&builder, &snapshot.state, record.candidate_graph) || !write_byte(&builder, '|') || !write_graph_key(&builder, &snapshot.state, record.canonical_graph) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.action)) || !write_byte(&builder, '|') || !write_field(&builder, record.reviewed_at) || !write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.review_members {
		review, review_found := review_record(&snapshot.state, record.review)
		membership, membership_found := membership_record(&snapshot.state, record.membership)
		builder := strings.builder_make()
		if !review_found || !membership_found || !write_text(&builder, "RM|") || !write_field(&builder, review.key) || !write_byte(&builder, '|') || !write_membership_key(&builder, &snapshot.state, membership) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.review_evidence {
		review, review_found := review_record(&snapshot.state, record.review)
		link, link_found := evidence_link_record(&snapshot.state, record.evidence_link)
		builder := strings.builder_make()
		if !review_found || !link_found || !write_text(&builder, "RX|") || !write_field(&builder, review.key) || !write_byte(&builder, '|') || !write_evidence_link_key(&builder, &snapshot.state, link) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	for record in snapshot.state.review_canonical {
		review, review_found := review_record(&snapshot.state, record.review)
		membership, membership_found := membership_record(&snapshot.state, record.membership)
		builder := strings.builder_make()
		if !review_found || !membership_found || !write_text(&builder, "RC|") || !write_field(&builder, review.key) || !write_byte(&builder, '|') || !write_membership_key(&builder, &snapshot.state, membership) {
			strings.builder_destroy(&builder)
			return .Invalid_State
		}
		error := append_operational_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return error
	}
	sort_lines(lines[:])
	canonical := strings.builder_make()
	defer strings.builder_destroy(&canonical)
	if !write_text(&canonical, "odin-store-operational-v1|") || !write_u64(&canonical, u64(snapshot.state.generation)) || !write_byte(&canonical, '\n') do return .Out_Of_Memory
	for line in lines do if !write_text(&canonical, line) do return .Out_Of_Memory
	temporary := strings.builder_make()
	defer strings.builder_destroy(&temporary)
	if !write_sha256_hex(&temporary, strings.to_string(canonical)) || !write_text(output, strings.to_string(temporary)) do return .Out_Of_Memory
	return .None
}
