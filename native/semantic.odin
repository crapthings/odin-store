// The native semantic admission state is intentionally separate from the S2
// oracle. It owns the exact values reconstructed from immutable extents and
// will later drive S4 transactions and delta encoding.
package native

import "core:strings"
import rdf "odin-rdf:rdf"
import store_format "../format"

Scope_Entry :: struct {
	id:  u64,
	key: string,
}

Triple_Entry :: struct {
	id:        u64,
	subject:   u64,
	predicate: u64,
	object:    u64,
}

Membership_Entry :: struct {
	id:     u64,
	graph:  u64,
	triple: u64,
	from:   u64,
	until:  u64,
}

Evidence_Entry :: struct {
	id:       u64,
	membership: u64,
	source:   string,
	locator:  string,
	from:     u64,
}

Semantic_State :: struct {
	scopes:      [dynamic]Scope_Entry,
	terms:       [dynamic]rdf.Term,
	triples:     [dynamic]Triple_Entry,
	memberships: [dynamic]Membership_Entry,
	evidence:    [dynamic]Evidence_Entry,
	owned:       [dynamic]string,
}

Evidence_Input :: struct {
	source:  string,
	locator: string,
}

// These keys exist only for the lifetime of a writer Transaction. They reduce
// admission from repeated linear scans to expected constant-time lookup while
// keeping Semantic_State itself simple, serializable, and independently
// replayable from immutable extents.
@(private) Triple_Key :: struct {
	subject:   u64,
	predicate: u64,
	object:    u64,
}

@(private) Membership_Key :: struct {
	graph:  u64,
	triple: u64,
}

@(private) Evidence_Key :: struct {
	membership: u64,
	source:     string,
	locator:    string,
}

// Operational transaction keys are ephemeral admission accelerators. They
// mirror immutable ledger identity exactly but are never persisted or exposed
// as a second authority. They keep one bulk S6 transaction linear rather than
// rescanning every previously admitted operational record.
@(private) Operational_Locator_Key :: struct { document: u64, locator: string }
@(private) Operational_Chunk_Key :: struct { document: u64, ordinal: u32 }
@(private) Operational_Attempt_Key :: struct { chunk: u64, profile: string, config_digest: [32]byte }
@(private) Operational_Link_Key :: struct { membership, document, locator, chunk, attempt: u64 }

// Open reconstructs semantic state from trusted immutable extents after the
// independent format verifier has accepted their closure. These ephemeral
// indexes keep that replay linear without persisting or exposing a second
// authority for RDF identity.
@(private) Load_Indexes :: struct {
	scopes:          map[string]bool,
	terms:           map[rdf.Term]u64,
	triples:         map[Triple_Key]u64,
	live_memberships: map[Membership_Key]u64,
	evidence:        map[Evidence_Key]bool,
}

@(private) init_load_indexes :: proc(indexes: ^Load_Indexes) {
	indexes^ = {
		scopes = make(map[string]bool),
		terms = make(map[rdf.Term]u64),
		triples = make(map[Triple_Key]u64),
		live_memberships = make(map[Membership_Key]u64),
		evidence = make(map[Evidence_Key]bool),
	}
}

@(private) destroy_load_indexes :: proc(indexes: ^Load_Indexes) {
	if indexes == nil do return
	delete(indexes.evidence)
	delete(indexes.live_memberships)
	delete(indexes.triples)
	delete(indexes.terms)
	delete(indexes.scopes)
	indexes^ = {}
}

// Transaction owns a deep-cloned semantic state. Persistence encodes it only
// after every semantic admission check has succeeded.
Transaction :: struct {
	base:              ^Store,
	state:             Semantic_State,
	operational_state: Operational_State,
	lock:              Writer_Lock,
	term_index: map[rdf.Term]u64,
	triple_index: map[Triple_Key]u64,
	live_membership_index: map[Membership_Key]u64,
	evidence_index: map[Evidence_Key]u64,
	operational_document_index: map[[32]byte]u64,
	operational_locator_index: map[Operational_Locator_Key]u64,
	operational_chunk_index: map[Operational_Chunk_Key]u64,
	operational_document_chunk_count: map[u64]u32,
	operational_attempt_index: map[Operational_Attempt_Key]u64,
	operational_link_index: map[Operational_Link_Key]u64,
	operational_review_index: map[string]u64,
	next:              u64,
	changed:           bool,
	operational_ledger: bool,
	active:            bool,
}

@(private) init_transaction_indexes :: proc(transaction: ^Transaction) {
	transaction.term_index = make(map[rdf.Term]u64)
	transaction.triple_index = make(map[Triple_Key]u64)
	transaction.live_membership_index = make(map[Membership_Key]u64)
	transaction.evidence_index = make(map[Evidence_Key]u64)
	transaction.operational_document_index = make(map[[32]byte]u64)
	transaction.operational_locator_index = make(map[Operational_Locator_Key]u64)
	transaction.operational_chunk_index = make(map[Operational_Chunk_Key]u64)
	transaction.operational_document_chunk_count = make(map[u64]u32)
	transaction.operational_attempt_index = make(map[Operational_Attempt_Key]u64)
	transaction.operational_link_index = make(map[Operational_Link_Key]u64)
	transaction.operational_review_index = make(map[string]u64)
	for term, index in transaction.state.terms do transaction.term_index[term] = u64(index + 1)
	for triple in transaction.state.triples do transaction.triple_index[{subject = triple.subject, predicate = triple.predicate, object = triple.object}] = triple.id
	for membership in transaction.state.memberships do if membership.until == 0 do transaction.live_membership_index[{graph = membership.graph, triple = membership.triple}] = membership.id
	for evidence in transaction.state.evidence do transaction.evidence_index[{membership = evidence.membership, source = evidence.source, locator = evidence.locator}] = evidence.id
	for document in transaction.operational_state.documents do transaction.operational_document_index[document.digest] = document.id
	for locator in transaction.operational_state.locators do transaction.operational_locator_index[{document = locator.document, locator = locator.locator}] = locator.id
	for chunk in transaction.operational_state.chunks {
		transaction.operational_chunk_index[{document = chunk.document, ordinal = chunk.ordinal}] = chunk.id
		transaction.operational_document_chunk_count[chunk.document] += 1
	}
	for attempt in transaction.operational_state.attempts do transaction.operational_attempt_index[{chunk = attempt.chunk, profile = attempt.profile, config_digest = attempt.config_digest}] = attempt.id
	for link in transaction.operational_state.evidence_links do transaction.operational_link_index[{membership = link.membership, document = link.document, locator = link.locator, chunk = link.chunk, attempt = link.attempt}] = link.id
	for review in transaction.operational_state.reviews do transaction.operational_review_index[review.key] = review.id
}

@(private) destroy_transaction_indexes :: proc(transaction: ^Transaction) {
	if transaction == nil do return
	delete(transaction.live_membership_index)
	delete(transaction.triple_index)
	delete(transaction.term_index)
	delete(transaction.operational_review_index)
	delete(transaction.operational_link_index)
	delete(transaction.operational_attempt_index)
	delete(transaction.operational_document_chunk_count)
	delete(transaction.operational_chunk_index)
	delete(transaction.operational_locator_index)
	delete(transaction.operational_document_index)
	delete(transaction.evidence_index)
	transaction.term_index, transaction.triple_index, transaction.live_membership_index, transaction.evidence_index = nil, nil, nil, nil
	transaction.operational_document_index, transaction.operational_locator_index, transaction.operational_chunk_index, transaction.operational_document_chunk_count, transaction.operational_attempt_index, transaction.operational_link_index, transaction.operational_review_index = nil, nil, nil, nil, nil, nil, nil
}

@(private) init_semantic_state :: proc(state: ^Semantic_State) -> Error {
	if state == nil do return .Invalid_Transaction
	state^ = {
		scopes = make([dynamic]Scope_Entry),
		terms = make([dynamic]rdf.Term),
		triples = make([dynamic]Triple_Entry),
		memberships = make([dynamic]Membership_Entry),
		evidence = make([dynamic]Evidence_Entry),
		owned = make([dynamic]string),
	}
	return .None
}

destroy_semantic_state :: proc(state: ^Semantic_State) {
	if state == nil do return
	for value in state.owned do delete(value)
	delete(state.owned)
	delete(state.evidence)
	delete(state.memberships)
	delete(state.triples)
	delete(state.terms)
	delete(state.scopes)
	state^ = {}
}

@(private) own_string :: proc(state: ^Semantic_State, value: string) -> (string, Error) {
	if len(value) == 0 do return "", .None
	owned, clone_error := strings.clone(value)
	if clone_error != nil do return "", .Out_Of_Memory
	if _, append_error := append(&state.owned, owned); append_error != nil {
		delete(owned)
		return "", .Out_Of_Memory
	}
	return owned, .None
}

@(private) normalized_language :: proc(state: ^Semantic_State, value: string) -> (string, Error) {
	if len(value) == 0 do return "", .None
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	for index in 0..<len(value) {
		byte_value := value[index]
		if byte_value >= 'A' && byte_value <= 'Z' do byte_value += 'a' - 'A'
		if strings.write_byte(&builder, byte_value) != 1 do return "", .Out_Of_Memory
	}
	return own_string(state, strings.to_string(builder))
}

@(private) clone_term :: proc(state: ^Semantic_State, source: rdf.Term) -> (rdf.Term, Error) {
	stored := source
	var_error: Error
	stored.value, var_error = own_string(state, source.value)
	if var_error != .None do return {}, var_error
	stored.datatype, var_error = own_string(state, source.datatype)
	if var_error != .None do return {}, var_error
	stored.language, var_error = normalized_language(state, source.language)
	if var_error != .None do return {}, var_error
	return stored, .None
}

@(private) ascii_fold_equal :: proc(left, right: string) -> bool {
	if len(left) != len(right) do return false
	for index in 0..<len(left) {
		left_byte, right_byte := left[index], right[index]
		if left_byte >= 'A' && left_byte <= 'Z' do left_byte += 'a' - 'A'
		if right_byte >= 'A' && right_byte <= 'Z' do right_byte += 'a' - 'A'
		if left_byte != right_byte do return false
	}
	return true
}

@(private) term_equal :: proc(left, right: rdf.Term) -> bool {
	return left.kind == right.kind && left.value == right.value &&
		left.datatype == right.datatype && ascii_fold_equal(left.language, right.language) &&
		left.scope == right.scope
}

@(private) scope_exists :: proc(state: ^Semantic_State, id: u64) -> bool {
	for record in state.scopes do if record.id == id do return true
	return false
}

@(private) term_at :: proc(state: ^Semantic_State, id: u64) -> (rdf.Term, bool) {
	if id == 0 || id > u64(len(state.terms)) do return {}, false
	return state.terms[int(id - 1)], true
}

@(private) triple_at :: proc(state: ^Semantic_State, id: u64) -> (Triple_Entry, bool) {
	if id == 0 || id > u64(len(state.triples)) do return {}, false
	return state.triples[int(id - 1)], true
}

@(private) membership_at :: proc(state: ^Semantic_State, id: u64) -> (^Membership_Entry, bool) {
	if id == 0 || id > u64(len(state.memberships)) do return nil, false
	return &state.memberships[int(id - 1)], true
}

@(private) clone_semantic_state :: proc(source, destination: ^Semantic_State) -> Error {
	if init_error := init_semantic_state(destination); init_error != .None do return init_error
	for record, index in source.scopes {
		key, key_error := own_string(destination, record.key)
		if key_error != .None || record.id != u64(index + 1) { destroy_semantic_state(destination); return key_error == .None ? .Corruption : key_error }
		if _, append_error := append(&destination.scopes, Scope_Entry{id = record.id, key = key}); append_error != nil { destroy_semantic_state(destination); return .Out_Of_Memory }
	}
	for term in source.terms {
		stored, term_error := clone_term(destination, term)
		if term_error != .None { destroy_semantic_state(destination); return term_error }
		if _, append_error := append(&destination.terms, stored); append_error != nil { destroy_semantic_state(destination); return .Out_Of_Memory }
	}
	for record in source.triples {
		if _, append_error := append(&destination.triples, record); append_error != nil { destroy_semantic_state(destination); return .Out_Of_Memory }
	}
	for record in source.memberships {
		if _, append_error := append(&destination.memberships, record); append_error != nil { destroy_semantic_state(destination); return .Out_Of_Memory }
	}
	for record in source.evidence {
		source_value, source_error := own_string(destination, record.source)
		if source_error != .None { destroy_semantic_state(destination); return source_error }
		locator, locator_error := own_string(destination, record.locator)
		if locator_error != .None { destroy_semantic_state(destination); return locator_error }
		if _, append_error := append(&destination.evidence, Evidence_Entry{id = record.id, membership = record.membership, source = source_value, locator = locator, from = record.from}); append_error != nil { destroy_semantic_state(destination); return .Out_Of_Memory }
	}
	return .None
}

@(private) term_id_for :: proc(state: ^Semantic_State, source: rdf.Term) -> u64 {
	if rdf.validate_term_structure(source) != .None do return 0
	for stored, index in state.terms do if term_equal(stored, source) do return u64(index + 1)
	return 0
}

@(private) intern_term :: proc(state: ^Semantic_State, source: rdf.Term) -> (id: u64, created: bool, error: Error) {
	if rdf.validate_term_structure(source) != .None do return 0, false, .Invalid_Triple
	if source.kind == .Blank_Node && !scope_exists(state, u64(source.scope)) do return 0, false, .Unsupported_Blank_Scope
	if existing := term_id_for(state, source); existing != 0 do return existing, false, .None
	stored, clone_error := clone_term(state, source)
	if clone_error != .None do return 0, false, clone_error
	if _, append_error := append(&state.terms, stored); append_error != nil do return 0, false, .Out_Of_Memory
	return u64(len(state.terms)), true, .None
}

@(private) triple_id_for :: proc(state: ^Semantic_State, source: rdf.Triple) -> u64 {
	if rdf.validate_triple_structure(source) != .None do return 0
	subject, predicate, object := term_id_for(state, source.subject), term_id_for(state, source.predicate), term_id_for(state, source.object)
	if subject == 0 || predicate == 0 || object == 0 do return 0
	for record in state.triples do if record.subject == subject && record.predicate == predicate && record.object == object do return record.id
	return 0
}

@(private) intern_triple :: proc(state: ^Semantic_State, source: rdf.Triple) -> (id: u64, created: bool, error: Error) {
	if rdf.validate_triple_structure(source) != .None do return 0, false, .Invalid_Triple
	if existing := triple_id_for(state, source); existing != 0 do return existing, false, .None
	subject, _, subject_error := intern_term(state, source.subject)
	if subject_error != .None do return 0, false, subject_error
	predicate, _, predicate_error := intern_term(state, source.predicate)
	if predicate_error != .None do return 0, false, predicate_error
	object, _, object_error := intern_term(state, source.object)
	if object_error != .None do return 0, false, object_error
	if _, append_error := append(&state.triples, Triple_Entry{id = u64(len(state.triples) + 1), subject = subject, predicate = predicate, object = object}); append_error != nil do return 0, false, .Out_Of_Memory
	return u64(len(state.triples)), true, .None
}

@(private) intern_graph :: proc(state: ^Semantic_State, named: bool, graph: rdf.Term) -> (u64, Error) {
	if !named do return 0, .None
	if (graph.kind != .IRI && graph.kind != .Blank_Node) || rdf.validate_term_structure(graph) != .None do return 0, .Invalid_Graph
	id, _, term_error := intern_term(state, graph)
	if term_error != .None do return 0, term_error
	return id, .None
}

@(private) live_membership :: proc(state: ^Semantic_State, graph, triple: u64) -> (id: u64, membership_index: int) {
	for record, index in state.memberships do if record.graph == graph && record.triple == triple && record.until == 0 do return record.id, index
	return 0, -1
}

@(private) append_transaction_evidence :: proc(transaction: ^Transaction, membership, generation: u64, input: Evidence_Input) -> (created: bool, error: Error) {
	if transaction == nil || !transaction.active do return false, .Invalid_Transaction
	if len(input.source) == 0 || len(input.locator) == 0 || len(input.source) > 8 * 1024 * 1024 || len(input.locator) > 8 * 1024 * 1024 do return false, .Invalid_Evidence
	if _, exists := transaction.evidence_index[{membership = membership, source = input.source, locator = input.locator}]; exists do return false, .None
	source, source_error := own_string(&transaction.state, input.source)
	if source_error != .None do return false, source_error
	locator, locator_error := own_string(&transaction.state, input.locator)
	if locator_error != .None do return false, locator_error
	if _, append_error := append(&transaction.state.evidence, Evidence_Entry{id = u64(len(transaction.state.evidence) + 1), membership = membership, source = source, locator = locator, from = generation}); append_error != nil do return false, .Out_Of_Memory
	transaction.evidence_index[{membership = membership, source = source, locator = locator}] = u64(len(transaction.state.evidence))
	return true, .None
}

begin :: proc(store: ^Store) -> (Transaction, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	// S6 has a distinct atomic admission protocol. The older RDF-only
	// Transaction path must not publish semantic deltas that omit the required
	// operational ledger, indexes, and operational digest.
	if store.operational_ledger do return {}, .Unsupported_Format
	if store.writer_active do return {}, .Writer_Busy
	lock, lock_error := acquire_writer_lock(store.root)
	if lock_error != .None do return {}, lock_error
	staged: Semantic_State
	if clone_error := clone_semantic_state(&store.state, &staged); clone_error != .None {
		release_writer_lock(&lock)
		return {}, clone_error
	}
	store.writer_active = true
	result := Transaction{base = store, state = staged, lock = lock, next = store.generation + 1, active = true}
	init_transaction_indexes(&result)
	return result, .None
}

abort :: proc(transaction: ^Transaction) {
	if transaction == nil || !transaction.active do return
	destroy_transaction_indexes(transaction)
	destroy_semantic_state(&transaction.state)
	if transaction.operational_ledger do destroy_operational_state(&transaction.operational_state)
	transaction.base.writer_active = false
	release_writer_lock(&transaction.lock)
	transaction^ = {}
}

@(private) intern_transaction_term :: proc(transaction: ^Transaction, source: rdf.Term) -> (id: u64, created: bool, error: Error) {
	if transaction == nil || !transaction.active do return 0, false, .Invalid_Transaction
	if rdf.validate_term_structure(source) != .None do return 0, false, .Invalid_Triple
	if source.kind == .Blank_Node && !scope_exists(&transaction.state, u64(source.scope)) do return 0, false, .Unsupported_Blank_Scope
	if existing, found := transaction.term_index[source]; found do return existing, false, .None
	if existing := term_id_for(&transaction.state, source); existing != 0 do return existing, false, .None
	stored, clone_error := clone_term(&transaction.state, source)
	if clone_error != .None do return 0, false, clone_error
	if _, append_error := append(&transaction.state.terms, stored); append_error != nil do return 0, false, .Out_Of_Memory
	id = u64(len(transaction.state.terms))
	transaction.term_index[stored] = id
	return id, true, .None
}

@(private) intern_transaction_triple :: proc(transaction: ^Transaction, source: rdf.Triple) -> (id: u64, created: bool, error: Error) {
	if transaction == nil || !transaction.active do return 0, false, .Invalid_Transaction
	if rdf.validate_triple_structure(source) != .None do return 0, false, .Invalid_Triple
	subject, _, subject_error := intern_transaction_term(transaction, source.subject)
	if subject_error != .None do return 0, false, subject_error
	predicate, _, predicate_error := intern_transaction_term(transaction, source.predicate)
	if predicate_error != .None do return 0, false, predicate_error
	object, _, object_error := intern_transaction_term(transaction, source.object)
	if object_error != .None do return 0, false, object_error
	key := Triple_Key{subject = subject, predicate = predicate, object = object}
	if existing, found := transaction.triple_index[key]; found do return existing, false, .None
	id = u64(len(transaction.state.triples) + 1)
	if _, append_error := append(&transaction.state.triples, Triple_Entry{id = id, subject = subject, predicate = predicate, object = object}); append_error != nil do return 0, false, .Out_Of_Memory
	transaction.triple_index[key] = id
	return id, true, .None
}

@(private) intern_transaction_graph :: proc(transaction: ^Transaction, named: bool, graph: rdf.Term) -> (u64, Error) {
	if !named do return 0, .None
	if (graph.kind != .IRI && graph.kind != .Blank_Node) || rdf.validate_term_structure(graph) != .None do return 0, .Invalid_Graph
	id, _, term_error := intern_transaction_term(transaction, graph)
	return id, term_error
}

// declare_import_scope assigns the persisted scope ID that an ingestion layer
// must place into rdf.Blank_Node_Scope before admitting parser-produced blank
// nodes. It deliberately does not treat transient parser scope integers as
// durable identities.
declare_import_scope :: proc(transaction: ^Transaction, key: string) -> (rdf.Blank_Node_Scope, Error) {
	if transaction == nil || !transaction.active do return 0, .Invalid_Transaction
	if len(key) == 0 || len(key) > 8 * 1024 * 1024 do return 0, .Invalid_Transaction
	for record in transaction.state.scopes do if record.key == key do return rdf.Blank_Node_Scope(record.id), .None
	owned_key, key_error := own_string(&transaction.state, key)
	if key_error != .None do return 0, key_error
	id := u64(len(transaction.state.scopes) + 1)
	if _, append_error := append(&transaction.state.scopes, Scope_Entry{id = id, key = owned_key}); append_error != nil do return 0, .Out_Of_Memory
	transaction.changed = true
	return rdf.Blank_Node_Scope(id), .None
}

// assert records RDF Dataset set semantics: one live Membership per
// (graph, Triple), plus separately deduplicated Evidence occurrences.
assert :: proc(transaction: ^Transaction, named: bool, graph: rdf.Term, triple: rdf.Triple, evidence: []Evidence_Input = nil) -> (u64, Error) {
	if transaction == nil || !transaction.active do return 0, .Invalid_Transaction
	triple_id, triple_created, triple_error := intern_transaction_triple(transaction, triple)
	if triple_error != .None do return 0, triple_error
	graph_id, graph_error := intern_transaction_graph(transaction, named, graph)
	if graph_error != .None do return 0, graph_error
	key := Membership_Key{graph = graph_id, triple = triple_id}
	membership := transaction.live_membership_index[key]
	if membership == 0 {
		membership = u64(len(transaction.state.memberships) + 1)
		if _, append_error := append(&transaction.state.memberships, Membership_Entry{id = membership, graph = graph_id, triple = triple_id, from = transaction.next}); append_error != nil do return 0, .Out_Of_Memory
		transaction.live_membership_index[key] = membership
		transaction.changed = true
	}
	if triple_created do transaction.changed = true
	for input in evidence {
		created, evidence_error := append_transaction_evidence(transaction, membership, transaction.next, input)
		if evidence_error != .None do return 0, evidence_error
		if created do transaction.changed = true
	}
	return membership, .None
}

retract :: proc(transaction: ^Transaction, named: bool, graph: rdf.Term, triple: rdf.Triple) -> Error {
	if transaction == nil || !transaction.active do return .Invalid_Transaction
	if rdf.validate_triple_structure(triple) != .None do return .Invalid_Triple
	if named && ((graph.kind != .IRI && graph.kind != .Blank_Node) || rdf.validate_term_structure(graph) != .None) do return .Invalid_Graph
	triple_id := triple_id_for(&transaction.state, triple)
	if triple_id == 0 do return .None
	graph_id := u64(0)
	if named {
		graph_id = term_id_for(&transaction.state, graph)
		if graph_id == 0 do return .None
	}
	_, membership_index := live_membership(&transaction.state, graph_id, triple_id)
	if membership_index < 0 do return .None
	transaction.state.memberships[membership_index].until = transaction.next
	transaction.live_membership_index[Membership_Key{graph = graph_id, triple = triple_id}] = 0
	transaction.changed = true
	return .None
}

@(private) next_semantic_record :: proc(payload: []byte, position: ^int) -> (record_type: u8, body: []byte, present: bool, error: Error) {
	if position^ == len(payload) do return 0, nil, false, .None
	if position^ < 0 || len(payload) - position^ < 8 do return 0, nil, false, .Corruption
	kind, version := payload[position^], payload[position^ + 1]
	flags, flags_ok := read_u32_le(payload, position^ + 2)
	// The low two bytes are flags and the high two are the first half of the
	// payload length; use the full u32 read below after checking that flags are
	// zero. This keeps all native arithmetic explicit.
	if !flags_ok || u16(flags & 0xffff) != 0 || version != 1 || kind == 0 do return 0, nil, false, .Corruption
	body_bytes, body_ok := read_u32_le(payload, position^ + 4)
	if !body_ok || body_bytes > 16 * 1024 * 1024 do return 0, nil, false, .Corruption
	body_start := position^ + 8
	if u64(body_bytes) > u64(len(payload) - body_start) do return 0, nil, false, .Corruption
	body_end := body_start + int(body_bytes)
	padded_end := (body_end + 7) & ~int(7)
	if padded_end < body_end || padded_end > len(payload) do return 0, nil, false, .Corruption
	for byte_value in payload[body_end:padded_end] do if byte_value != 0 do return 0, nil, false, .Corruption
	position^ = padded_end
	return kind, payload[body_start:body_end], true, .None
}

@(private) read_field_string :: proc(body: []byte, position: ^int, maximum: int) -> (string, bool) {
	length, length_ok := read_u32_le(body, position^)
	if !length_ok || length > u32(maximum) do return "", false
	start := position^ + 4
	if u64(length) > u64(len(body) - start) do return "", false
	position^ = start + int(length)
	return string(body[start:position^]), true
}

@(private) load_scope_record :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, body: []byte) -> Error {
	id, id_ok := read_u64_le(body, 0)
	position := 8
	key, key_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	if !id_ok || !key_ok || position != len(body) || id != u64(len(state.scopes) + 1) || len(key) == 0 do return .Corruption
	if indexes.scopes[key] do return .Corruption
	owned_key, key_error := own_string(state, key)
	if key_error != .None do return key_error
	if _, append_error := append(&state.scopes, Scope_Entry{id = id, key = owned_key}); append_error != nil do return .Out_Of_Memory
	indexes.scopes[owned_key] = true
	return .None
}

@(private) load_term_record :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, body: []byte) -> Error {
	if len(body) < 36 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	kind := body[8]
	for byte_value in body[9:16] do if byte_value != 0 do return .Corruption
	scope, scope_ok := read_u64_le(body, 16)
	position := 24
	value, value_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	language, language_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	datatype, datatype_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	if !id_ok || !scope_ok || !value_ok || !language_ok || !datatype_ok || position != len(body) || id != u64(len(state.terms) + 1) do return .Corruption
	term := rdf.Term{kind = rdf.Term_Kind(kind), value = value, language = language, datatype = datatype, scope = rdf.Blank_Node_Scope(scope)}
	if rdf.validate_term_structure(term) != .None do return .Corruption
	if term.kind == .Blank_Node && !scope_exists(state, scope) do return .Corruption
	if term.kind != .Blank_Node && scope != 0 do return .Corruption
	if indexes.terms[term] != 0 do return .Corruption
	stored, clone_error := clone_term(state, term)
	if clone_error != .None do return clone_error
	if _, append_error := append(&state.terms, stored); append_error != nil do return .Out_Of_Memory
	indexes.terms[stored] = id
	return .None
}

@(private) load_triple_record :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, body: []byte) -> Error {
	if len(body) != 32 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	subject, subject_ok := read_u64_le(body, 8)
	predicate, predicate_ok := read_u64_le(body, 16)
	object, object_ok := read_u64_le(body, 24)
	if !id_ok || !subject_ok || !predicate_ok || !object_ok || id != u64(len(state.triples) + 1) do return .Corruption
	subject_term, subject_found := term_at(state, subject)
	predicate_term, predicate_found := term_at(state, predicate)
	object_term, object_found := term_at(state, object)
	if !subject_found || !predicate_found || !object_found || rdf.validate_triple_structure(rdf.Triple{subject = subject_term, predicate = predicate_term, object = object_term}) != .None do return .Corruption
	key := Triple_Key{subject = subject, predicate = predicate, object = object}
	if indexes.triples[key] != 0 do return .Corruption
	if _, append_error := append(&state.triples, Triple_Entry{id = id, subject = subject, predicate = predicate, object = object}); append_error != nil do return .Out_Of_Memory
	indexes.triples[key] = id
	return .None
}

@(private) load_membership_open_record :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, body: []byte, generation: u64) -> Error {
	if len(body) != 32 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	graph, graph_ok := read_u64_le(body, 8)
	triple, triple_ok := read_u64_le(body, 16)
	from, from_ok := read_u64_le(body, 24)
	if !id_ok || !graph_ok || !triple_ok || !from_ok || id != u64(len(state.memberships) + 1) || from == 0 || from > generation do return .Corruption
	if _, found := triple_at(state, triple); !found do return .Corruption
	if graph != 0 {
		graph_term, graph_found := term_at(state, graph)
		if !graph_found || (graph_term.kind != .IRI && graph_term.kind != .Blank_Node) do return .Corruption
	}
	key := Membership_Key{graph = graph, triple = triple}
	if indexes.live_memberships[key] != 0 do return .Corruption
	if _, append_error := append(&state.memberships, Membership_Entry{id = id, graph = graph, triple = triple, from = from}); append_error != nil do return .Out_Of_Memory
	indexes.live_memberships[key] = id
	return .None
}

@(private) load_membership_close_record :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, body: []byte, generation: u64) -> Error {
	if len(body) != 16 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	until, until_ok := read_u64_le(body, 8)
	membership, membership_found := membership_at(state, id)
	if !id_ok || !until_ok || !membership_found || until == 0 || until > generation || membership.until != 0 || until <= membership.from do return .Corruption
	membership.until = until
	indexes.live_memberships[{graph = membership.graph, triple = membership.triple}] = 0
	return .None
}

@(private) load_evidence_record :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, body: []byte, generation: u64) -> Error {
	if len(body) < 32 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	membership_id, membership_ok := read_u64_le(body, 8)
	from, from_ok := read_u64_le(body, 16)
	position := 24
	source, source_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	locator, locator_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	membership, membership_found := membership_at(state, membership_id)
	if !id_ok || !membership_ok || !from_ok || !source_ok || !locator_ok || position != len(body) || id != u64(len(state.evidence) + 1) || !membership_found || from == 0 || from > generation || len(source) == 0 || len(locator) == 0 do return .Corruption
	if indexes.evidence[{membership = membership.id, source = source, locator = locator}] do return .Corruption
	owned_source, source_error := own_string(state, source)
	if source_error != .None do return source_error
	owned_locator, locator_error := own_string(state, locator)
	if locator_error != .None do return locator_error
	if _, append_error := append(&state.evidence, Evidence_Entry{id = id, membership = membership.id, source = owned_source, locator = owned_locator, from = from}); append_error != nil do return .Out_Of_Memory
	indexes.evidence[{membership = membership.id, source = owned_source, locator = owned_locator}] = true
	return .None
}

@(private) load_semantic_extent :: proc(state: ^Semantic_State, indexes: ^Load_Indexes, data: []byte, generation: u64) -> Error {
	object, object_error := store_format.parse_extent(data)
	if object_error != .None do return format_error(object_error)
	if object.kind != .Semantic_Checkpoint && object.kind != .Semantic_Delta do return .Corruption
	payload_start := store_format.OBJECT_HEADER_BYTES
	payload_end := payload_start + int(object.payload_bytes)
	position, count := 0, u32(0)
	for {
		record_type, body, present, record_error := next_semantic_record(data[payload_start:payload_end], &position)
		if record_error != .None do return record_error
		if !present do break
		apply_error: Error
		switch record_type {
		case 0x01: apply_error = load_scope_record(state, indexes, body)
		case 0x02: apply_error = load_term_record(state, indexes, body)
		case 0x03: apply_error = load_triple_record(state, indexes, body)
		case 0x04: apply_error = load_membership_open_record(state, indexes, body, generation)
		case 0x05: apply_error = load_membership_close_record(state, indexes, body, generation)
		case 0x06: apply_error = load_evidence_record(state, indexes, body, generation)
		case: return .Corruption
		}
		if apply_error != .None do return apply_error
		if count == max(u32) do return .Corruption
		count += 1
	}
	return count == object.record_count ? .None : .Corruption
}

load_semantic_closure :: proc(state: ^Semantic_State, extents: []store_format.Extent_Input, info: store_format.Manifest_Info) -> Error {
	if state == nil do return .Invalid_Transaction
	if init_error := init_semantic_state(state); init_error != .None do return init_error
	indexes: Load_Indexes
	init_load_indexes(&indexes)
	defer destroy_load_indexes(&indexes)
	for input in extents {
		if extent_error := load_semantic_extent(state, &indexes, input.bytes, info.Generation); extent_error != .None { destroy_semantic_state(state); return extent_error }
	}
	if info.Next_Scope != u64(len(state.scopes) + 1) ||
		info.Next_Term != u64(len(state.terms) + 1) ||
		info.Next_Triple != u64(len(state.triples) + 1) ||
		info.Next_Membership != u64(len(state.memberships) + 1) ||
		info.Next_Evidence != u64(len(state.evidence) + 1) {
		destroy_semantic_state(state)
		return .Corruption
	}
	return .None
}

// load_verified_semantic_closure materializes Store-owned RDF values from an
// opaque format handoff that the full operational verifier has already
// accepted. It deliberately retains native structural checks and ownership,
// but does not parse raw extents or rebuild the verifier's temporary maps.
@(private) load_verified_semantic_closure :: proc(state: ^Semantic_State, closure: ^store_format.Verified_Operational_Closure, info: store_format.Manifest_Info) -> Error {
	if state == nil do return .Invalid_Transaction
	generation, _, _, _, closure_error := store_format.verified_operational_closure_info(closure)
	if closure_error != .None || generation != info.Generation do return .Corruption
	counts, counts_error := store_format.verified_semantic_counts(closure)
	if counts_error != .None || info.Next_Scope != counts.Scopes + 1 || info.Next_Term != counts.Terms + 1 ||
		info.Next_Triple != counts.Triples + 1 || info.Next_Membership != counts.Memberships + 1 || info.Next_Evidence != counts.Evidence + 1 {
		return .Corruption
	}
	if init_error := init_semantic_state(state); init_error != .None do return init_error
	completed := false
	defer if !completed do destroy_semantic_state(state)
	for id in u64(1)..<counts.Scopes + 1 {
		value, value_error := store_format.verified_semantic_scope(closure, id)
		if value_error != .None || value.ID != id || len(value.Key) == 0 do return .Corruption
		key, key_error := own_string(state, string(value.Key))
		if key_error != .None do return key_error
		if _, append_error := append(&state.scopes, Scope_Entry{id = value.ID, key = key}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Terms + 1 {
		value, value_error := store_format.verified_semantic_term(closure, id)
		if value_error != .None || value.ID != id do return .Corruption
		term := rdf.Term{kind = rdf.Term_Kind(value.Kind), value = string(value.Value), language = string(value.Language), datatype = string(value.Datatype), scope = rdf.Blank_Node_Scope(value.Scope)}
		if rdf.validate_term_structure(term) != .None || (term.kind == .Blank_Node && !scope_exists(state, value.Scope)) || (term.kind != .Blank_Node && value.Scope != 0) do return .Corruption
		stored, clone_error := clone_term(state, term)
		if clone_error != .None do return clone_error
		if _, append_error := append(&state.terms, stored); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Triples + 1 {
		value, value_error := store_format.verified_semantic_triple(closure, id)
		if value_error != .None || value.ID != id do return .Corruption
		subject, subject_found := term_at(state, value.Subject)
		predicate, predicate_found := term_at(state, value.Predicate)
		object, object_found := term_at(state, value.Object)
		if !subject_found || !predicate_found || !object_found || rdf.validate_triple_structure(rdf.Triple{subject = subject, predicate = predicate, object = object}) != .None do return .Corruption
		if _, append_error := append(&state.triples, Triple_Entry{id = value.ID, subject = value.Subject, predicate = value.Predicate, object = value.Object}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Memberships + 1 {
		value, value_error := store_format.verified_semantic_membership(closure, id)
		if value_error != .None || value.ID != id || value.From == 0 || value.From > generation || (value.Until != 0 && (value.Until > generation || value.Until <= value.From)) do return .Corruption
		if _, triple_found := triple_at(state, value.Triple); !triple_found do return .Corruption
		if value.Graph != 0 {
			graph, graph_found := term_at(state, value.Graph)
			if !graph_found || (graph.kind != .IRI && graph.kind != .Blank_Node) do return .Corruption
		}
		if _, append_error := append(&state.memberships, Membership_Entry{id = value.ID, graph = value.Graph, triple = value.Triple, from = value.From, until = value.Until}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Evidence + 1 {
		value, value_error := store_format.verified_semantic_evidence(closure, id)
		if value_error != .None || value.ID != id || value.From == 0 || value.From > generation || len(value.Source) == 0 || len(value.Locator) == 0 do return .Corruption
		membership, membership_found := membership_at(state, value.Membership)
		if !membership_found do return .Corruption
		source, source_error := own_string(state, string(value.Source))
		if source_error != .None do return source_error
		locator, locator_error := own_string(state, string(value.Locator))
		if locator_error != .None do return locator_error
		if _, append_error := append(&state.evidence, Evidence_Entry{id = value.ID, membership = membership.id, source = source, locator = locator, from = value.From}); append_error != nil do return .Out_Of_Memory
	}
	completed = true
	return .None
}
