// Package reference is the deliberately simple semantic oracle for odin-store.
// It optimizes for auditable RDF Dataset behavior, not storage performance.
package reference

import "core:strings"
import rdf "odin-rdf:rdf"

Term_ID       :: distinct u64
Triple_ID     :: distinct u64
Graph_ID      :: distinct u64
Membership_ID :: distinct u64
Evidence_ID   :: distinct u64
Generation    :: distinct u64

INVALID_TERM_ID       :: Term_ID(0)
INVALID_TRIPLE_ID     :: Triple_ID(0)
DEFAULT_GRAPH_ID      :: Graph_ID(0)
INVALID_MEMBERSHIP_ID :: Membership_ID(0)

// Error reports semantic and transactional failures. No error exposes a
// partially committed base Store because all mutation happens in Transaction.state.
Error :: enum {
	None,
	Invalid_Triple,
	Invalid_Graph,
	Invalid_Evidence,
	Invalid_Document,
	Invalid_Chunk,
	Invalid_Attempt,
	Invalid_Evidence_Link,
	Invalid_Review,
	Stale_Derived_Layer,
	Invalid_Transaction,
	Writer_Busy,
	Out_Of_Memory,
}

error_message :: proc(code: Error) -> string {
	switch code {
	case .None:                return "no error"
	case .Invalid_Triple:      return "invalid RDF triple"
	case .Invalid_Graph:       return "invalid RDF graph name"
	case .Invalid_Evidence:    return "invalid evidence occurrence"
	case .Invalid_Document:    return "invalid immutable document version"
	case .Invalid_Chunk:       return "invalid document chunk record"
	case .Invalid_Attempt:     return "invalid extraction attempt"
	case .Invalid_Evidence_Link:return "invalid structured evidence link"
	case .Invalid_Review:      return "invalid explicit review decision"
	case .Stale_Derived_Layer: return "derived layer does not match snapshot generation"
	case .Invalid_Transaction: return "invalid or inactive transaction"
	case .Writer_Busy:         return "store already has an active writer"
	case .Out_Of_Memory:       return "out of memory"
	}
	return "unknown reference-store error"
}

// Triple_Record has structural identity only. It may have no Memberships.
Triple_Record :: struct {
	subject:   Term_ID,
	predicate: Term_ID,
	object:    Term_ID,
}

// Membership_Record is one assertion lifetime. At most one record with the
// same graph/triple pair is live (until == zero) at a time.
Membership_Record :: struct {
	id:     Membership_ID,
	graph:  Graph_ID,
	triple: Triple_ID,
	from:   Generation,
	until:  Generation,
}

Evidence_Input :: struct {
	source_revision: string,
	chunk:           string,
}

Evidence_Record :: struct {
	id:              Evidence_ID,
	membership:      Membership_ID,
	source_revision: string,
	chunk:           string,
	from:            Generation,
}

// Store owns every retained RDF lexical string and is mutable only through a
// Transaction. Its linear lookups are intentional: this is a semantic oracle.
Store :: struct {
	terms:            [dynamic]rdf.Term,
	triples:          [dynamic]Triple_Record,
	memberships:      [dynamic]Membership_Record,
	evidence:         [dynamic]Evidence_Record,
	documents:        [dynamic]Document_Version_Record,
	locators:         [dynamic]Source_Locator_Record,
	chunks:           [dynamic]Chunk_Record,
	attempts:         [dynamic]Extraction_Attempt_Record,
	evidence_links:   [dynamic]Evidence_Link_Record,
	reviews:          [dynamic]Review_Decision_Record,
	review_members:   [dynamic]Review_Membership_Record,
	review_evidence:  [dynamic]Review_Evidence_Record,
	review_canonical: [dynamic]Review_Canonical_Record,
	owned:            [dynamic]string,
	generation:       Generation,
	next_membership:  Membership_ID,
	next_evidence:    Evidence_ID,
	next_document:    Document_Version_ID,
	next_locator:     Source_Locator_ID,
	next_chunk:       Chunk_ID,
	next_attempt:     Attempt_ID,
	next_evidence_link: Evidence_Link_ID,
	next_review:      Review_ID,
	writer_active:    bool,
}

// Snapshot owns an independent Store clone. Later commits to the source Store
// cannot alter scan results or lexical-value lifetime in this snapshot.
Snapshot :: struct {
	state: Store,
	valid: bool,
}

// Derived_Layer owns an explicit, rebuildable view over one asserted base
// Generation. It is intentionally separate from Store.asserted Memberships.
Derived_Layer :: struct {
	base_generation: Generation,
	ruleset:         string,
	version:         string,
	facts:           [dynamic]rdf.Quad,
	owned:           [dynamic]string,
	valid:           bool,
}

// Transaction owns an isolated staged clone. Commit replaces the base only
// after all staged operations succeed; abort always discards the clone.
Transaction :: struct {
	base:       ^Store,
	state:      Store,
	next:       Generation,
	changed:    bool,
	active:     bool,
}

Quad_Sink :: #type proc(quad: rdf.Quad, data: rawptr) -> bool

init :: proc(store: ^Store) -> Error {
	store^ = {
		terms = make([dynamic]rdf.Term),
		triples = make([dynamic]Triple_Record),
		memberships = make([dynamic]Membership_Record),
		evidence = make([dynamic]Evidence_Record),
		owned = make([dynamic]string),
		next_membership = Membership_ID(1),
		next_evidence = Evidence_ID(1),
	}
	return init_operational_state(store)
}

destroy :: proc(store: ^Store) {
	destroy_operational_state(store)
	for value in store.owned do delete(value)
	delete(store.owned)
	delete(store.evidence)
	delete(store.memberships)
	delete(store.triples)
	delete(store.terms)
	store^ = {}
}

generation :: proc(store: ^Store) -> Generation { return store.generation }
term_count :: proc(store: ^Store) -> int { return len(store.terms) }
triple_count :: proc(store: ^Store) -> int { return len(store.triples) }
membership_lifetime_count :: proc(store: ^Store) -> int { return len(store.memberships) }
evidence_count :: proc(store: ^Store) -> int { return len(store.evidence) }

@(private) ascii_equal_fold :: proc(left, right: string) -> bool {
	if len(left) != len(right) do return false
	for index in 0..<len(left) {
		left_byte, right_byte := left[index], right[index]
		if left_byte >= 'A' && left_byte <= 'Z' do left_byte += 'a' - 'A'
		if right_byte >= 'A' && right_byte <= 'Z' do right_byte += 'a' - 'A'
		if left_byte != right_byte do return false
	}
	return true
}

@(private) equal_term :: proc(left, right: rdf.Term) -> bool {
	return left.kind == right.kind &&
		left.value == right.value &&
		left.datatype == right.datatype &&
		ascii_equal_fold(left.language, right.language) &&
		left.scope == right.scope
}

@(private) clone_string :: proc(store: ^Store, value: string) -> (string, Error) {
	if len(value) == 0 do return "", .None
	cloned, clone_error := strings.clone(value)
	if clone_error != nil do return "", .Out_Of_Memory
	if _, append_error := append(&store.owned, cloned); append_error != nil {
		delete(cloned)
		return "", .Out_Of_Memory
	}
	return cloned, .None
}

@(private) own_term :: proc(store: ^Store, source: rdf.Term) -> (rdf.Term, Error) {
	stored := source
	error: Error
	stored.value, error = clone_string(store, source.value)
	if error != .None do return {}, error
	stored.language, error = clone_string(store, source.language)
	if error != .None do return {}, error
	stored.datatype, error = clone_string(store, source.datatype)
	if error != .None do return {}, error
	return stored, .None
}

@(private) term_at :: proc(store: ^Store, id: Term_ID) -> (rdf.Term, bool) {
	index := int(id) - 1
	if id == INVALID_TERM_ID || index < 0 || index >= len(store.terms) do return {}, false
	return store.terms[index], true
}

@(private) triple_at :: proc(store: ^Store, id: Triple_ID) -> (Triple_Record, bool) {
	index := int(id) - 1
	if id == INVALID_TRIPLE_ID || index < 0 || index >= len(store.triples) do return {}, false
	return store.triples[index], true
}

@(private) term_id_for :: proc(store: ^Store, source: rdf.Term) -> Term_ID {
	if rdf.validate_term_structure(source) != .None do return INVALID_TERM_ID
	for stored, index in store.terms {
		if equal_term(stored, source) do return Term_ID(index + 1)
	}
	return INVALID_TERM_ID
}

@(private) intern_term :: proc(store: ^Store, source: rdf.Term) -> (Term_ID, Error) {
	if rdf.validate_term_structure(source) != .None do return INVALID_TERM_ID, .Invalid_Triple
	if known := term_id_for(store, source); known != INVALID_TERM_ID do return known, .None
	stored, own_error := own_term(store, source)
	if own_error != .None do return INVALID_TERM_ID, own_error
	if _, append_error := append(&store.terms, stored); append_error != nil do return INVALID_TERM_ID, .Out_Of_Memory
	return Term_ID(len(store.terms)), .None
}

@(private) triple_id_for :: proc(store: ^Store, source: rdf.Triple) -> Triple_ID {
	if rdf.validate_triple_structure(source) != .None do return INVALID_TRIPLE_ID
	subject := term_id_for(store, source.subject)
	predicate := term_id_for(store, source.predicate)
	object := term_id_for(store, source.object)
	if subject == INVALID_TERM_ID || predicate == INVALID_TERM_ID || object == INVALID_TERM_ID do return INVALID_TRIPLE_ID
	for stored, index in store.triples {
		if stored.subject == subject && stored.predicate == predicate && stored.object == object do return Triple_ID(index + 1)
	}
	return INVALID_TRIPLE_ID
}

@(private) intern_triple :: proc(store: ^Store, source: rdf.Triple) -> (id: Triple_ID, created: bool, error: Error) {
	if rdf.validate_triple_structure(source) != .None do return INVALID_TRIPLE_ID, false, .Invalid_Triple
	if known := triple_id_for(store, source); known != INVALID_TRIPLE_ID do return known, false, .None
	subject, subject_error := intern_term(store, source.subject)
	if subject_error != .None do return INVALID_TRIPLE_ID, false, subject_error
	predicate, predicate_error := intern_term(store, source.predicate)
	if predicate_error != .None do return INVALID_TRIPLE_ID, false, predicate_error
	object, object_error := intern_term(store, source.object)
	if object_error != .None do return INVALID_TRIPLE_ID, false, object_error
	if _, append_error := append(&store.triples, Triple_Record{subject = subject, predicate = predicate, object = object}); append_error != nil do return INVALID_TRIPLE_ID, false, .Out_Of_Memory
	return Triple_ID(len(store.triples)), true, .None
}

@(private) graph_id_for :: proc(store: ^Store, named: bool, graph: rdf.Term) -> Graph_ID {
	if !named do return DEFAULT_GRAPH_ID
	if graph.kind != .IRI && graph.kind != .Blank_Node do return DEFAULT_GRAPH_ID
	if rdf.validate_term_structure(graph) != .None do return DEFAULT_GRAPH_ID
	term := term_id_for(store, graph)
	if term == INVALID_TERM_ID do return DEFAULT_GRAPH_ID
	return Graph_ID(term)
}

@(private) intern_graph :: proc(store: ^Store, named: bool, graph: rdf.Term) -> (Graph_ID, Error) {
	if !named do return DEFAULT_GRAPH_ID, .None
	if graph.kind != .IRI && graph.kind != .Blank_Node do return DEFAULT_GRAPH_ID, .Invalid_Graph
	if rdf.validate_term_structure(graph) != .None do return DEFAULT_GRAPH_ID, .Invalid_Graph
	id, error := intern_term(store, graph)
	if error != .None do return DEFAULT_GRAPH_ID, error
	return Graph_ID(id), .None
}

@(private) live_membership :: proc(store: ^Store, graph: Graph_ID, triple: Triple_ID) -> (Membership_ID, int) {
	for record, index in store.memberships {
		if record.graph == graph && record.triple == triple && record.until == Generation(0) do return record.id, index
	}
	return INVALID_MEMBERSHIP_ID, -1
}

@(private) evidence_exists :: proc(store: ^Store, membership: Membership_ID, input: Evidence_Input) -> bool {
	for record in store.evidence {
		if record.membership == membership && record.source_revision == input.source_revision && record.chunk == input.chunk do return true
	}
	return false
}

@(private) append_evidence :: proc(store: ^Store, membership: Membership_ID, input: Evidence_Input, born: Generation) -> (created: bool, error: Error) {
	if len(input.source_revision) == 0 || len(input.chunk) == 0 do return false, .Invalid_Evidence
	if evidence_exists(store, membership, input) do return false, .None
	source, source_error := clone_string(store, input.source_revision)
	if source_error != .None do return false, source_error
	chunk, chunk_error := clone_string(store, input.chunk)
	if chunk_error != .None do return false, chunk_error
	record := Evidence_Record{id = store.next_evidence, membership = membership, source_revision = source, chunk = chunk, from = born}
	if _, append_error := append(&store.evidence, record); append_error != nil do return false, .Out_Of_Memory
	store.next_evidence += 1
	return true, .None
}

@(private) clone_store :: proc(source, destination: ^Store) -> Error {
	if error := init(destination); error != .None do return error
	for value, index in source.terms {
		id, error := intern_term(destination, value)
		if error != .None || id != Term_ID(index + 1) { destroy(destination); return error == .None ? .Invalid_Transaction : error }
	}
	for value, index in source.triples {
		if _, append_error := append(&destination.triples, value); append_error != nil { destroy(destination); return .Out_Of_Memory }
		if Triple_ID(index + 1) == INVALID_TRIPLE_ID { destroy(destination); return .Invalid_Transaction }
	}
	for value in source.memberships {
		if _, append_error := append(&destination.memberships, value); append_error != nil { destroy(destination); return .Out_Of_Memory }
	}
	for value in source.evidence {
		source_revision, source_error := clone_string(destination, value.source_revision)
		if source_error != .None { destroy(destination); return source_error }
		chunk, chunk_error := clone_string(destination, value.chunk)
		if chunk_error != .None { destroy(destination); return chunk_error }
		if _, append_error := append(&destination.evidence, Evidence_Record{id = value.id, membership = value.membership, source_revision = source_revision, chunk = chunk, from = value.from}); append_error != nil { destroy(destination); return .Out_Of_Memory }
	}
	if operational_error := clone_operational_state(source, destination); operational_error != .None {
		destroy(destination)
		return operational_error
	}
	destination.generation = source.generation
	destination.next_membership = source.next_membership
	destination.next_evidence = source.next_evidence
	return .None
}

begin :: proc(store: ^Store) -> (Transaction, Error) {
	if store == nil do return {}, .Invalid_Transaction
	if store.writer_active do return {}, .Writer_Busy
	staged: Store
	if clone_error := clone_store(store, &staged); clone_error != .None do return {}, clone_error
	store.writer_active = true
	return Transaction{base = store, state = staged, next = Generation(u64(store.generation) + 1), active = true}, .None
}

abort :: proc(transaction: ^Transaction) {
	if transaction == nil || !transaction.active do return
	destroy(&transaction.state)
	transaction.base.writer_active = false
	transaction^ = {}
}

commit :: proc(transaction: ^Transaction) -> (Generation, Error) {
	if transaction == nil || !transaction.active || transaction.base == nil do return Generation(0), .Invalid_Transaction
	if !transaction.changed {
		current := transaction.base.generation
		abort(transaction)
		return current, .None
	}
	transaction.state.generation = transaction.next
	transaction.state.writer_active = false
	destroy(transaction.base)
	transaction.base^ = transaction.state
	transaction.state = {}
	transaction.base.writer_active = false
	result := transaction.base.generation
	transaction^ = {}
	return result, .None
}

// intern_structural_triple stages a Triple without asserting it in any graph.
intern_structural_triple :: proc(transaction: ^Transaction, triple: rdf.Triple) -> (Triple_ID, Error) {
	if transaction == nil || !transaction.active do return INVALID_TRIPLE_ID, .Invalid_Transaction
	id, created, error := intern_triple(&transaction.state, triple)
	if error != .None do return INVALID_TRIPLE_ID, error
	if created do transaction.changed = true
	return id, .None
}

// assert stages one graph Membership plus optional distinct Evidence occurrences.
// A duplicate assertion without new Evidence is a successful no-op.
assert :: proc(transaction: ^Transaction, named: bool, graph: rdf.Term, triple: rdf.Triple, evidence: []Evidence_Input = nil) -> (Membership_ID, Error) {
	if transaction == nil || !transaction.active do return INVALID_MEMBERSHIP_ID, .Invalid_Transaction
	triple_id, created_triple, triple_error := intern_triple(&transaction.state, triple)
	if triple_error != .None do return INVALID_MEMBERSHIP_ID, triple_error
	graph_id, graph_error := intern_graph(&transaction.state, named, graph)
	if graph_error != .None do return INVALID_MEMBERSHIP_ID, graph_error
	membership, membership_index := live_membership(&transaction.state, graph_id, triple_id)
	if membership == INVALID_MEMBERSHIP_ID {
		membership = transaction.state.next_membership
		transaction.state.next_membership += 1
		if _, append_error := append(&transaction.state.memberships, Membership_Record{id = membership, graph = graph_id, triple = triple_id, from = transaction.next}); append_error != nil do return INVALID_MEMBERSHIP_ID, .Out_Of_Memory
		membership_index = len(transaction.state.memberships) - 1
		transaction.changed = true
	}
	_ = membership_index
	if created_triple do transaction.changed = true
	for item in evidence {
		created, evidence_error := append_evidence(&transaction.state, membership, item, transaction.next)
		if evidence_error != .None do return INVALID_MEMBERSHIP_ID, evidence_error
		if created do transaction.changed = true
	}
	return membership, .None
}

// retract closes the live Membership lifetime. It never deletes Evidence.
// An absent graph/triple pair is a successful no-op.
retract :: proc(transaction: ^Transaction, named: bool, graph: rdf.Term, triple: rdf.Triple) -> Error {
	if transaction == nil || !transaction.active do return .Invalid_Transaction
	if rdf.validate_triple_structure(triple) != .None do return .Invalid_Triple
	if named && (graph.kind != .IRI && graph.kind != .Blank_Node || rdf.validate_term_structure(graph) != .None) do return .Invalid_Graph
	triple_id := triple_id_for(&transaction.state, triple)
	if triple_id == INVALID_TRIPLE_ID do return .None
	graph_id := graph_id_for(&transaction.state, named, graph)
	if named && graph_id == DEFAULT_GRAPH_ID do return .None
	_, index := live_membership(&transaction.state, graph_id, triple_id)
	if index < 0 do return .None
	transaction.state.memberships[index].until = transaction.next
	transaction.changed = true
	return .None
}

snapshot :: proc(store: ^Store) -> (Snapshot, Error) {
	if store == nil do return {}, .Invalid_Transaction
	state: Store
	if clone_error := clone_store(store, &state); clone_error != .None do return {}, clone_error
	return Snapshot{state = state, valid = true}, .None
}

destroy_snapshot :: proc(snapshot: ^Snapshot) {
	if snapshot == nil || !snapshot.valid do return
	destroy(&snapshot.state)
	snapshot^ = {}
}

@(private) clone_layer_string :: proc(layer: ^Derived_Layer, value: string) -> (string, Error) {
	if len(value) == 0 do return "", .None
	cloned, clone_error := strings.clone(value)
	if clone_error != nil do return "", .Out_Of_Memory
	if _, append_error := append(&layer.owned, cloned); append_error != nil {
		delete(cloned)
		return "", .Out_Of_Memory
	}
	return cloned, .None
}

@(private) clone_layer_term :: proc(layer: ^Derived_Layer, source: rdf.Term) -> (rdf.Term, Error) {
	stored := source
	error: Error
	stored.value, error = clone_layer_string(layer, source.value)
	if error != .None do return {}, error
	stored.language, error = clone_layer_string(layer, source.language)
	if error != .None do return {}, error
	stored.datatype, error = clone_layer_string(layer, source.datatype)
	if error != .None do return {}, error
	return stored, .None
}

@(private) clone_layer_quad :: proc(layer: ^Derived_Layer, source: rdf.Quad) -> (rdf.Quad, Error) {
	stored: rdf.Quad
	error: Error
	stored.subject, error = clone_layer_term(layer, source.subject)
	if error != .None do return {}, error
	stored.predicate, error = clone_layer_term(layer, source.predicate)
	if error != .None do return {}, error
	stored.object, error = clone_layer_term(layer, source.object)
	if error != .None do return {}, error
	stored.has_graph = source.has_graph
	if source.has_graph {
		stored.graph, error = clone_layer_term(layer, source.graph)
		if error != .None do return {}, error
	}
	return stored, .None
}

destroy_derived_layer :: proc(layer: ^Derived_Layer) {
	if layer == nil || !layer.valid do return
	for value in layer.owned do delete(value)
	delete(layer.owned)
	delete(layer.facts)
	layer^ = {}
}

// create_derived_layer creates a separate owned view. It never adds asserted
// Memberships or increments the asserted Store Generation.
create_derived_layer :: proc(snapshot: ^Snapshot, ruleset, version: string, facts: []rdf.Quad) -> (Derived_Layer, Error) {
	if snapshot == nil || !snapshot.valid || len(ruleset) == 0 || len(version) == 0 do return {}, .Invalid_Transaction
	layer := Derived_Layer{base_generation = snapshot.state.generation, facts = make([dynamic]rdf.Quad), owned = make([dynamic]string)}
	error: Error
	layer.ruleset, error = clone_layer_string(&layer, ruleset)
	if error != .None { destroy_derived_layer(&layer); return {}, error }
	layer.version, error = clone_layer_string(&layer, version)
	if error != .None { destroy_derived_layer(&layer); return {}, error }
	for fact in facts {
		if rdf.validate_quad_structure(fact) != .None { destroy_derived_layer(&layer); return {}, .Invalid_Triple }
		stored, clone_error := clone_layer_quad(&layer, fact)
		if clone_error != .None { destroy_derived_layer(&layer); return {}, clone_error }
		if _, append_error := append(&layer.facts, stored); append_error != nil { destroy_derived_layer(&layer); return {}, .Out_Of_Memory }
	}
	layer.valid = true
	return layer, .None
}

derived_layer_current :: proc(layer: ^Derived_Layer, snapshot: ^Snapshot) -> bool {
	return layer != nil && layer.valid && snapshot != nil && snapshot.valid && layer.base_generation == snapshot.state.generation
}

scan_derived :: proc(layer: ^Derived_Layer, snapshot: ^Snapshot, sink: Quad_Sink, data: rawptr = nil) -> Error {
	if layer == nil || snapshot == nil || sink == nil || !layer.valid || !snapshot.valid do return .Invalid_Transaction
	if !derived_layer_current(layer, snapshot) do return .Stale_Derived_Layer
	for fact in layer.facts do if !sink(fact, data) do return .None
	return .None
}

snapshot_generation :: proc(snapshot: ^Snapshot) -> Generation {
	if snapshot == nil || !snapshot.valid do return Generation(0)
	return snapshot.state.generation
}

@(private) membership_live_at :: proc(record: Membership_Record, generation: Generation) -> bool {
	return record.from <= generation && (record.until == Generation(0) || generation < record.until)
}

asserted_membership_count :: proc(snapshot: ^Snapshot) -> int {
	if snapshot == nil || !snapshot.valid do return 0
	count := 0
	for record in snapshot.state.memberships do if membership_live_at(record, snapshot.state.generation) do count += 1
	return count
}

historical_evidence_count :: proc(snapshot: ^Snapshot) -> int {
	if snapshot == nil || !snapshot.valid do return 0
	return len(snapshot.state.evidence)
}

closed_membership_count :: proc(snapshot: ^Snapshot) -> int {
	if snapshot == nil || !snapshot.valid do return 0
	count := 0
	for record in snapshot.state.memberships do if record.until != Generation(0) && record.until <= snapshot.state.generation do count += 1
	return count
}

// scan_asserted emits only active asserted Dataset quads at this snapshot.
// It deliberately has no derived-layer parameter; derived views are separate.
scan_asserted :: proc(snapshot: ^Snapshot, sink: Quad_Sink, data: rawptr = nil) -> Error {
	if snapshot == nil || !snapshot.valid || sink == nil do return .Invalid_Transaction
	for membership in snapshot.state.memberships {
		if !membership_live_at(membership, snapshot.state.generation) do continue
		triple, triple_ok := triple_at(&snapshot.state, membership.triple)
		subject, subject_ok := term_at(&snapshot.state, triple.subject)
		predicate, predicate_ok := term_at(&snapshot.state, triple.predicate)
		object, object_ok := term_at(&snapshot.state, triple.object)
		if !triple_ok || !subject_ok || !predicate_ok || !object_ok do return .Invalid_Transaction
		quad_triple := rdf.Triple{subject = subject, predicate = predicate, object = object}
		quad := rdf.default_graph_quad(quad_triple)
		if membership.graph != DEFAULT_GRAPH_ID {
			graph, graph_ok := term_at(&snapshot.state, Term_ID(membership.graph))
			if !graph_ok do return .Invalid_Transaction
			quad = rdf.named_graph_quad(quad_triple, graph)
		}
		if !sink(quad, data) do return .None
	}
	return .None
}
