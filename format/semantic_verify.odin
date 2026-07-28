// Semantic record verification for an already selected immutable extent
// closure. This remains read-only and deliberately uses direct comparisons:
// no hash table or on-disk index participates in semantic identity.
package format

import "core:crypto/hash"
import "core:sort"
import "core:strings"
import "core:time"
import canon "odin-rdf:rdf/canon"
import rdf "odin-rdf:rdf"
import ntriples "odin-rdf:rdf/ntriples"
import nquads "odin-rdf:rdf/nquads"

@(private) Scope_Value :: struct {
	id:  u64,
	key: []byte,
}

@(private) Term_Value :: struct {
	id:       u64,
	kind:     u8,
	scope:    u64,
	value:    []byte,
	language: []byte,
	datatype: []byte,
}

@(private) Triple_Value :: struct {
	id:        u64,
	subject:   u64,
	predicate: u64,
	object:    u64,
}

@(private) Membership_Value :: struct {
	id:     u64,
	graph:  u64,
	triple: u64,
	from:   u64,
	until:  u64,
}

@(private) Evidence_Value :: struct {
	id:         u64,
	membership: u64,
	from:       u64,
	source:     []byte,
	locator:    []byte,
}

// These verifier-local keys accelerate duplicate detection while semantic
// closure is replayed. They are derived solely from immutable input records;
// no native Store index or persisted projection participates in validation.
@(private) Term_Key :: struct {
	kind:     u8,
	scope:    u64,
	value:    string,
	language: string,
	datatype: string,
}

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

@(private) Semantic_State :: struct {
	scopes:      [dynamic]Scope_Value,
	terms:       [dynamic]Term_Value,
	triples:     [dynamic]Triple_Value,
	memberships: [dynamic]Membership_Value,
	evidence:    [dynamic]Evidence_Value,
	scope_index: map[string]bool,
	term_index: map[Term_Key]bool,
	triple_index: map[Triple_Key]bool,
	live_membership_index: map[Membership_Key]u64,
	evidence_index: map[Evidence_Key]bool,
}

// Semantic_Digest_Profile observes construction of the already-required
// canonical Dataset and Ledger digests. It is never persisted or trusted.
Semantic_Digest_Profile :: struct {
	Dataset_Millis:                    f64,
	Dataset_Term_Text_Millis:          f64,
	Dataset_Active_Membership_Millis:  f64,
	Dataset_Sort_Millis:               f64,
	Dataset_Canonical_Fragment_Millis: f64,
	Dataset_Hash_Update_Millis:        f64,
	Dataset_Hash_Final_Millis:         f64,
	Ledger_Millis:                     f64,
	Ledger_Term_Text_Millis:           f64,
	Ledger_Evidence_Key_Millis:        f64,
	Ledger_Entry_Preparation_Millis:   f64,
	Ledger_Sort_Millis:                f64,
	Ledger_Canonical_Fragment_Millis:  f64,
	Ledger_Hash_Update_Millis:         f64,
	Ledger_Hash_Update_Calls:          u64,
	Ledger_Hash_Update_Bytes:          u64,
	Ledger_Hash_Final_Millis:          f64,
}

@(private) init_semantic_state :: proc(state: ^Semantic_State) -> Error {
	state^ = {
		scopes = make([dynamic]Scope_Value),
		terms = make([dynamic]Term_Value),
		triples = make([dynamic]Triple_Value),
		memberships = make([dynamic]Membership_Value),
		evidence = make([dynamic]Evidence_Value),
		scope_index = make(map[string]bool),
		term_index = make(map[Term_Key]bool),
		triple_index = make(map[Triple_Key]bool),
		live_membership_index = make(map[Membership_Key]u64),
		evidence_index = make(map[Evidence_Key]bool),
	}
	return .None
}

@(private) destroy_semantic_state :: proc(state: ^Semantic_State) {
	delete(state.evidence)
	delete(state.memberships)
	delete(state.triples)
	delete(state.terms)
	delete(state.scopes)
	delete(state.evidence_index)
	delete(state.live_membership_index)
	delete(state.triple_index)
	delete(state.term_index)
	delete(state.scope_index)
	state^ = {}
}

@(private) field_bytes :: proc(data: []byte, position: ^int, maximum: int) -> (value: []byte, ok: bool) {
	length, length_ok := read_u32_le(data, position^)
	if !length_ok || length > u32(maximum) do return nil, false
	start := position^ + 4
	if start < position^ || int(length) > len(data) - start do return nil, false
	position^ = start + int(length)
	return data[start:position^], true
}

@(private) bytes_equal_string :: proc(value: []byte, text: string) -> bool {
	if len(value) != len(text) do return false
	for index in 0..<len(value) do if value[index] != text[index] do return false
	return true
}

@(private) all_ascii_lower :: proc(value: []byte) -> bool {
	for item in value do if item >= 'A' && item <= 'Z' do return false
	return true
}

@(private) scope_for :: proc(state: ^Semantic_State, id: u64) -> (Scope_Value, bool) {
	for value in state.scopes do if value.id == id do return value, true
	return {}, false
}

@(private) term_for :: proc(state: ^Semantic_State, id: u64) -> (Term_Value, bool) {
	if id == 0 || id > u64(len(state.terms)) do return {}, false
	return state.terms[int(id - 1)], true
}

@(private) triple_for :: proc(state: ^Semantic_State, id: u64) -> (Triple_Value, bool) {
	if id == 0 || id > u64(len(state.triples)) do return {}, false
	return state.triples[int(id - 1)], true
}

@(private) membership_for :: proc(state: ^Semantic_State, id: u64) -> (^Membership_Value, bool) {
	if id == 0 || id > u64(len(state.memberships)) do return nil, false
	return &state.memberships[int(id - 1)], true
}

@(private) equal_term :: proc(left, right: Term_Value) -> bool {
	return left.kind == right.kind && left.scope == right.scope &&
		bytes_equal(left.value, right.value) && bytes_equal(left.language, right.language) && bytes_equal(left.datatype, right.datatype)
}

@(private) add_scope :: proc(state: ^Semantic_State, body: []byte) -> Error {
	if len(body) < 12 do return .Record
	id, id_ok := read_u64_le(body, 0)
	position := 8
	key, key_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !id_ok || !key_ok || position != len(body) || id != u64(len(state.scopes) + 1) || len(key) == 0 do return .Record
	if state.scope_index[string(key)] do return .Record
	if _, append_error := append(&state.scopes, Scope_Value{id = id, key = key}); append_error != nil do return .Out_Of_Memory
	state.scope_index[string(key)] = true
	return .None
}

@(private) add_term :: proc(state: ^Semantic_State, body: []byte) -> Error {
	if len(body) < 36 do return .Record
	id, id_ok := read_u64_le(body, 0)
	kind := body[8]
	if !all_zero(body[9:16]) do return .Record
	scope, scope_ok := read_u64_le(body, 16)
	position := 24
	value, value_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	language, language_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	datatype, datatype_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !id_ok || !scope_ok || !value_ok || !language_ok || !datatype_ok || position != len(body) || id != u64(len(state.terms) + 1) do return .Record
	switch kind {
	case 0: // IRI
		if scope != 0 || len(language) != 0 || len(datatype) != 0 do return .Record
	case 1: // Blank node
		if scope == 0 || len(language) != 0 || len(datatype) != 0 do return .Record
		if _, scope_found := scope_for(state, scope); !scope_found do return .Record
	case 2: // Literal
		if scope != 0 || len(datatype) == 0 || !all_ascii_lower(language) do return .Record
		if len(language) != 0 && !bytes_equal_string(datatype, rdf.RDF_LANG_STRING) do return .Record
	case: return .Record
	}
	value_term := Term_Value{id = id, kind = kind, scope = scope, value = value, language = language, datatype = datatype}
	key := Term_Key{kind = kind, scope = scope, value = string(value), language = string(language), datatype = string(datatype)}
	if state.term_index[key] do return .Record
	if _, append_error := append(&state.terms, value_term); append_error != nil do return .Out_Of_Memory
	state.term_index[key] = true
	return .None
}

@(private) add_triple :: proc(state: ^Semantic_State, body: []byte) -> Error {
	if len(body) != 32 do return .Record
	id, id_ok := read_u64_le(body, 0)
	subject, subject_ok := read_u64_le(body, 8)
	predicate, predicate_ok := read_u64_le(body, 16)
	object, object_ok := read_u64_le(body, 24)
	if !id_ok || !subject_ok || !predicate_ok || !object_ok || id != u64(len(state.triples) + 1) do return .Record
	subject_term, subject_found := term_for(state, subject)
	predicate_term, predicate_found := term_for(state, predicate)
	if _, object_found := term_for(state, object); !object_found do return .Record
	if !subject_found || !predicate_found || subject_term.kind == 2 || predicate_term.kind != 0 do return .Record
	value := Triple_Value{id = id, subject = subject, predicate = predicate, object = object}
	key := Triple_Key{subject = subject, predicate = predicate, object = object}
	if state.triple_index[key] do return .Record
	if _, append_error := append(&state.triples, value); append_error != nil do return .Out_Of_Memory
	state.triple_index[key] = true
	return .None
}

@(private) membership_live :: proc(value: Membership_Value) -> bool { return value.until == 0 }

@(private) close_membership :: proc(state: ^Semantic_State, body: []byte, generation: u64) -> Error {
	if len(body) != 16 do return .Record
	id, id_ok := read_u64_le(body, 0)
	until, until_ok := read_u64_le(body, 8)
	if !id_ok || !until_ok || until == 0 || until > generation do return .Record
	membership, membership_ok := membership_for(state, id)
	if !membership_ok || !membership_live(membership^) || until <= membership.from do return .Record
	membership.until = until
	state.live_membership_index[{graph = membership.graph, triple = membership.triple}] = 0
	return .None
}

@(private) open_membership :: proc(state: ^Semantic_State, body: []byte, generation: u64) -> Error {
	if len(body) != 32 do return .Record
	id, id_ok := read_u64_le(body, 0)
	graph, graph_ok := read_u64_le(body, 8)
	triple, triple_ok := read_u64_le(body, 16)
	from, from_ok := read_u64_le(body, 24)
	if !id_ok || !graph_ok || !triple_ok || !from_ok || id != u64(len(state.memberships) + 1) || from == 0 || from > generation do return .Record
	if graph != 0 {
		graph_term, graph_found := term_for(state, graph)
		if !graph_found || (graph_term.kind != 0 && graph_term.kind != 1) do return .Record
	}
	if _, triple_found := triple_for(state, triple); !triple_found do return .Record
	key := Membership_Key{graph = graph, triple = triple}
	if state.live_membership_index[key] != 0 do return .Record
	if _, append_error := append(&state.memberships, Membership_Value{id = id, graph = graph, triple = triple, from = from}); append_error != nil do return .Out_Of_Memory
	state.live_membership_index[key] = id
	return .None
}

@(private) add_evidence :: proc(state: ^Semantic_State, body: []byte, generation: u64) -> Error {
	if len(body) < 36 do return .Record
	id, id_ok := read_u64_le(body, 0)
	membership_id, membership_id_ok := read_u64_le(body, 8)
	from, from_ok := read_u64_le(body, 16)
	position := 24
	source, source_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	locator, locator_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !id_ok || !membership_id_ok || !from_ok || !source_ok || !locator_ok || position != len(body) || id != u64(len(state.evidence) + 1) || from == 0 || from > generation || len(source) == 0 || len(locator) == 0 do return .Record
	membership, membership_ok := membership_for(state, membership_id)
	if !membership_ok || from < membership.from || (membership.until != 0 && from >= membership.until) do return .Record
	value := Evidence_Value{id = id, membership = membership_id, from = from, source = source, locator = locator}
	key := Evidence_Key{membership = membership_id, source = string(source), locator = string(locator)}
	if state.evidence_index[key] do return .Record
	if _, append_error := append(&state.evidence, value); append_error != nil do return .Out_Of_Memory
	state.evidence_index[key] = true
	return .None
}

@(private) apply_semantic_extent :: proc(state: ^Semantic_State, object: Object, data: []byte, generation: u64) -> Error {
	payload := object_payload(data, object)
	position := 0
	phase := 0
	last_event_generation := u64(0)
	open_seen_at_event_generation := false
	count := u32(0)
	for {
		record, present, record_error := next_record(payload, &position)
		if record_error != .None do return record_error
		if !present do break
		current_phase: int
		switch record.type {
		case 0x01: current_phase = 1
		case 0x02: current_phase = 2
		case 0x03: current_phase = 3
		case 0x04, 0x05: current_phase = 4
		case 0x06: current_phase = 5
		case: return .Record
		}
		if current_phase < phase do return .Record
		phase = current_phase
		if record.type == 0x04 || record.type == 0x05 {
			event_generation, event_ok := read_u64_le(record.body, record.type == 0x04 ? 24 : 8)
			if !event_ok || event_generation < last_event_generation do return .Record
			if event_generation != last_event_generation {
				last_event_generation = event_generation
				open_seen_at_event_generation = false
			}
			if record.type == 0x05 && open_seen_at_event_generation do return .Record
			if record.type == 0x04 do open_seen_at_event_generation = true
		}
		error: Error
		switch record.type {
		case 0x01: error = add_scope(state, record.body)
		case 0x02: error = add_term(state, record.body)
		case 0x03: error = add_triple(state, record.body)
		case 0x04: error = open_membership(state, record.body, generation)
		case 0x05: error = close_membership(state, record.body, generation)
		case 0x06: error = add_evidence(state, record.body, generation)
		}
		if error != .None do return error
		if count == max(u32) do return .Record
		count += 1
	}
	if count != object.record_count do return .Record
	return .None
}

@(private) final_semantic_invariants :: proc(state: ^Semantic_State, root: Manifest_Root) -> Error {
	if root.next_scope != u64(len(state.scopes) + 1) ||
		root.next_term != u64(len(state.terms) + 1) ||
		root.next_triple != u64(len(state.triples) + 1) ||
		root.next_membership != u64(len(state.memberships) + 1) ||
		root.next_evidence != u64(len(state.evidence) + 1) {
		return .Record
	}
	return .None
}

@(private) load_semantic_state :: proc(state: ^Semantic_State, extents: []Extent_Input, generation: u64, root: Manifest_Root) -> Error {
	if error := init_semantic_state(state); error != .None do return error
	for input in extents {
		object, object_error := parse_extent(input.bytes)
		if object_error != .None do return object_error
		if object.kind != .Semantic_Delta && object.kind != .Semantic_Checkpoint do return .Object_Kind
		if error := apply_semantic_extent(state, object, input.bytes, generation); error != .None do return error
	}
	return final_semantic_invariants(state, root)
}

// verify_semantic_extent_sequence checks the semantic atoms in the supplied
// manifest order. `generation` is the selected manifest Generation, so no
// record may claim visibility beyond its snapshot.
verify_semantic_extent_sequence :: proc(extents: []Extent_Input, generation: u64, root: Manifest_Root) -> Error {
	state: Semantic_State
	if error := load_semantic_state(&state, extents, generation, root); error != .None {
		destroy_semantic_state(&state)
		return error
	}
	defer destroy_semantic_state(&state)
	return .None
}

@(private) rdf_term_for :: proc(state: ^Semantic_State, id: u64) -> (rdf.Term, bool) {
	term, found := term_for(state, id)
	if !found do return {}, false
	return rdf.Term{
		kind = rdf.Term_Kind(term.kind),
		value = string(term.value),
		language = string(term.language),
		datatype = string(term.datatype),
		scope = rdf.Blank_Node_Scope(term.scope),
	}, true
}

@(private) decode_hex_digest :: proc(value: string) -> (result: [32]byte, ok: bool) {
	if len(value) != 64 do return {}, false
	for index in 0..<32 {
		decode := proc(byte_value: byte) -> (byte, bool) {
			if byte_value >= '0' && byte_value <= '9' do return byte_value - '0', true
			if byte_value >= 'a' && byte_value <= 'f' do return byte_value - 'a' + 10, true
			return 0, false
		}
		high, high_ok := decode(value[index * 2])
		low, low_ok := decode(value[index * 2 + 1])
		if !high_ok || !low_ok do return {}, false
		result[index] = high << 4 | low
	}
	return result, true
}

@(private) write_canonical_hex_escape :: proc(builder: ^strings.Builder, value: u32) {
	hex := "0123456789ABCDEF"
	if value <= 0xffff {
		strings.write_string(builder, "\\u")
		for shift := 12; shift >= 0; shift -= 4 do strings.write_byte(builder, hex[(value >> u32(shift)) & 0xf])
	} else {
		strings.write_string(builder, "\\U")
		for shift := 28; shift >= 0; shift -= 4 do strings.write_byte(builder, hex[(value >> u32(shift)) & 0xf])
	}
}

@(private) write_canonical_iri :: proc(builder: ^strings.Builder, value: string) {
	strings.write_byte(builder, '<')
	for rune_value in value {
		codepoint := u32(rune_value)
		if codepoint <= 0x20 || rune_value == '<' || rune_value == '>' || rune_value == '"' || rune_value == '{' || rune_value == '}' || rune_value == '|' || rune_value == '^' || rune_value == '`' || rune_value == '\\' {
			write_canonical_hex_escape(builder, codepoint)
		} else {
			strings.write_rune(builder, rune_value)
		}
	}
	strings.write_byte(builder, '>')
}

@(private) canonical_literal_needs_uchar :: proc(value: u32) -> bool {
	return value <= 0x07 || value == 0x0b || (value >= 0x0e && value <= 0x1f) || value == 0x7f || value == 0xfffe || value == 0xffff
}

@(private) write_canonical_literal :: proc(builder: ^strings.Builder, term: rdf.Term) {
	strings.write_byte(builder, '"')
	for rune_value in term.value {
		switch rune_value {
		case '\b': strings.write_string(builder, "\\b")
		case '\t': strings.write_string(builder, "\\t")
		case '\n': strings.write_string(builder, "\\n")
		case '\f': strings.write_string(builder, "\\f")
		case '\r': strings.write_string(builder, "\\r")
		case '"': strings.write_string(builder, "\\\"")
		case '\\': strings.write_string(builder, "\\\\")
		case:
			if canonical_literal_needs_uchar(u32(rune_value)) {
				write_canonical_hex_escape(builder, u32(rune_value))
			} else {
				strings.write_rune(builder, rune_value)
			}
		}
	}
	strings.write_byte(builder, '"')
	if len(term.language) > 0 {
		strings.write_byte(builder, '@')
		strings.write_string(builder, term.language)
	} else if term.datatype != rdf.XSD_STRING {
		strings.write_string(builder, "^^")
		write_canonical_iri(builder, term.datatype)
	}
}

@(private) write_canonical_term :: proc(builder: ^strings.Builder, term: rdf.Term) {
	switch term.kind {
	case .IRI: write_canonical_iri(builder, term.value)
	case .Blank_Node:
		strings.write_string(builder, "_:")
		strings.write_string(builder, term.value)
	case .Literal: write_canonical_literal(builder, term)
	case: return
	}
}

@(private) has_blank_term :: proc(state: ^Semantic_State) -> bool {
	for term in state.terms do if term.kind == 1 do return true
	return false
}

// A Dataset without blank nodes does not need identifier canonicalization:
// RDFC-1.0 is precisely validated canonical N-Quads, byte-sort, de-duplicate,
// then SHA-256. This avoids the generic canonicalizer's quadratic duplicate
// collection path while preserving byte-for-byte equivalence.
@(private) Dataset_Sort_Context :: struct {
	memberships: ^[dynamic]u64,
	state:       ^Semantic_State,
	term_texts:  ^[dynamic]string,
}

@(private) destroy_dataset_term_texts :: proc(texts: ^[dynamic]string) {
	if texts == nil do return
	for text, index in texts^ do if index != 0 do delete(text)
	delete(texts^)
}

@(private) make_dataset_term_texts :: proc(state: ^Semantic_State) -> (texts: [dynamic]string, error: Error) {
	if state == nil do return nil, .Record
	texts = make([dynamic]string)
	if _, append_error := append(&texts, ""); append_error != nil { delete(texts); return nil, .Out_Of_Memory }
	for term, index in state.terms {
		rdf_term, found := rdf_term_for(state, u64(index + 1))
		if !found { destroy_dataset_term_texts(&texts); return nil, .Record }
		builder := strings.builder_make()
		write_canonical_term(&builder, rdf_term)
		owned, clone_error := strings.clone(strings.to_string(builder))
		strings.builder_destroy(&builder)
		if clone_error != nil {
			destroy_dataset_term_texts(&texts)
			return nil, .Out_Of_Memory
		}
		if len(owned) == 0 || term.id != u64(index + 1) {
			delete(owned)
			destroy_dataset_term_texts(&texts)
			return nil, .Record
		}
		if _, append_error := append(&texts, owned); append_error != nil {
			delete(owned)
			destroy_dataset_term_texts(&texts)
			return nil, .Out_Of_Memory
		}
	}
	return texts, .None
}

@(private) dataset_term_text :: proc(texts: ^[dynamic]string, id: u64) -> string {
	if texts == nil || id == 0 || id >= u64(len(texts^)) do return ""
	return texts^[int(id)]
}

@(private) compare_dataset_text :: proc(left, right: string) -> int {
	if left < right do return -1
	if left > right do return 1
	return 0
}

@(private) compare_dataset_triple :: proc(state: ^Semantic_State, texts: ^[dynamic]string, left, right: u64) -> int {
	left_triple, left_found := triple_for(state, left)
	right_triple, right_found := triple_for(state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	left_terms := [3]u64{left_triple.subject, left_triple.predicate, left_triple.object}
	right_terms := [3]u64{right_triple.subject, right_triple.predicate, right_triple.object}
	for value, index in left_terms {
		if compared := compare_dataset_text(dataset_term_text(texts, value), dataset_term_text(texts, right_terms[index])); compared != 0 do return compared
	}
	return 0
}

@(private) compare_dataset_membership :: proc(state: ^Semantic_State, texts: ^[dynamic]string, left, right: u64) -> int {
	left_membership, left_found := membership_for(state, left)
	right_membership, right_found := membership_for(state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_dataset_triple(state, texts, left_membership.triple, right_membership.triple); compared != 0 do return compared
	if left_membership.graph == right_membership.graph do return 0
	// At this branch all terms are non-blank. In canonical N-Quads the default
	// graph suffix ` .\n` sorts before a named IRI graph suffix ` <...> .\n`.
	if left_membership.graph == 0 do return -1
	if right_membership.graph == 0 do return 1
	return compare_dataset_text(dataset_term_text(texts, left_membership.graph), dataset_term_text(texts, right_membership.graph))
}

@(private) dataset_membership_sort_interface :: proc(ctx: ^Dataset_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Dataset_Sort_Context)it.collection).memberships^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			value := cast(^Dataset_Sort_Context)it.collection
			return compare_dataset_membership(value.state, value.term_texts, value.memberships^[left], value.memberships^[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			value := cast(^Dataset_Sort_Context)it.collection
			value.memberships^[left], value.memberships^[right] = value.memberships^[right], value.memberships^[left]
		},
	}
}

@(private) validate_dataset_membership :: proc(state: ^Semantic_State, membership_id: u64, validation: ^strings.Builder) -> Error {
	membership, membership_found := membership_for(state, membership_id)
	if !membership_found do return .Record
	triple, triple_found := triple_for(state, membership.triple)
	subject, subject_found := rdf_term_for(state, triple.subject)
	predicate, predicate_found := rdf_term_for(state, triple.predicate)
	object, object_found := rdf_term_for(state, triple.object)
	if !triple_found || !subject_found || !predicate_found || !object_found do return .Record
	quad := rdf.default_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object})
	if membership.graph != 0 {
		graph, graph_found := rdf_term_for(state, membership.graph)
		if !graph_found do return .Record
		quad = rdf.named_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object}, graph)
	}
	strings.builder_reset(validation)
	return nquads.write_quad(validation, quad) == .None ? .None : .Record
}

@(private) write_dataset_membership_text :: proc(builder: ^strings.Builder, state: ^Semantic_State, texts: ^[dynamic]string, membership_id: u64) -> Error {
	membership, membership_found := membership_for(state, membership_id)
	if !membership_found do return .Record
	triple, triple_found := triple_for(state, membership.triple)
	if !triple_found do return .Record
	subject, predicate, object := dataset_term_text(texts, triple.subject), dataset_term_text(texts, triple.predicate), dataset_term_text(texts, triple.object)
	if len(subject) == 0 || len(predicate) == 0 || len(object) == 0 do return .Record
	if strings.write_string(builder, subject) != len(subject) || strings.write_byte(builder, ' ') != 1 || strings.write_string(builder, predicate) != len(predicate) || strings.write_byte(builder, ' ') != 1 || strings.write_string(builder, object) != len(object) do return .Out_Of_Memory
	if membership.graph != 0 {
		graph := dataset_term_text(texts, membership.graph)
		if len(graph) == 0 do return .Record
		if strings.write_byte(builder, ' ') != 1 || strings.write_string(builder, graph) != len(graph) do return .Out_Of_Memory
	}
	return strings.write_string(builder, " .\n") == len(" .\n") ? .None : .Out_Of_Memory
}

@(private) asserted_dataset_without_blanks_raw_digest :: proc(state: ^Semantic_State, generation: u64, profile: ^Semantic_Digest_Profile) -> ([32]byte, Error) {
	if state == nil do return {}, .Record
	stage_started := time.tick_now()
	term_texts, term_text_error := make_dataset_term_texts(state)
	if term_text_error != .None do return {}, term_text_error
	if profile != nil do profile.Dataset_Term_Text_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	defer destroy_dataset_term_texts(&term_texts)
	memberships := make([dynamic]u64)
	defer delete(memberships)
	validation := strings.builder_make()
	defer strings.builder_destroy(&validation)
	// P6.4g.4: cache only successful strict N-Triples validation of Terms
	// reached by this one immutable digest pass. Quad-position validation still
	// runs for every active Membership; canonical output and all later checks
	// remain unchanged.
	cache: Dataset_Term_Validation_Cache
	if cache_error := init_dataset_term_validation_cache(&cache, len(state.terms)); cache_error != .None do return {}, cache_error
	defer destroy_dataset_term_validation_cache(&cache)
	stage_started = time.tick_now()
	for membership, index in state.memberships {
		if membership.from > generation || (membership.until != 0 && generation >= membership.until) do continue
		membership_id := u64(index + 1)
		if validation_error := validate_dataset_membership_factored(state, membership_id, &validation, &cache); validation_error != .None do return {}, validation_error
		if _, append_error := append(&memberships, membership_id); append_error != nil do return {}, .Out_Of_Memory
	}
	if profile != nil do profile.Dataset_Active_Membership_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	ctx := Dataset_Sort_Context{memberships = &memberships, state = state, term_texts = &term_texts}
	stage_started = time.tick_now()
	sort.sort(dataset_membership_sort_interface(&ctx))
	if profile != nil do profile.Dataset_Sort_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	digest_context: hash.Context
	hash.init(&digest_context, .SHA256)
	fragment := strings.builder_make()
	defer strings.builder_destroy(&fragment)
	hash_profile: Canonical_Hash_Profile
	hash_observer := profile == nil ? nil : &hash_profile
	previous: u64
	for membership_id in memberships {
		if previous != 0 && compare_dataset_membership(state, &term_texts, previous, membership_id) == 0 do continue
		if write_error := write_dataset_membership_text(&fragment, state, &term_texts, membership_id); write_error != .None do return {}, write_error
		canonical_hash_commit_with_profile(&digest_context, &fragment, hash_observer)
		previous = membership_id
	}
	canonical_hash_flush_with_profile(&digest_context, &fragment, hash_observer)
	digest: [32]byte
	canonical_hash_final_with_profile(&digest_context, digest[:], hash_observer)
	if profile != nil {
		canonical_millis := time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
		profile.Dataset_Hash_Update_Millis = hash_profile.Update_Millis
		profile.Dataset_Hash_Final_Millis = hash_profile.Final_Millis
		profile.Dataset_Canonical_Fragment_Millis = max(0.0, canonical_millis - hash_profile.Update_Millis - hash_profile.Final_Millis)
	}
	return digest, .None
}

// validate_dataset_membership_decomposed_for_test separates strict RDF
// position checks from strict term validation. It has no cache and is never
// used by normal verification; P6.4g invokes it only through the test probe.
@(private) validate_dataset_membership_decomposed_for_test :: proc(state: ^Semantic_State, membership_id: u64, validation: ^strings.Builder) -> Error {
	membership, membership_found := membership_for(state, membership_id)
	if !membership_found do return .Record
	triple, triple_found := triple_for(state, membership.triple)
	subject, subject_found := rdf_term_for(state, triple.subject)
	predicate, predicate_found := rdf_term_for(state, triple.predicate)
	object, object_found := rdf_term_for(state, triple.object)
	if !triple_found || !subject_found || !predicate_found || !object_found do return .Record
	quad := rdf.default_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object})
	graph: rdf.Term
	if membership.graph != 0 {
		graph_found := false
		graph, graph_found = rdf_term_for(state, membership.graph)
		if !graph_found do return .Record
		quad = rdf.named_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object}, graph)
	}
	if rdf.validate_quad_structure(quad) != .None do return .Record
	terms := [4]rdf.Term{subject, predicate, object, graph}
	term_count := membership.graph == 0 ? 3 : 4
	for index in 0..<term_count {
		strings.builder_reset(validation)
		if ntriples.write_term(validation, terms[index]) != .None do return .Record
	}
	return .None
}

@(private) Dataset_Validation_Test_Mode :: enum {
	Legacy,
	Decomposed,
	Factored,
}

// This cache is owned wholly by one Dataset-digest invocation. Keeping its
// dynamic storage inside the struct prevents the pointer-to-container lifetime
// error that caused the rejected P6.4f trial; it never crosses a
// format/native API or survives a verifier call.
@(private) Dataset_Term_Validation_Cache :: struct {
	seen: [dynamic]u8,
}

@(private) init_dataset_term_validation_cache :: proc(cache: ^Dataset_Term_Validation_Cache, term_count: int) -> Error {
	if cache == nil || term_count < 0 do return .Record
	cache^ = {}
	cache.seen = make([dynamic]u8)
	if resize_error := resize(&cache.seen, term_count + 1); resize_error != nil {
		delete(cache.seen)
		cache^ = {}
		return .Out_Of_Memory
	}
	for index in 0..<len(cache.seen) do cache.seen[index] = 0
	return .None
}

@(private) destroy_dataset_term_validation_cache :: proc(cache: ^Dataset_Term_Validation_Cache) {
	if cache == nil do return
	delete(cache.seen)
	cache^ = {}
}

@(private) validate_dataset_membership_factored :: proc(state: ^Semantic_State, membership_id: u64, validation: ^strings.Builder, cache: ^Dataset_Term_Validation_Cache) -> Error {
	if state == nil || cache == nil do return .Record
	membership, membership_found := membership_for(state, membership_id)
	if !membership_found do return .Record
	triple, triple_found := triple_for(state, membership.triple)
	subject, subject_found := rdf_term_for(state, triple.subject)
	predicate, predicate_found := rdf_term_for(state, triple.predicate)
	object, object_found := rdf_term_for(state, triple.object)
	if !triple_found || !subject_found || !predicate_found || !object_found do return .Record
	quad := rdf.default_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object})
	graph: rdf.Term
	if membership.graph != 0 {
		graph_found := false
		graph, graph_found = rdf_term_for(state, membership.graph)
		if !graph_found do return .Record
		quad = rdf.named_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object}, graph)
	}
	if rdf.validate_quad_structure(quad) != .None do return .Record
	terms := [4]rdf.Term{subject, predicate, object, graph}
	term_ids := [4]u64{triple.subject, triple.predicate, triple.object, membership.graph}
	term_count := membership.graph == 0 ? 3 : 4
	for index in 0..<term_count {
		term_id := term_ids[index]
		if term_id == 0 || term_id >= u64(len(cache.seen)) do return .Record
		if cache.seen[int(term_id)] != 0 do continue
		strings.builder_reset(validation)
		if ntriples.write_term(validation, terms[index]) != .None do return .Record
		cache.seen[int(term_id)] = 1
	}
	return .None
}

@(private) dataset_canonical_text_for_test :: proc(state: ^Semantic_State, generation: u64, mode: Dataset_Validation_Test_Mode) -> (string, Error) {
	if state == nil do return "", .Record
	term_texts, term_text_error := make_dataset_term_texts(state)
	if term_text_error != .None do return "", term_text_error
	defer destroy_dataset_term_texts(&term_texts)
	memberships := make([dynamic]u64)
	defer delete(memberships)
	validation := strings.builder_make()
	defer strings.builder_destroy(&validation)
	cache: Dataset_Term_Validation_Cache
	cache_initialized := false
	if mode == .Factored {
		if cache_error := init_dataset_term_validation_cache(&cache, len(state.terms)); cache_error != .None do return "", cache_error
		cache_initialized = true
	}
	defer if cache_initialized do destroy_dataset_term_validation_cache(&cache)
	for membership, index in state.memberships {
		if membership.from > generation || (membership.until != 0 && generation >= membership.until) do continue
		membership_id := u64(index + 1)
		validation_error: Error
		switch mode {
		case .Legacy:
			validation_error = validate_dataset_membership(state, membership_id, &validation)
		case .Decomposed:
			validation_error = validate_dataset_membership_decomposed_for_test(state, membership_id, &validation)
		case .Factored:
			validation_error = validate_dataset_membership_factored(state, membership_id, &validation, &cache)
		}
		if validation_error != .None do return "", validation_error
		if _, append_error := append(&memberships, membership_id); append_error != nil do return "", .Out_Of_Memory
	}
	ctx := Dataset_Sort_Context{memberships = &memberships, state = state, term_texts = &term_texts}
	sort.sort(dataset_membership_sort_interface(&ctx))
	canonical := strings.builder_make()
	defer strings.builder_destroy(&canonical)
	previous: u64
	for membership_id in memberships {
		if previous != 0 && compare_dataset_membership(state, &term_texts, previous, membership_id) == 0 do continue
		if write_error := write_dataset_membership_text(&canonical, state, &term_texts, membership_id); write_error != .None do return "", write_error
		previous = membership_id
	}
	owned, clone_error := strings.clone(strings.to_string(canonical))
	if clone_error != nil do return "", .Out_Of_Memory
	return owned, .None
}

// Dataset_Validation_Dual_Path_Result exposes only test evidence. Normal
// verified open never consumes it or retains a full canonical Dataset string.
Dataset_Validation_Dual_Path_Result :: struct {
	Legacy_Dataset_Digest:     [32]byte,
	Decomposed_Dataset_Digest: [32]byte,
	Factored_Dataset_Digest:   [32]byte,
	Ledger_Before:             [32]byte,
	Ledger_After:              [32]byte,
	Canonical_Bytes:           u64,
}

// dataset_validation_factor_dual_path_for_test compares legacy/decomposed
// Dataset bytes on one reloaded immutable semantic state and proves that both
// probes leave that authority unchanged via the Ledger digest. Blank-node
// RDFC canonicalization is deliberately outside this non-production gate.
dataset_validation_factor_dual_path_for_test :: proc(extents: []Extent_Input, generation: u64, highs: Semantic_High_Waters) -> (Dataset_Validation_Dual_Path_Result, Error) {
	root := Manifest_Root{
		generation = generation,
		next_scope = highs.Next_Scope,
		next_term = highs.Next_Term,
		next_triple = highs.Next_Triple,
		next_membership = highs.Next_Membership,
		next_evidence = highs.Next_Evidence,
	}
	state: Semantic_State
	if load_error := load_semantic_state(&state, extents, generation, root); load_error != .None {
		destroy_semantic_state(&state)
		return {}, load_error
	}
	defer destroy_semantic_state(&state)
	if has_blank_term(&state) do return {}, .Record
	ledger_before, before_error := ledger_raw_digest(&state, generation, nil)
	if before_error != .None do return {}, before_error
	legacy, legacy_error := dataset_canonical_text_for_test(&state, generation, .Legacy)
	if legacy_error != .None do return {}, legacy_error
	defer delete(legacy)
	decomposed, decomposed_error := dataset_canonical_text_for_test(&state, generation, .Decomposed)
	if decomposed_error != .None do return {}, decomposed_error
	defer delete(decomposed)
	factored, factored_error := dataset_canonical_text_for_test(&state, generation, .Factored)
	if factored_error != .None do return {}, factored_error
	defer delete(factored)
	ledger_after, after_error := ledger_raw_digest(&state, generation, nil)
	if after_error != .None do return {}, after_error
	result := Dataset_Validation_Dual_Path_Result{Ledger_Before = ledger_before, Ledger_After = ledger_after, Canonical_Bytes = u64(len(legacy))}
	hash.hash_string_to_buffer(.SHA256, legacy, result.Legacy_Dataset_Digest[:])
	hash.hash_string_to_buffer(.SHA256, decomposed, result.Decomposed_Dataset_Digest[:])
	hash.hash_string_to_buffer(.SHA256, factored, result.Factored_Dataset_Digest[:])
	if legacy != decomposed || legacy != factored || !digest_equal(result.Legacy_Dataset_Digest, result.Decomposed_Dataset_Digest) ||
		!digest_equal(result.Legacy_Dataset_Digest, result.Factored_Dataset_Digest) {
		return {}, .Digest
	}
	if !digest_equal(ledger_before, ledger_after) do return {}, .Record
	return result, .None
}

@(private) asserted_dataset_raw_digest :: proc(state: ^Semantic_State, generation: u64, profile: ^Semantic_Digest_Profile) -> ([32]byte, Error) {
	if !has_blank_term(state) do return asserted_dataset_without_blanks_raw_digest(state, generation, profile)
	quads := make([dynamic]rdf.Quad)
	defer delete(quads)
	for membership in state.memberships {
		if membership.from > generation || (membership.until != 0 && generation >= membership.until) do continue
		triple, triple_found := triple_for(state, membership.triple)
		subject, subject_found := rdf_term_for(state, triple.subject)
		predicate, predicate_found := rdf_term_for(state, triple.predicate)
		object, object_found := rdf_term_for(state, triple.object)
		if !triple_found || !subject_found || !predicate_found || !object_found do return {}, .Record
		quad := rdf.default_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object})
		if membership.graph != 0 {
			graph, graph_found := rdf_term_for(state, membership.graph)
			if !graph_found do return {}, .Record
			quad = rdf.named_graph_quad(rdf.Triple{subject = subject, predicate = predicate, object = object}, graph)
		}
		if _, append_error := append(&quads, quad); append_error != nil do return {}, .Out_Of_Memory
	}
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	// This verifier already owns the complete, immutable closure it is about to
	// publish. Let RDFC admit exactly that many quads instead of silently
	// inheriting the library's 100k batch default; blank-node, work,
	// permutation, and recursion safety limits remain in force.
	if canon_error := canon.canonical_hash(&builder, quads[:], {max_quads = len(quads)}); canon_error != .None do return {}, canon_error == .Out_Of_Memory ? .Out_Of_Memory : .Record
	digest, decoded := decode_hex_digest(strings.to_string(builder))
	return digest, decoded ? .None : .Record
}

@(private) ledger_write_text :: proc(builder: ^strings.Builder, value: string) -> bool {
	return strings.write_string(builder, value) == len(value)
}

@(private) ledger_write_byte :: proc(builder: ^strings.Builder, value: byte) -> bool {
	return strings.write_byte(builder, value) == 1
}

CANONICAL_HASH_FRAGMENT_BYTES :: 64 * 1024

@(private) Canonical_Hash_Profile :: struct {
	Update_Millis: f64,
	Update_Calls:  u64,
	Update_Bytes:  u64,
	Final_Millis:  f64,
}

// Flush one canonical fragment into the digest and retain only the reusable
// buffer. Sorting and emitted bytes are unchanged; the full canonical stream
// no longer needs to exist in memory at once.
@(private) canonical_hash_flush :: proc(ctx: ^hash.Context, builder: ^strings.Builder) {
	canonical_hash_flush_with_profile(ctx, builder, nil)
}

@(private) canonical_hash_flush_with_profile :: proc(ctx: ^hash.Context, builder: ^strings.Builder, profile: ^Canonical_Hash_Profile) {
	if profile == nil {
		hash.update(ctx, transmute([]byte)(strings.to_string(builder^)))
	} else {
		profile.Update_Calls += 1
		profile.Update_Bytes += u64(len(builder.buf))
		started := time.tick_now()
		hash.update(ctx, transmute([]byte)(strings.to_string(builder^)))
		profile.Update_Millis += time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
	strings.builder_reset(builder)
}

// Hash in bounded chunks rather than once per record. The final caller flush
// is required even for a stream smaller than the normal fragment threshold.
@(private) canonical_hash_commit :: proc(ctx: ^hash.Context, builder: ^strings.Builder) {
	canonical_hash_commit_with_profile(ctx, builder, nil)
}

@(private) canonical_hash_commit_with_profile :: proc(ctx: ^hash.Context, builder: ^strings.Builder, profile: ^Canonical_Hash_Profile) {
	if len(builder.buf) >= CANONICAL_HASH_FRAGMENT_BYTES do canonical_hash_flush_with_profile(ctx, builder, profile)
}

@(private) canonical_hash_final_with_profile :: proc(ctx: ^hash.Context, digest: []byte, profile: ^Canonical_Hash_Profile) {
	if profile == nil {
		hash.final(ctx, digest)
	} else {
		started := time.tick_now()
		hash.final(ctx, digest)
		profile.Final_Millis += time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
}

@(private) ledger_write_u64 :: proc(builder: ^strings.Builder, value: u64) -> bool {
	hex := "0123456789abcdef"
	for shift := 60; shift >= 0; shift -= 4 do if !ledger_write_byte(builder, hex[int((value >> u64(shift)) & 0xf)]) do return false
	return true
}

@(private) ledger_write_field :: proc(builder: ^strings.Builder, value: []byte) -> bool {
	return strings.write_int(builder, len(value)) != 0 && ledger_write_byte(builder, ':') && ledger_write_text(builder, string(value))
}

@(private) ledger_write_term :: proc(builder: ^strings.Builder, term: Term_Value) -> bool {
	switch term.kind {
	case 0: return ledger_write_text(builder, "I|") && ledger_write_field(builder, term.value)
	case 1: return ledger_write_text(builder, "B|") && ledger_write_u64(builder, term.scope) && ledger_write_byte(builder, '|') && ledger_write_field(builder, term.value)
	case 2:
		return ledger_write_text(builder, "L|") && ledger_write_field(builder, term.value) && ledger_write_byte(builder, '|') &&
			ledger_write_field(builder, term.language) && ledger_write_byte(builder, '|') && ledger_write_field(builder, term.datatype)
	}
	return false
}

@(private) ledger_write_triple :: proc(builder: ^strings.Builder, state: ^Semantic_State, triple: Triple_Value) -> bool {
	subject, subject_ok := term_for(state, triple.subject)
	predicate, predicate_ok := term_for(state, triple.predicate)
	object, object_ok := term_for(state, triple.object)
	return subject_ok && predicate_ok && object_ok && ledger_write_term(builder, subject) && ledger_write_byte(builder, '|') &&
		ledger_write_term(builder, predicate) && ledger_write_byte(builder, '|') && ledger_write_term(builder, object)
}

@(private) ledger_write_membership :: proc(builder: ^strings.Builder, state: ^Semantic_State, membership: Membership_Value) -> bool {
	triple, triple_ok := triple_for(state, membership.triple)
	if !triple_ok do return false
	if membership.graph == 0 {
		if !ledger_write_text(builder, "D") do return false
	} else {
		graph, graph_ok := term_for(state, membership.graph)
		if !graph_ok || !ledger_write_term(builder, graph) do return false
	}
	return ledger_write_byte(builder, '|') && ledger_write_triple(builder, state, triple) && ledger_write_byte(builder, '|') &&
		ledger_write_u64(builder, membership.from) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, membership.until)
}

@(private) Ledger_Entry_Kind :: enum u8 { Evidence = 1, Membership = 2, Triple = 3 }
@(private) Ledger_Entry_Ref :: struct { kind: Ledger_Entry_Kind, id: u64 }
@(private) Ledger_Evidence_Key :: struct { source, locator: string }

// The old ledger path allocated one complete string per T/M/E record before
// sorting. The typed sorter below keeps only record IDs and cached immutable
// term/field fragments, then emits the exact same canonical text after sort.
// This is an allocation reduction, not a different ledger ordering.
@(private) Ledger_Sort_Context :: struct {
	entries:       ^[dynamic]Ledger_Entry_Ref,
	state:         ^Semantic_State,
	term_texts:    ^[dynamic]string,
	evidence_keys: ^[dynamic]Ledger_Evidence_Key,
}

@(private) destroy_ledger_term_texts :: proc(texts: ^[dynamic]string) {
	if texts == nil do return
	for text, index in texts^ do if index != 0 do delete(text)
	delete(texts^)
}

@(private) destroy_ledger_evidence_keys :: proc(keys: ^[dynamic]Ledger_Evidence_Key) {
	if keys == nil do return
	for key, index in keys^ {
		if index == 0 do continue
		delete(key.source)
		delete(key.locator)
	}
	delete(keys^)
}

@(private) make_ledger_term_texts :: proc(state: ^Semantic_State) -> (texts: [dynamic]string, error: Error) {
	if state == nil do return nil, .Record
	texts = make([dynamic]string)
	if _, append_error := append(&texts, ""); append_error != nil { delete(texts); return nil, .Out_Of_Memory }
	for term in state.terms {
		builder := strings.builder_make()
		if !ledger_write_term(&builder, term) {
			strings.builder_destroy(&builder)
			destroy_ledger_term_texts(&texts)
			return nil, .Record
		}
		owned, clone_error := strings.clone(strings.to_string(builder))
		strings.builder_destroy(&builder)
		if clone_error != nil {
			destroy_ledger_term_texts(&texts)
			return nil, .Out_Of_Memory
		}
		if _, append_error := append(&texts, owned); append_error != nil {
			delete(owned)
			destroy_ledger_term_texts(&texts)
			return nil, .Out_Of_Memory
		}
	}
	return texts, .None
}

@(private) ledger_field_text :: proc(value: []byte) -> (string, Error) {
	builder := strings.builder_make()
	if !ledger_write_field(&builder, value) {
		strings.builder_destroy(&builder)
		return "", .Out_Of_Memory
	}
	owned, clone_error := strings.clone(strings.to_string(builder))
	strings.builder_destroy(&builder)
	return clone_error == nil ? owned : "", clone_error == nil ? .None : .Out_Of_Memory
}

@(private) make_ledger_evidence_keys :: proc(state: ^Semantic_State) -> (keys: [dynamic]Ledger_Evidence_Key, error: Error) {
	if state == nil do return nil, .Record
	keys = make([dynamic]Ledger_Evidence_Key)
	if _, append_error := append(&keys, Ledger_Evidence_Key{}); append_error != nil { delete(keys); return nil, .Out_Of_Memory }
	for evidence in state.evidence {
		source, source_error := ledger_field_text(evidence.source)
		if source_error != .None { destroy_ledger_evidence_keys(&keys); return nil, source_error }
		locator, locator_error := ledger_field_text(evidence.locator)
		if locator_error != .None {
			delete(source)
			destroy_ledger_evidence_keys(&keys)
			return nil, locator_error
		}
		if _, append_error := append(&keys, Ledger_Evidence_Key{source = source, locator = locator}); append_error != nil {
			delete(source)
			delete(locator)
			destroy_ledger_evidence_keys(&keys)
			return nil, .Out_Of_Memory
		}
	}
	return keys, .None
}

@(private) compare_ledger_text :: proc(left, right: string) -> int {
	if left < right do return -1
	if left > right do return 1
	return 0
}

@(private) compare_ledger_u64 :: proc(left, right: u64) -> int {
	if left < right do return -1
	if left > right do return 1
	return 0
}

@(private) ledger_term_text :: proc(texts: ^[dynamic]string, id: u64) -> string {
	if texts == nil || id == 0 || id >= u64(len(texts^)) do return ""
	return texts^[int(id)]
}

@(private) compare_ledger_triple :: proc(state: ^Semantic_State, texts: ^[dynamic]string, left, right: u64) -> int {
	left_triple, left_found := triple_for(state, left)
	right_triple, right_found := triple_for(state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	left_terms := [3]u64{left_triple.subject, left_triple.predicate, left_triple.object}
	right_terms := [3]u64{right_triple.subject, right_triple.predicate, right_triple.object}
	for value, index in left_terms {
		if compared := compare_ledger_text(ledger_term_text(texts, value), ledger_term_text(texts, right_terms[index])); compared != 0 do return compared
	}
	return 0
}

@(private) compare_ledger_membership :: proc(state: ^Semantic_State, texts: ^[dynamic]string, left, right: u64) -> int {
	left_membership, left_found := membership_for(state, left)
	right_membership, right_found := membership_for(state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	left_graph := left_membership.graph == 0 ? "D" : ledger_term_text(texts, left_membership.graph)
	right_graph := right_membership.graph == 0 ? "D" : ledger_term_text(texts, right_membership.graph)
	if compared := compare_ledger_text(left_graph, right_graph); compared != 0 do return compared
	if compared := compare_ledger_triple(state, texts, left_membership.triple, right_membership.triple); compared != 0 do return compared
	if compared := compare_ledger_u64(left_membership.from, right_membership.from); compared != 0 do return compared
	return compare_ledger_u64(left_membership.until, right_membership.until)
}

@(private) compare_ledger_evidence :: proc(state: ^Semantic_State, texts: ^[dynamic]string, keys: ^[dynamic]Ledger_Evidence_Key, left, right: u64) -> int {
	if keys == nil || left == 0 || right == 0 || left >= u64(len(keys^)) || right >= u64(len(keys^)) do return 0
	left_evidence := state.evidence[int(left - 1)]
	right_evidence := state.evidence[int(right - 1)]
	if compared := compare_ledger_membership(state, texts, left_evidence.membership, right_evidence.membership); compared != 0 do return compared
	if compared := compare_ledger_u64(left_evidence.from, right_evidence.from); compared != 0 do return compared
	if compared := compare_ledger_text(keys^[int(left)].source, keys^[int(right)].source); compared != 0 do return compared
	return compare_ledger_text(keys^[int(left)].locator, keys^[int(right)].locator)
}

@(private) compare_ledger_entry :: proc(ctx: ^Ledger_Sort_Context, left, right: Ledger_Entry_Ref) -> int {
	if left.kind != right.kind do return int(left.kind) - int(right.kind)
	switch left.kind {
	case .Evidence: return compare_ledger_evidence(ctx.state, ctx.term_texts, ctx.evidence_keys, left.id, right.id)
	case .Membership: return compare_ledger_membership(ctx.state, ctx.term_texts, left.id, right.id)
	case .Triple: return compare_ledger_triple(ctx.state, ctx.term_texts, left.id, right.id)
	}
	return 0
}

@(private) ledger_entry_sort_interface :: proc(ctx: ^Ledger_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Ledger_Sort_Context)it.collection).entries^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			value := cast(^Ledger_Sort_Context)it.collection
			return compare_ledger_entry(value, value.entries^[left], value.entries^[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			value := cast(^Ledger_Sort_Context)it.collection
			value.entries^[left], value.entries^[right] = value.entries^[right], value.entries^[left]
		},
	}
}

@(private) write_ledger_triple_text :: proc(builder: ^strings.Builder, state: ^Semantic_State, texts: ^[dynamic]string, id: u64) -> bool {
	triple, found := triple_for(state, id)
	return found && ledger_write_text(builder, ledger_term_text(texts, triple.subject)) && ledger_write_byte(builder, '|') &&
		ledger_write_text(builder, ledger_term_text(texts, triple.predicate)) && ledger_write_byte(builder, '|') &&
		ledger_write_text(builder, ledger_term_text(texts, triple.object))
}

@(private) write_ledger_membership_text :: proc(builder: ^strings.Builder, state: ^Semantic_State, texts: ^[dynamic]string, id: u64) -> bool {
	membership, found := membership_for(state, id)
	if !found do return false
	graph := membership.graph == 0 ? "D" : ledger_term_text(texts, membership.graph)
	return len(graph) != 0 && ledger_write_text(builder, graph) && ledger_write_byte(builder, '|') &&
		write_ledger_triple_text(builder, state, texts, membership.triple) && ledger_write_byte(builder, '|') &&
		ledger_write_u64(builder, membership.from) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, membership.until)
}

@(private) write_ledger_entry_text :: proc(builder: ^strings.Builder, ctx: ^Ledger_Sort_Context, entry: Ledger_Entry_Ref) -> Error {
	switch entry.kind {
	case .Triple:
		return ledger_write_text(builder, "T|") && write_ledger_triple_text(builder, ctx.state, ctx.term_texts, entry.id) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Membership:
		return ledger_write_text(builder, "M|") && write_ledger_membership_text(builder, ctx.state, ctx.term_texts, entry.id) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Evidence:
		if entry.id == 0 || entry.id > u64(len(ctx.state.evidence)) || ctx.evidence_keys == nil || entry.id >= u64(len(ctx.evidence_keys^)) do return .Record
		evidence := ctx.state.evidence[int(entry.id - 1)]
		key := ctx.evidence_keys^[int(entry.id)]
		return ledger_write_text(builder, "E|") && write_ledger_membership_text(builder, ctx.state, ctx.term_texts, evidence.membership) && ledger_write_byte(builder, '|') &&
			ledger_write_u64(builder, evidence.from) && ledger_write_byte(builder, '|') && ledger_write_text(builder, key.source) && ledger_write_byte(builder, '|') && ledger_write_text(builder, key.locator) && ledger_write_byte(builder, '\n') ? .None : .Record
	}
	return .Record
}

@(private) ledger_raw_digest :: proc(state: ^Semantic_State, generation: u64, profile: ^Semantic_Digest_Profile) -> ([32]byte, Error) {
	if state == nil do return {}, .Record
	stage_started := time.tick_now()
	term_texts, term_text_error := make_ledger_term_texts(state)
	if term_text_error != .None do return {}, term_text_error
	if profile != nil do profile.Ledger_Term_Text_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	defer destroy_ledger_term_texts(&term_texts)
	stage_started = time.tick_now()
	evidence_keys, evidence_key_error := make_ledger_evidence_keys(state)
	if evidence_key_error != .None do return {}, evidence_key_error
	if profile != nil do profile.Ledger_Evidence_Key_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	defer destroy_ledger_evidence_keys(&evidence_keys)
	entries := make([dynamic]Ledger_Entry_Ref)
	defer delete(entries)
	stage_started = time.tick_now()
	for _, index in state.triples do if _, append_error := append(&entries, Ledger_Entry_Ref{kind = .Triple, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.memberships do if _, append_error := append(&entries, Ledger_Entry_Ref{kind = .Membership, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.evidence do if _, append_error := append(&entries, Ledger_Entry_Ref{kind = .Evidence, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	if profile != nil do profile.Ledger_Entry_Preparation_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	ctx := Ledger_Sort_Context{entries = &entries, state = state, term_texts = &term_texts, evidence_keys = &evidence_keys}
	stage_started = time.tick_now()
	sort.sort(ledger_entry_sort_interface(&ctx))
	if profile != nil do profile.Ledger_Sort_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	digest_context: hash.Context
	hash.init(&digest_context, .SHA256)
	fragment := strings.builder_make()
	defer strings.builder_destroy(&fragment)
	hash_profile: Canonical_Hash_Profile
	hash_observer := profile == nil ? nil : &hash_profile
	if !ledger_write_text(&fragment, "odin-store-ledger-v1|") || !ledger_write_u64(&fragment, generation) || !ledger_write_byte(&fragment, '\n') do return {}, .Out_Of_Memory
	canonical_hash_commit_with_profile(&digest_context, &fragment, hash_observer)
	for entry in entries {
		if entry_error := write_ledger_entry_text(&fragment, &ctx, entry); entry_error != .None do return {}, entry_error
		canonical_hash_commit_with_profile(&digest_context, &fragment, hash_observer)
	}
	canonical_hash_flush_with_profile(&digest_context, &fragment, hash_observer)
	result: [32]byte
	canonical_hash_final_with_profile(&digest_context, result[:], hash_observer)
	if profile != nil {
		canonical_millis := time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
		profile.Ledger_Hash_Update_Millis = hash_profile.Update_Millis
		profile.Ledger_Hash_Update_Calls = hash_profile.Update_Calls
		profile.Ledger_Hash_Update_Bytes = hash_profile.Update_Bytes
		profile.Ledger_Hash_Final_Millis = hash_profile.Final_Millis
		profile.Ledger_Canonical_Fragment_Millis = max(0.0, canonical_millis - hash_profile.Update_Millis - hash_profile.Final_Millis)
	}
	return result, .None
}

// semantic_state_raw_digests_with_profile rebuilds both S2 comparison values
// from one already structurally validated semantic state. It lets the
// operational verifier reuse its required replay instead of decoding the same
// immutable semantic closure a second time.
@(private) semantic_state_raw_digests_with_profile :: proc(state: ^Semantic_State, generation: u64, profile: ^Semantic_Digest_Profile) -> (dataset, ledger: [32]byte, error: Error) {
	if state == nil do return {}, {}, .Record
	started := time.tick_now()
	computed_dataset, dataset_error := asserted_dataset_raw_digest(state, generation, profile)
	if dataset_error != .None do return {}, {}, dataset_error
	if profile != nil do profile.Dataset_Millis = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	started = time.tick_now()
	computed_ledger, ledger_error := ledger_raw_digest(state, generation, profile)
	if ledger_error != .None do return {}, {}, ledger_error
	if profile != nil do profile.Ledger_Millis = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	return computed_dataset, computed_ledger, .None
}

@(private) semantic_state_raw_digests :: proc(state: ^Semantic_State, generation: u64) -> (dataset, ledger: [32]byte, error: Error) {
	return semantic_state_raw_digests_with_profile(state, generation, nil)
}

// semantic_raw_digests rebuilds both S2 comparison values directly from
// validated format records. They are stored as raw SHA-256 bytes in v1.
semantic_raw_digests :: proc(extents: []Extent_Input, generation: u64, root: Manifest_Root) -> (dataset, ledger: [32]byte, error: Error) {
	state: Semantic_State
	if load_error := load_semantic_state(&state, extents, generation, root); load_error != .None {
		destroy_semantic_state(&state)
		return {}, {}, load_error
	}
	defer destroy_semantic_state(&state)
	return semantic_state_raw_digests(&state, generation)
}

// empty_semantic_digests is the one Generation-0 semantic state accepted by
// v1: no scopes, Terms, Triples, Memberships, or Evidence, with all next IDs
// initialized to one. Writers use this only when creating a new container;
// later Generations always derive their values from actual semantic records.
empty_semantic_digests :: proc() -> (dataset, ledger: [32]byte, error: Error) {
	root := Manifest_Root{
		generation = 0,
		next_scope = 1,
		next_term = 1,
		next_triple = 1,
		next_membership = 1,
		next_evidence = 1,
	}
	return semantic_raw_digests(nil, 0, root)
}

// Semantic_High_Waters are the durable next-ID values held in MANIFEST_ROOT.
// They are supplied independently of serialization so a native writer can
// prove its proposed extent closure before it writes a manifest or Head.
Semantic_High_Waters :: struct {
	Next_Scope:      u64,
	Next_Term:       u64,
	Next_Triple:     u64,
	Next_Membership: u64,
	Next_Evidence:   u64,
}

// semantic_digests_from_extents replays a proposed or loaded semantic extent
// closure using the same S3 rules as verify_semantic_container. It returns
// raw SHA-256 values suitable for MANIFEST_ROOT and Head storage.
semantic_digests_from_extents :: proc(extents: []Extent_Input, generation: u64, highs: Semantic_High_Waters) -> (dataset, ledger: [32]byte, error: Error) {
	root := Manifest_Root{
		generation = generation,
		next_scope = highs.Next_Scope,
		next_term = highs.Next_Term,
		next_triple = highs.Next_Triple,
		next_membership = highs.Next_Membership,
		next_evidence = highs.Next_Evidence,
	}
	return semantic_raw_digests(extents, generation, root)
}
