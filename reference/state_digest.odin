// Deterministic logical-state digests for differential testing. They never
// depend on Store-local IDs, record order, or an eventual disk serialization.
package reference

import "core:crypto/hash"
import "core:strings"
import canon "odin-rdf:rdf/canon"
import rdf "odin-rdf:rdf"

State_Digest_Error :: enum {
	None,
	Invalid_Snapshot,
	Invalid_State,
	Out_Of_Memory,
	Canonicalization_Failed,
}

state_digest_error_message :: proc(code: State_Digest_Error) -> string {
	switch code {
	case .None:                    return "no error"
	case .Invalid_Snapshot:        return "snapshot is invalid"
	case .Invalid_State:           return "snapshot semantic records are inconsistent"
	case .Out_Of_Memory:           return "memory allocation failed"
	case .Canonicalization_Failed: return "RDF dataset canonicalization failed"
	}
	return "unknown state digest error"
}

@(private) Digest_Quad_Collector :: struct {
	quads:         [dynamic]rdf.Quad,
	out_of_memory: bool,
}

@(private) collect_digest_quad :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Digest_Quad_Collector)data
	if _, append_error := append(&state.quads, quad); append_error != nil {
		state.out_of_memory = true
		return false
	}
	return true
}

@(private) write_text :: proc(output: ^strings.Builder, value: string) -> bool {
	return strings.write_string(output, value) == len(value)
}

@(private) write_byte :: proc(output: ^strings.Builder, value: byte) -> bool {
	return strings.write_byte(output, value) == 1
}

@(private) write_u64 :: proc(output: ^strings.Builder, value: u64) -> bool {
	// Fixed-width hexadecimal keeps identifiers unambiguous without relying on
	// the host signed-int width.
	hex := "0123456789abcdef"
	for shift := 60; shift >= 0; shift -= 4 {
		if !write_byte(output, hex[int((value >> u64(shift)) & 0xf)]) do return false
	}
	return true
}

@(private) write_field :: proc(output: ^strings.Builder, value: string) -> bool {
	return strings.write_int(output, len(value)) != 0 &&
		write_byte(output, ':') &&
		write_text(output, value)
}

@(private) write_ascii_folded_field :: proc(output: ^strings.Builder, value: string) -> bool {
	if strings.write_int(output, len(value)) == 0 || !write_byte(output, ':') do return false
	for index in 0..<len(value) {
		value_byte := value[index]
		if value_byte >= 'A' && value_byte <= 'Z' do value_byte += 'a' - 'A'
		if !write_byte(output, value_byte) do return false
	}
	return true
}

@(private) write_term_key :: proc(output: ^strings.Builder, term: rdf.Term) -> bool {
	switch term.kind {
	case .IRI:
		return write_text(output, "I|") && write_field(output, term.value)
	case .Blank_Node:
		return write_text(output, "B|") &&
			write_u64(output, u64(term.scope)) &&
			write_byte(output, '|') &&
			write_field(output, term.value)
	case .Literal:
		// Language tags share the Store's ASCII-folded identity rule. The
		// datatype remains explicit so the encoding describes a full RDF Term.
		return write_text(output, "L|") &&
			write_field(output, term.value) &&
			write_byte(output, '|') &&
			write_ascii_folded_field(output, term.language) &&
			write_byte(output, '|') &&
			write_field(output, term.datatype)
	}
	return false
}

@(private) write_triple_key :: proc(output: ^strings.Builder, state: ^Store, triple: Triple_Record) -> bool {
	subject, subject_ok := term_at(state, triple.subject)
	predicate, predicate_ok := term_at(state, triple.predicate)
	object, object_ok := term_at(state, triple.object)
	return subject_ok && predicate_ok && object_ok &&
		write_term_key(output, subject) && write_byte(output, '|') &&
		write_term_key(output, predicate) && write_byte(output, '|') &&
		write_term_key(output, object)
}

@(private) write_membership_key :: proc(output: ^strings.Builder, state: ^Store, record: Membership_Record) -> bool {
	triple, triple_ok := triple_at(state, record.triple)
	if !triple_ok do return false
	if record.graph == DEFAULT_GRAPH_ID {
		if !write_text(output, "D") do return false
	} else {
		graph, graph_ok := term_at(state, Term_ID(record.graph))
		if !graph_ok || !write_term_key(output, graph) do return false
	}
	return write_byte(output, '|') &&
		write_triple_key(output, state, triple) &&
		write_byte(output, '|') && write_u64(output, u64(record.from)) &&
		write_byte(output, '|') && write_u64(output, u64(record.until))
}

@(private) membership_by_id :: proc(state: ^Store, id: Membership_ID) -> (Membership_Record, bool) {
	for record in state.memberships do if record.id == id do return record, true
	return {}, false
}

@(private) append_line :: proc(lines: ^[dynamic]string, builder: ^strings.Builder) -> State_Digest_Error {
	owned, clone_error := strings.clone(strings.to_string(builder^))
	if clone_error != nil do return .Out_Of_Memory
	if _, append_error := append(lines, owned); append_error != nil {
		delete(owned)
		return .Out_Of_Memory
	}
	return .None
}

@(private) append_triple_line :: proc(lines: ^[dynamic]string, state: ^Store, record: Triple_Record) -> State_Digest_Error {
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	if !write_text(&builder, "T|") || !write_triple_key(&builder, state, record) || !write_byte(&builder, '\n') do return .Invalid_State
	return append_line(lines, &builder)
}

@(private) append_membership_line :: proc(lines: ^[dynamic]string, state: ^Store, record: Membership_Record) -> State_Digest_Error {
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	if !write_text(&builder, "M|") || !write_membership_key(&builder, state, record) || !write_byte(&builder, '\n') do return .Invalid_State
	return append_line(lines, &builder)
}

@(private) append_evidence_line :: proc(lines: ^[dynamic]string, state: ^Store, record: Evidence_Record) -> State_Digest_Error {
	membership, membership_ok := membership_by_id(state, record.membership)
	if !membership_ok do return .Invalid_State
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	if !write_text(&builder, "E|") ||
		!write_membership_key(&builder, state, membership) ||
		!write_byte(&builder, '|') || !write_u64(&builder, u64(record.from)) ||
		!write_byte(&builder, '|') || !write_field(&builder, record.source_revision) ||
		!write_byte(&builder, '|') || !write_field(&builder, record.chunk) ||
		!write_byte(&builder, '\n') {
		return .Invalid_State
	}
	return append_line(lines, &builder)
}

@(private) sort_lines :: proc(lines: []string) {
	// The reference model deliberately avoids a generic map/hash table. An
	// insertion sort is sufficient for an oracle and makes ordering explicit.
	for index in 1..<len(lines) {
		cursor := index
		for cursor > 0 && lines[cursor] < lines[cursor - 1] {
			lines[cursor], lines[cursor - 1] = lines[cursor - 1], lines[cursor]
			cursor -= 1
		}
	}
}

@(private) destroy_lines :: proc(lines: ^[dynamic]string) {
	for value in lines^ do delete(value)
	delete(lines^)
}

@(private) write_sha256_hex :: proc(output: ^strings.Builder, source: string) -> bool {
	raw: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, source, raw[:])
	hex := "0123456789abcdef"
	for value in raw {
		if !write_byte(output, hex[value >> 4]) || !write_byte(output, hex[value & 0xf]) do return false
	}
	return true
}

@(private) normalize_language :: proc(term: ^rdf.Term, owned: ^[dynamic]string) -> State_Digest_Error {
	if term.kind != .Literal || len(term.language) == 0 do return .None
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	for index in 0..<len(term.language) {
		value_byte := term.language[index]
		if value_byte >= 'A' && value_byte <= 'Z' do value_byte += 'a' - 'A'
		if !write_byte(&builder, value_byte) do return .Out_Of_Memory
	}
	normalized, clone_error := strings.clone(strings.to_string(builder))
	if clone_error != nil do return .Out_Of_Memory
	if _, append_error := append(owned, normalized); append_error != nil {
		delete(normalized)
		return .Out_Of_Memory
	}
	term.language = normalized
	return .None
}

@(private) normalize_quad_languages :: proc(quad: ^rdf.Quad, owned: ^[dynamic]string) -> State_Digest_Error {
	if error := normalize_language(&quad.subject, owned); error != .None do return error
	if error := normalize_language(&quad.predicate, owned); error != .None do return error
	if error := normalize_language(&quad.object, owned); error != .None do return error
	if quad.has_graph do return normalize_language(&quad.graph, owned)
	return .None
}

// asserted_dataset_digest appends a RDFC-1.0 SHA-256 digest of the active RDF
// Dataset. It normalizes language tags according to Odin Store's RDF Term
// identity rule before canonicalization; local IDs, insertion order, blank
// node labels/scopes, and physical serialization never affect the result.
// The second return value retains the exact `odin-rdf` canonicalization error.
asserted_dataset_digest :: proc(snapshot: ^Snapshot, output: ^strings.Builder, options: canon.Options = {}) -> (State_Digest_Error, canon.Error_Code) {
	if snapshot == nil || !snapshot.valid || output == nil do return .Invalid_Snapshot, .None
	collected := Digest_Quad_Collector{quads = make([dynamic]rdf.Quad)}
	defer delete(collected.quads)
	if scan_error := scan_asserted(snapshot, collect_digest_quad, &collected); scan_error != .None do return .Invalid_State, .None
	if collected.out_of_memory do return .Out_Of_Memory, .None
	owned := make([dynamic]string)
	defer {
		for value in owned do delete(value)
		delete(owned)
	}
	for &quad in collected.quads {
		if normalization_error := normalize_quad_languages(&quad, &owned); normalization_error != .None do return normalization_error, .None
	}
	temporary := strings.builder_make()
	defer strings.builder_destroy(&temporary)
	if canonicalization_error := canon.canonical_hash(&temporary, collected.quads[:], options); canonicalization_error != .None do return .Canonicalization_Failed, canonicalization_error
	if !write_text(output, strings.to_string(temporary)) do return .Out_Of_Memory, .None
	return .None, .None
}

// ledger_state_digest appends a SHA-256 digest of the full semantic ledger:
// structural Triples (including unasserted ones), Membership lifetimes, and
// Evidence occurrences. IDs and record order are intentionally omitted. Unlike
// asserted_dataset_digest, this digest changes when the evidence/history changes
// even if the visible RDF Dataset stays the same.
ledger_state_digest :: proc(snapshot: ^Snapshot, output: ^strings.Builder) -> State_Digest_Error {
	if snapshot == nil || !snapshot.valid || output == nil do return .Invalid_Snapshot
	lines := make([dynamic]string)
	defer destroy_lines(&lines)
	for record in snapshot.state.triples {
		if error := append_triple_line(&lines, &snapshot.state, record); error != .None do return error
	}
	for record in snapshot.state.memberships {
		if error := append_membership_line(&lines, &snapshot.state, record); error != .None do return error
	}
	for record in snapshot.state.evidence {
		if error := append_evidence_line(&lines, &snapshot.state, record); error != .None do return error
	}
	sort_lines(lines[:])
	canonical := strings.builder_make()
	defer strings.builder_destroy(&canonical)
	if !write_text(&canonical, "odin-store-ledger-v1|") ||
		!write_u64(&canonical, u64(snapshot.state.generation)) ||
		!write_byte(&canonical, '\n') {
		return .Out_Of_Memory
	}
	for line in lines do if !write_text(&canonical, line) do return .Out_Of_Memory
	temporary := strings.builder_make()
	defer strings.builder_destroy(&temporary)
	if !write_sha256_hex(&temporary, strings.to_string(canonical)) do return .Out_Of_Memory
	if !write_text(output, strings.to_string(temporary)) do return .Out_Of_Memory
	return .None
}
