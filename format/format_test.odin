package format

import "core:crypto/hash"
import "core:strings"
import "core:testing"
import rdf "odin-rdf:rdf"
import reference "../reference"

@(private) put_u16_le :: proc(data: []byte, offset: int, value: u16) {
	data[offset] = byte(value)
	data[offset + 1] = byte(value >> 8)
}

@(private) put_u32_le :: proc(data: []byte, offset: int, value: u32) {
	for index in 0..<4 do data[offset + index] = byte(value >> u32(index * 8))
}

@(private) put_u64_le :: proc(data: []byte, offset: int, value: u64) {
	for index in 0..<8 do data[offset + index] = byte(value >> u64(index * 8))
}

@(private) test_id :: proc(offset: byte) -> [16]byte {
	result: [16]byte
	for index in 0..<len(result) do result[index] = offset + byte(index)
	return result
}

@(private) write_id :: proc(data: []byte, offset: int, value: [16]byte) {
	for index in 0..<len(value) do data[offset + index] = value[index]
}

@(private) write_digest :: proc(data: []byte, offset: int, value: [32]byte) {
	for index in 0..<len(value) do data[offset + index] = value[index]
}

@(private) make_format_vector :: proc() -> [dynamic]byte {
	data := make([dynamic]byte, FORMAT_BYTES)
	copy(data[:8], "ODINSTR1")
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, 0)
	put_u32_le(data[:], 12, FORMAT_BYTES)
	put_u64_le(data[:], 16, REQUIRED_V1_FEATURES)
	container := test_id(0x10)
	write_id(data[:], 32, container)
	put_u32_le(data[:], 48, FORMAT_BYTES)
	put_u32_le(data[:], 52, 4 * 1024 * 1024)
	put_u32_le(data[:], 56, MAX_RECORD_PAYLOAD)
	put_u32_le(data[:], 60, 8 * 1024 * 1024)
	put_u32_le(data[:], 64, 16 * 1024 * 1024)
	put_u32_le(data[:], 4_092, crc32c(data[:4_092]))
	return data
}

@(private) make_head_vector :: proc() -> [dynamic]byte {
	data := make([dynamic]byte, HEAD_BYTES)
	copy(data[:8], "ODINHEAD")
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, HEAD_BYTES)
	put_u64_le(data[:], 12, 3)
	put_u64_le(data[:], 20, 2)
	write_id(data[:], 28, test_id(0x10))
	write_id(data[:], 44, test_id(0x40))
	for index in 0..<32 {
		data[60 + index] = byte(0x60 + index)
		data[92 + index] = byte(0x80 + index)
		data[124 + index] = byte(0xa0 + index)
	}
	put_u32_le(data[:], 4_092, crc32c(data[:4_092]))
	return data
}

@(private) make_records :: proc(types: []byte) -> [dynamic]byte {
	// Every vector record has one deterministic body byte and occupies one
	// complete 16-byte framed-record unit after 8-byte padding.
	data := make([dynamic]byte, len(types) * 16)
	for record_type, index in types {
		offset := index * 16
		data[offset] = record_type
		data[offset + 1] = 1
		put_u32_le(data[:], offset + 4, 1)
		data[offset + 8] = record_type
	}
	return data
}

@(private) make_object_vector :: proc(magic: string, kind: Object_Kind, types: []byte) -> [dynamic]byte {
	payload := make_records(types)
	defer delete(payload)
	padded := (len(payload) + 7) & ~int(7)
	data := make([dynamic]byte, OBJECT_HEADER_BYTES + padded + OBJECT_FOOTER_BYTES)
	copy(data[:8], magic)
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, u16(kind))
	put_u16_le(data[:], 12, 1)
	write_id(data[:], 16, test_id(byte(0x30) + byte(kind)))
	put_u64_le(data[:], 32, 2)
	put_u64_le(data[:], 40, 10)
	put_u64_le(data[:], 48, 10 + u64(len(types)) - 1)
	put_u32_le(data[:], 56, u32(len(types)))
	put_u32_le(data[:], 60, OBJECT_HEADER_BYTES)
	put_u64_le(data[:], 64, u64(len(payload)))
	put_u64_le(data[:], 72, u64(len(payload)))
	copy(data[OBJECT_HEADER_BYTES:OBJECT_HEADER_BYTES + len(payload)], payload[:])
	digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, payload[:], digest[:])
	copy(data[80:112], digest[:])
	put_u32_le(data[:], 124, crc32c(data[:124]))
	footer := data[OBJECT_HEADER_BYTES + padded:]
	copy(footer[:8], "ODINEND1")
	put_u64_le(footer, 8, u64(len(payload)))
	copy(footer[16:48], digest[:])
	put_u32_le(footer, 48, u32(len(types)))
	put_u32_le(footer, 52, crc32c(footer[:52]))
	return data
}

@(private) Record_Vector :: struct {
	type: u8,
	body: [dynamic]byte,
}

@(private) record_copy :: proc(record_type: u8, source: []byte) -> Record_Vector {
	body := make([dynamic]byte, len(source))
	copy(body[:], source)
	return {type = record_type, body = body}
}

@(private) record_owned :: proc(record_type: u8, body: [dynamic]byte) -> Record_Vector {
	return {type = record_type, body = body}
}

@(private) make_payload_vector :: proc(records: []Record_Vector) -> [dynamic]byte {
	data := make([dynamic]byte)
	for record in records {
		start := len(data)
		resize(&data, start + 8 + len(record.body))
		data[start] = record.type
		data[start + 1] = 1
		put_u32_le(data[:], start + 4, u32(len(record.body)))
		copy(data[start + 8:start + 8 + len(record.body)], record.body[:])
		padding := (len(data) + 7) & ~int(7)
		resize(&data, padding)
	}
	return data
}

@(private) make_object_payload_vector :: proc(magic: string, kind: Object_Kind, generation, first_sequence, last_sequence: u64, object_id: [16]byte, payload: []byte, record_count: u32) -> [dynamic]byte {
	padded := (len(payload) + 7) & ~int(7)
	data := make([dynamic]byte, OBJECT_HEADER_BYTES + padded + OBJECT_FOOTER_BYTES)
	copy(data[:8], magic)
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, u16(kind))
	put_u16_le(data[:], 12, 1)
	write_id(data[:], 16, object_id)
	put_u64_le(data[:], 32, generation)
	put_u64_le(data[:], 40, first_sequence)
	put_u64_le(data[:], 48, last_sequence)
	put_u32_le(data[:], 56, record_count)
	put_u32_le(data[:], 60, OBJECT_HEADER_BYTES)
	put_u64_le(data[:], 64, u64(len(payload)))
	put_u64_le(data[:], 72, u64(len(payload)))
	copy(data[OBJECT_HEADER_BYTES:OBJECT_HEADER_BYTES + len(payload)], payload)
	digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, payload, digest[:])
	copy(data[80:112], digest[:])
	put_u32_le(data[:], 124, crc32c(data[:124]))
	footer := data[OBJECT_HEADER_BYTES + padded:]
	copy(footer[:8], "ODINEND1")
	put_u64_le(footer, 8, u64(len(payload)))
	copy(footer[16:48], digest[:])
	put_u32_le(footer, 48, record_count)
	put_u32_le(footer, 52, crc32c(footer[:52]))
	return data
}

@(private) digest_bytes :: proc(data: []byte) -> [32]byte {
	result: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, data, result[:])
	return result
}

@(private) root_body :: proc(generation: u64, parent_id: [16]byte, parent_digest: [32]byte, base_id: [16]byte, base_generation: u64, dataset_digest, ledger_digest: [32]byte) -> [184]byte {
	body: [184]byte
	put_u64_le(body[:], 0, generation)
	write_id(body[:], 8, parent_id)
	write_digest(body[:], 24, parent_digest)
	write_id(body[:], 56, base_id)
	put_u64_le(body[:], 72, base_generation)
	offsets := [5]int{80, 88, 96, 104, 112}
	for offset in offsets do put_u64_le(body[:], offset, 1)
	write_digest(body[:], 120, dataset_digest)
	write_digest(body[:], 152, ledger_digest)
	return body
}

@(private) operational_root_body :: proc(generation: u64, operational_digest: [32]byte) -> [96]byte {
	body: [96]byte
	put_u64_le(body[:], 0, generation)
	offsets := [6]int{8, 16, 24, 32, 40, 48}
	for offset in offsets do put_u64_le(body[:], offset, 1)
	write_digest(body[:], 56, operational_digest)
	return body
}

@(private) extent_ref_body :: proc(object: Object) -> [88]byte {
	body: [88]byte
	write_id(body[:], 0, object.object_id)
	put_u16_le(body[:], 16, u16(object.kind))
	put_u64_le(body[:], 24, object.generation)
	put_u64_le(body[:], 32, object.first_sequence)
	put_u64_le(body[:], 40, object.last_sequence)
	put_u32_le(body[:], 48, object.record_count)
	write_digest(body[:], 56, object.payload_digest)
	return body
}

@(private) projection_header_body :: proc(kind: Projection_Kind, generation: u64, dataset_digest: [32]byte) -> [48]byte {
	body: [48]byte
	put_u16_le(body[:], 0, u16(kind))
	put_u16_le(body[:], 2, 1)
	put_u64_le(body[:], 8, generation)
	write_digest(body[:], 16, dataset_digest)
	return body
}

@(private) projection_row_body :: proc(membership, graph, subject, predicate, object: u64) -> [40]byte {
	body: [40]byte
	put_u64_le(body[:], 0, membership)
	put_u64_le(body[:], 8, graph)
	put_u64_le(body[:], 16, subject)
	put_u64_le(body[:], 24, predicate)
	put_u64_le(body[:], 32, object)
	return body
}

@(private) projection_ref_body :: proc(object: Object, kind: Projection_Kind, source_generation: u64, dataset_digest: [32]byte) -> [136]byte {
	body: [136]byte
	write_id(body[:], 0, object.object_id)
	put_u16_le(body[:], 16, u16(object.kind))
	put_u64_le(body[:], 24, object.generation)
	put_u64_le(body[:], 32, object.first_sequence)
	put_u64_le(body[:], 40, object.last_sequence)
	put_u32_le(body[:], 48, object.record_count)
	write_digest(body[:], 56, object.payload_digest)
	put_u16_le(body[:], 88, u16(kind))
	put_u16_le(body[:], 90, 1)
	put_u64_le(body[:], 96, source_generation)
	write_digest(body[:], 104, dataset_digest)
	return body
}

@(private) make_projection_vector :: proc(kind: Projection_Kind, id: [16]byte, generation: u64, dataset_digest: [32]byte, row: [40]byte) -> [dynamic]byte {
	header := projection_header_body(kind, generation, dataset_digest)
	row_copy := row
	records := []Record_Vector{record_copy(0x70, header[:]), record_copy(0x71, row_copy[:])}
	defer destroy_record_bodies(records)
	payload := make_payload_vector(records)
	defer delete(payload)
	return make_object_payload_vector("ODINEXT1", .Projection, generation, 1, 2, id, payload[:], 2)
}

@(private) make_projection_rows_vector :: proc(kind: Projection_Kind, id: [16]byte, generation: u64, dataset_digest: [32]byte, rows: []Projection_Row) -> [dynamic]byte {
	header := projection_header_body(kind, generation, dataset_digest)
	records := make([dynamic]Record_Vector)
	defer delete(records)
	defer destroy_record_bodies(records[:])
	if _, append_error := append(&records, record_copy(0x70, header[:])); append_error != nil do return nil
	for row in rows {
		body := projection_row_body(row.Membership, row.Graph, row.Subject, row.Predicate, row.Object)
		if _, append_error := append(&records, record_copy(0x71, body[:])); append_error != nil do return nil
	}
	payload := make_payload_vector(records[:])
	defer delete(payload)
	return make_object_payload_vector("ODINEXT1", .Projection, generation, 1, u64(1 + len(rows)), id, payload[:], u32(1 + len(rows)))
}

@(private) make_head_for_manifest :: proc(manifest: []byte, manifest_id: [16]byte, generation: u64, dataset_digest, ledger_digest: [32]byte) -> [dynamic]byte {
	data := make([dynamic]byte, HEAD_BYTES)
	copy(data[:8], "ODINHEAD")
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, HEAD_BYTES)
	put_u64_le(data[:], 12, generation + 1)
	put_u64_le(data[:], 20, generation)
	write_id(data[:], 28, test_id(0x10))
	write_id(data[:], 44, manifest_id)
	manifest_digest := digest_bytes(manifest)
	copy(data[60:92], manifest_digest[:])
	write_digest(data[:], 92, dataset_digest)
	write_digest(data[:], 124, ledger_digest)
	put_u32_le(data[:], 4_092, crc32c(data[:4_092]))
	return data
}

@(private) write_string_field :: proc(data: ^[dynamic]byte, value: string) {
	start := len(data^)
	resize(data, start + 4 + len(value))
	put_u32_le(data[:], start, u32(len(value)))
	copy(data[start + 4:start + 4 + len(value)], value)
}

@(private) scope_body :: proc(id: u64, key: string) -> [dynamic]byte {
	body := make([dynamic]byte, 8)
	put_u64_le(body[:], 0, id)
	write_string_field(&body, key)
	return body
}

@(private) term_body :: proc(id: u64, kind: u8, scope: u64, value, language, datatype: string) -> [dynamic]byte {
	body := make([dynamic]byte, 24)
	put_u64_le(body[:], 0, id)
	body[8] = kind
	put_u64_le(body[:], 16, scope)
	write_string_field(&body, value)
	write_string_field(&body, language)
	write_string_field(&body, datatype)
	return body
}

@(private) triple_body :: proc(id, subject, predicate, object: u64) -> [dynamic]byte {
	body := make([dynamic]byte, 32)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, subject)
	put_u64_le(body[:], 16, predicate)
	put_u64_le(body[:], 24, object)
	return body
}

@(private) membership_open_body :: proc(id, graph, triple, from: u64) -> [dynamic]byte {
	body := make([dynamic]byte, 32)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, graph)
	put_u64_le(body[:], 16, triple)
	put_u64_le(body[:], 24, from)
	return body
}

@(private) membership_close_body :: proc(id, until: u64) -> [dynamic]byte {
	body := make([dynamic]byte, 16)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, until)
	return body
}

// P6.4g keeps the candidate private to the format verifier, but this matrix
// compares it directly with the legacy N-Quads writer at the observable
// per-Membership acceptance boundary. These helpers construct semantic states
// that are deliberately smaller than a container fixture, including states a
// normal loader rejects before Dataset validation.
@(private) append_dataset_validation_term :: proc(state: ^Semantic_State, kind: u8, scope: u64, value, language, datatype: string) -> Error {
	if state == nil || kind > 2 do return .Record
	term := Term_Value{
		id = u64(len(state.terms) + 1),
		kind = kind,
		scope = scope,
		value = transmute([]byte)value,
		language = transmute([]byte)language,
		datatype = transmute([]byte)datatype,
	}
	if _, append_error := append(&state.terms, term); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_dataset_validation_triple :: proc(state: ^Semantic_State, subject, predicate, object: u64) -> Error {
	body := triple_body(u64(len(state.triples) + 1), subject, predicate, object)
	defer delete(body)
	return add_triple(state, body[:])
}

@(private) append_dataset_validation_membership :: proc(state: ^Semantic_State, graph, triple: u64) -> Error {
	body := membership_open_body(u64(len(state.memberships) + 1), graph, triple, 1)
	defer delete(body)
	return open_membership(state, body[:], 1)
}

@(private) dataset_validation_paths_match :: proc(state: ^Semantic_State, membership_ids: []u64) -> (bool, Error) {
	legacy_validation := strings.builder_make()
	defer strings.builder_destroy(&legacy_validation)
	factored_validation := strings.builder_make()
	defer strings.builder_destroy(&factored_validation)
	cache: Dataset_Term_Validation_Cache
	if cache_error := init_dataset_term_validation_cache(&cache, len(state.terms)); cache_error != .None do return false, cache_error
	defer destroy_dataset_term_validation_cache(&cache)
	last_error := Error.None
	for membership_id in membership_ids {
		legacy_error := validate_dataset_membership(state, membership_id, &legacy_validation)
		factored_error := validate_dataset_membership_factored(state, membership_id, &factored_validation, &cache)
		if legacy_error != factored_error do return false, legacy_error
		last_error = legacy_error
	}
	return true, last_error
}

@(private) Projection_Consumer_Test_State :: struct {
	rows:       [4][dynamic]Projection_Row,
	begun:      [4]u64,
	finished:   [4]u64,
	dataset:    [32]byte,
	generation: u64,
	row_calls:  u64,
	fail_row:   u64,
	fail_begin: bool,
	fail_finish: bool,
}

@(private) projection_consumer_test_index :: proc(kind: Projection_Kind) -> int {
	index := int(u16(kind)) - 1
	return index >= 0 && index < 4 ? index : -1
}

@(private) init_projection_consumer_test_state :: proc(state: ^Projection_Consumer_Test_State, generation: u64, dataset: [32]byte) {
	state^ = {dataset = dataset, generation = generation}
	for index in 0..<4 do state.rows[index] = make([dynamic]Projection_Row)
}

@(private) destroy_projection_consumer_test_state :: proc(state: ^Projection_Consumer_Test_State) {
	if state == nil do return
	for index in 0..<4 do delete(state.rows[index])
	state^ = {}
}

@(private) projection_consumer_test_begin :: proc(kind: Projection_Kind, generation: u64, dataset: [32]byte, user_data: rawptr) -> Projection_Row_Consumer_Error {
	state := cast(^Projection_Consumer_Test_State)user_data
	index := projection_consumer_test_index(kind)
	if state == nil || index < 0 || generation != state.generation || !digest_equal(dataset, state.dataset) || state.begun[index] != 0 do return .Record
	if state.fail_begin do return .Out_Of_Memory
	state.begun[index] += 1
	return .None
}

@(private) projection_consumer_test_row :: proc(kind: Projection_Kind, row: Projection_Row, user_data: rawptr) -> Projection_Row_Consumer_Error {
	state := cast(^Projection_Consumer_Test_State)user_data
	index := projection_consumer_test_index(kind)
	if state == nil || index < 0 || state.begun[index] != 1 || state.finished[index] != 0 do return .Record
	state.row_calls += 1
	if state.fail_row != 0 && state.row_calls == state.fail_row do return .Out_Of_Memory
	if _, append_error := append(&state.rows[index], row); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) projection_consumer_test_finish :: proc(kind: Projection_Kind, row_count: u64, user_data: rawptr) -> Projection_Row_Consumer_Error {
	state := cast(^Projection_Consumer_Test_State)user_data
	index := projection_consumer_test_index(kind)
	if state == nil || index < 0 || state.begun[index] != 1 || state.finished[index] != 0 || row_count != u64(len(state.rows[index])) do return .Record
	if state.fail_finish do return .Out_Of_Memory
	state.finished[index] += 1
	return .None
}

@(private) evidence_body :: proc(id, membership, from: u64, source, locator: string) -> [dynamic]byte {
	body := make([dynamic]byte, 24)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, membership)
	put_u64_le(body[:], 16, from)
	write_string_field(&body, source)
	write_string_field(&body, locator)
	return body
}

@(private) digest_string :: proc(value: string) -> [32]byte {
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, value, result[:])
	return result
}

@(private) digest_hex :: proc(value: [32]byte) -> string {
	builder := strings.builder_make()
	defer strings.builder_destroy(&builder)
	hex := "0123456789abcdef"
	for part in value {
		strings.write_byte(&builder, hex[part >> 4])
		strings.write_byte(&builder, hex[part & 0xf])
	}
	result, clone_error := strings.clone(strings.to_string(builder))
	return clone_error == nil ? result : ""
}

@(private) operational_anchor_body :: proc(generation: u64) -> [8]byte {
	body: [8]byte
	put_u64_le(body[:], 0, generation)
	return body
}

@(private) operational_document_body :: proc(id: u64, digest: [32]byte, byte_count, from: u64) -> [56]byte {
	body: [56]byte
	put_u64_le(body[:], 0, id)
	write_digest(body[:], 8, digest)
	put_u64_le(body[:], 40, byte_count)
	put_u64_le(body[:], 48, from)
	return body
}

@(private) operational_locator_body :: proc(id, document, from: u64, locator: string) -> [dynamic]byte {
	body := make([dynamic]byte, 24)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, document)
	put_u64_le(body[:], 16, from)
	write_string_field(&body, locator)
	return body
}

@(private) operational_chunk_body :: proc(id, document: u64, ordinal: u32, digest: [32]byte, start, end, from: u64) -> [80]byte {
	body: [80]byte
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, document)
	put_u32_le(body[:], 16, ordinal)
	write_digest(body[:], 24, digest)
	put_u64_le(body[:], 56, start)
	put_u64_le(body[:], 64, end)
	put_u64_le(body[:], 72, from)
	return body
}

@(private) operational_attempt_body :: proc(id, chunk, candidate_graph, from: u64, config_digest: [32]byte, profile: string) -> [dynamic]byte {
	body := make([dynamic]byte, 64)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, chunk)
	put_u64_le(body[:], 16, candidate_graph)
	put_u64_le(body[:], 24, from)
	write_digest(body[:], 32, config_digest)
	write_string_field(&body, profile)
	return body
}

@(private) operational_evidence_link_body :: proc(id, evidence, membership, document, locator, chunk, attempt, from: u64) -> [64]byte {
	body: [64]byte
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, evidence)
	put_u64_le(body[:], 16, membership)
	put_u64_le(body[:], 24, document)
	put_u64_le(body[:], 32, locator)
	put_u64_le(body[:], 40, chunk)
	put_u64_le(body[:], 48, attempt)
	put_u64_le(body[:], 56, from)
	return body
}

@(private) operational_review_body :: proc(id, candidate_graph, canonical_graph: u64, action: u8, from: u64, reviewed_at, key: string) -> [dynamic]byte {
	body := make([dynamic]byte, 40)
	put_u64_le(body[:], 0, id)
	put_u64_le(body[:], 8, candidate_graph)
	put_u64_le(body[:], 16, canonical_graph)
	body[24] = action
	put_u64_le(body[:], 32, from)
	write_string_field(&body, reviewed_at)
	write_string_field(&body, key)
	return body
}

@(private) operational_review_link_body :: proc(review, target: u64) -> [16]byte {
	body: [16]byte
	put_u64_le(body[:], 0, review)
	put_u64_le(body[:], 8, target)
	return body
}

@(private) operational_index_header_body :: proc(kind: Operational_Index_Kind, source_generation: u64, operational_digest: [32]byte) -> [48]byte {
	body: [48]byte
	put_u16_le(body[:], 0, u16(kind))
	put_u16_le(body[:], 2, 1)
	put_u64_le(body[:], 8, source_generation)
	write_digest(body[:], 16, operational_digest)
	return body
}

@(private) q6_document_index_body :: proc(document: u64, digest: [32]byte) -> [40]byte {
	body: [40]byte
	put_u64_le(body[:], 0, document)
	write_digest(body[:], 8, digest)
	return body
}

@(private) q6_chunk_index_body :: proc(document, chunk: u64, ordinal: u32) -> [24]byte {
	body: [24]byte
	put_u64_le(body[:], 0, document)
	put_u64_le(body[:], 8, chunk)
	put_u32_le(body[:], 16, ordinal)
	return body
}

@(private) q6_attempt_index_body :: proc(document, chunk, attempt: u64) -> [24]byte {
	body: [24]byte
	put_u64_le(body[:], 0, document)
	put_u64_le(body[:], 8, chunk)
	put_u64_le(body[:], 16, attempt)
	return body
}

@(private) q7_attempt_index_body :: proc(attempt, chunk: u64, config_digest: [32]byte, profile: string) -> [dynamic]byte {
	body := make([dynamic]byte, 48)
	put_u64_le(body[:], 0, attempt)
	put_u64_le(body[:], 8, chunk)
	write_digest(body[:], 16, config_digest)
	write_string_field(&body, profile)
	return body
}

@(private) q9_candidate_index_body :: proc(graph, subject, membership: u64) -> [24]byte {
	body: [24]byte
	put_u64_le(body[:], 0, graph)
	put_u64_le(body[:], 8, subject)
	put_u64_le(body[:], 16, membership)
	return body
}

@(private) q9_pair_index_body :: proc(left, right: u64) -> [16]byte {
	body: [16]byte
	put_u64_le(body[:], 0, left)
	put_u64_le(body[:], 8, right)
	return body
}

@(private) operational_index_descriptor :: proc(object: Object, kind: Operational_Index_Kind, source_generation: u64, operational_digest: [32]byte) -> Operational_Index_Descriptor {
	return {
		Extent = {
			ID = object.object_id,
			Kind = object.kind,
			Generation = object.generation,
			First_Sequence = object.first_sequence,
			Last_Sequence = object.last_sequence,
			Record_Count = object.record_count,
			Payload_Digest = object.payload_digest,
		},
		Kind = kind,
		Format_Version = 1,
		Source_Generation = source_generation,
		Operational_Digest = operational_digest,
	}
}

@(private) operational_index_ref_body :: proc(object: Object, kind: Operational_Index_Kind, source_generation: u64, operational_digest: [32]byte) -> [136]byte {
	body: [136]byte
	extent := extent_ref_body(object)
	copy(body[:88], extent[:])
	put_u16_le(body[:], 88, u16(kind))
	put_u16_le(body[:], 90, 1)
	put_u64_le(body[:], 96, source_generation)
	write_digest(body[:], 104, operational_digest)
	return body
}

@(private) destroy_record_bodies :: proc(records: []Record_Vector) {
	for record in records do delete(record.body)
}

@(private) refresh_object_integrity :: proc(data: []byte) {
	payload_bytes, payload_ok := read_u64_le(data, 64)
	if !payload_ok || payload_bytes > u64(max(int)) do return
	payload_end := OBJECT_HEADER_BYTES + int(payload_bytes)
	padded_end := OBJECT_HEADER_BYTES + ((int(payload_bytes) + 7) & ~int(7))
	if payload_end < OBJECT_HEADER_BYTES || padded_end < payload_end || padded_end + OBJECT_FOOTER_BYTES != len(data) do return
	digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, data[OBJECT_HEADER_BYTES:payload_end], digest[:])
	copy(data[80:112], digest[:])
	put_u32_le(data, 124, crc32c(data[:124]))
	footer := data[padded_end:]
	copy(footer[16:48], digest[:])
	put_u32_le(footer, 52, crc32c(footer[:52]))
}

@(test)
test_format_and_head_vectors_accept_and_reject_torn_bytes :: proc(t: ^testing.T) {
	crc_vector := "123456789"
	testing.expect_value(t, crc32c(transmute([]byte)crc_vector), u32(0xe3069283))
	format_bytes := make_format_vector()
	defer delete(format_bytes)
	header, format_error := parse_format(format_bytes[:])
	testing.expect_value(t, format_error, Error.None)
	testing.expect_value(t, header.major, u16(1))
	testing.expect_value(t, header.required_features, REQUIRED_V1_FEATURES)
	testing.expect_value(t, header.target_extent, u32(4 * 1024 * 1024))
	testing.expect(t, !header.operational_ledger)

	operational_format := make_format_vector()
	defer delete(operational_format)
	put_u64_le(operational_format[:], 16, REQUIRED_V1_FEATURES | FEATURE_OPERATIONAL_LEDGER)
	put_u32_le(operational_format[:], 4_092, crc32c(operational_format[:4_092]))
	operational_header, operational_format_error := parse_format(operational_format[:])
	testing.expect_value(t, operational_format_error, Error.None)
	testing.expect(t, operational_header.operational_ledger)

	head_bytes := make_head_vector()
	defer delete(head_bytes)
	head, head_error := parse_head(head_bytes[:])
	testing.expect_value(t, head_error, Error.None)
	testing.expect_value(t, head.epoch, u64(3))
	testing.expect_value(t, head.generation, u64(2))
	testing.expect_value(t, head.operational_digest, [32]byte{})

	operational_head := make_head_vector()
	defer delete(operational_head)
	for index in 0..<32 do operational_head[156 + index] = byte(0xc0 + index)
	put_u32_le(operational_head[:], 4_092, crc32c(operational_head[:4_092]))
	parsed_operational_head, operational_head_error := parse_head(operational_head[:])
	testing.expect_value(t, operational_head_error, Error.None)
	testing.expect(t, !all_zero(parsed_operational_head.operational_digest[:]))

	head_bytes[91] = 1
	_, torn_head_error := parse_head(head_bytes[:])
	testing.expect_value(t, torn_head_error, Error.Checksum)
	zero := make([]byte, HEAD_BYTES)
	defer delete(zero)
	_, empty_error := parse_head(zero)
	testing.expect_value(t, empty_error, Error.Empty)
}

@(test)
test_binary_vectors_cover_manifest_and_semantic_extent_shapes :: proc(t: ^testing.T) {
	// These are byte-level vectors, not Store writes. They model the S3 cases
	// required before S4: generation zero, structural-only, memberships, and
	// close/reassert/evidence record framing.
	cases := []struct {
		name:     string,
		magic:    string,
		kind:     Object_Kind,
		records:  []byte,
		manifest: bool,
	}{
		{"generation-0-manifest", "ODINMAN1", .Manifest, []byte{0x40}, true},
		{"structural-triple-no-membership", "ODINEXT1", .Semantic_Delta, []byte{0x01, 0x02, 0x03}, false},
		{"default-and-named-memberships", "ODINEXT1", .Semantic_Delta, []byte{0x04, 0x04}, false},
		{"close-reassert-and-evidence", "ODINEXT1", .Semantic_Delta, []byte{0x05, 0x04, 0x06}, false},
		{"operational-checkpoint-framing", "ODINEXT1", .Operational_Checkpoint, []byte{0x20, 0x21, 0x22}, false},
	}
	for item in cases {
		data := make_object_vector(item.magic, item.kind, item.records)
		object, object_error := parse_object(data[:])
		testing.expect_value(t, object_error, Error.None)
		testing.expect_value(t, object.manifest, item.manifest)
		testing.expect_value(t, object.kind, item.kind)
		testing.expect_value(t, object.record_count, u32(len(item.records)))
		if item.manifest {
			_, manifest_error := parse_manifest(data[:])
			testing.expect_value(t, manifest_error, Error.None)
		} else {
			_, extent_error := parse_extent(data[:])
			testing.expect_value(t, extent_error, Error.None)
		}
		// The first byte after this exact payload is the immutable footer magic;
		// corruption there is rejected before a future engine trusts the extent.
		data[OBJECT_HEADER_BYTES + int(object.payload_bytes)] = 1
		_, corrupt_error := parse_object(data[:])
		testing.expect_value(t, corrupt_error, Error.Footer)
		delete(data)

		malformed := make_object_vector(item.magic, item.kind, item.records)
		malformed[OBJECT_HEADER_BYTES + 1] = 2 // record version
		refresh_object_integrity(malformed[:])
		_, record_error := parse_object(malformed[:])
		testing.expect_value(t, record_error, Error.Record)
		delete(malformed)
	}
}

@(test)
test_parallel_extent_integrity_preserves_manifest_error_order :: proc(t: ^testing.T) {
	first := make_object_vector("ODINEXT1", .Semantic_Checkpoint, []byte{0x01})
	defer delete(first)
	second := make_object_vector("ODINEXT1", .Semantic_Checkpoint, []byte{0x01})
	defer delete(second)
	first[0] = 'X' // parse error .Magic
	second[124] = second[124] ~ byte(1) // parse error .Checksum
	tasks := make([dynamic]Integrity_Verification_Task)
	defer delete(tasks)
	_, first_append_error := append(&tasks, Integrity_Verification_Task{input = {bytes = first[:]}})
	_, second_append_error := append(&tasks, Integrity_Verification_Task{input = {bytes = second[:]}})
	testing.expect(t, first_append_error == nil && second_append_error == nil)
	// Both tasks may execute concurrently, but the externally visible failure
	// must remain the first manifest-position failure.
	testing.expect_value(t, verify_descriptor_inputs_bounded(tasks[:], nil), Error.Magic)
	tasks[0], tasks[1] = tasks[1], tasks[0]
	testing.expect_value(t, verify_descriptor_inputs_bounded(tasks[:], nil), Error.Checksum)
}

@(test)
test_operational_feature_framing_requires_a_later_workflow_verifier :: proc(t: ^testing.T) {
	format_bytes := make_format_vector()
	defer delete(format_bytes)
	put_u64_le(format_bytes[:], 16, REQUIRED_V1_FEATURES | FEATURE_OPERATIONAL_LEDGER)
	put_u32_le(format_bytes[:], 4_092, crc32c(format_bytes[:4_092]))
	dataset_text, ledger_text, operational_text := "dataset", "ledger", "operational"
	dataset_digest := digest_bytes(transmute([]byte)dataset_text)
	ledger_digest := digest_bytes(transmute([]byte)ledger_text)
	operational_digest := digest_bytes(transmute([]byte)operational_text)
	semantic_root := root_body(0, {}, {}, {}, 0, dataset_digest, ledger_digest)
	operational_root := operational_root_body(0, operational_digest)
	operational_payload := make_records([]byte{0x20})
	defer delete(operational_payload)
	operational_extent_id := test_id(0xc0)
	operational_extent := make_object_payload_vector("ODINEXT1", .Operational_Checkpoint, 0, 1, 1, operational_extent_id, operational_payload[:], 1)
	defer delete(operational_extent)
	operational_object, operational_object_error := parse_extent(operational_extent[:])
	testing.expect_value(t, operational_object_error, Error.None)
	operational_ref := extent_ref_body(operational_object)
	records := []Record_Vector{record_copy(0x40, semantic_root[:]), record_copy(0x43, operational_root[:]), record_copy(0x44, operational_ref[:])}
	defer destroy_record_bodies(records)
	payload := make_payload_vector(records)
	defer delete(payload)
	manifest_id := test_id(0xd0)
	manifest := make_object_payload_vector("ODINMAN1", .Manifest, 0, 0, 0, manifest_id, payload[:], 3)
	defer delete(manifest)
	index, index_error := parse_manifest_index(manifest[:])
	testing.expect_value(t, index_error, Error.None)
	defer destroy_manifest_index(&index)
	testing.expect(t, index.Has_Operational)
	testing.expect_value(t, index.Operational.Generation, u64(0))
	testing.expect_value(t, index.Operational.Next_Attempt, u64(1))
	testing.expect_value(t, index.Operational.Operational_Digest, operational_digest)
	testing.expect_value(t, len(index.Operational_Extents), 1)
	testing.expect_value(t, index.Operational_Extents[0].Kind, Object_Kind.Operational_Checkpoint)

	head := make_head_for_manifest(manifest[:], manifest_id, 0, dataset_digest, ledger_digest)
	defer delete(head)
	write_digest(head[:], 156, operational_digest)
	put_u32_le(head[:], 4_092, crc32c(head[:4_092]))
	empty_head := make([]byte, HEAD_BYTES)
	defer delete(empty_head)
	// The framing parser accepts the declared S6 feature, but the old generic
	// semantic verifier must refuse certification until it replays the separate
	// operational closure and indexes.
	testing.expect_value(t, verify_container(format_bytes[:], head[:], empty_head[:], manifest[:], nil), Error.Feature)
}

@(test)
test_container_verifier_matches_head_manifest_and_extent_closure :: proc(t: ^testing.T) {
	format_bytes := make_format_vector()
	defer delete(format_bytes)
	dataset_text, ledger_text := "dataset", "ledger"
	dataset_digest, ledger_digest := digest_bytes(transmute([]byte)dataset_text), digest_bytes(transmute([]byte)ledger_text)

	// The Generation-0 vector has no semantic extents, but still exercises the
	// selected Head -> manifest -> root-digest closure.
	zero_root := root_body(0, {}, {}, {}, 0, dataset_digest, ledger_digest)
	zero_records := []Record_Vector{record_copy(0x40, zero_root[:])}
	defer destroy_record_bodies(zero_records)
	zero_payload := make_payload_vector(zero_records)
	defer delete(zero_payload)
	zero_id := test_id(0x40)
	zero_manifest := make_object_payload_vector("ODINMAN1", .Manifest, 0, 0, 0, zero_id, zero_payload[:], 1)
	defer delete(zero_manifest)
	zero_head := make_head_for_manifest(zero_manifest[:], zero_id, 0, dataset_digest, ledger_digest)
	defer delete(zero_head)
	empty_head := make([]byte, HEAD_BYTES)
	defer delete(empty_head)
	testing.expect_value(t, verify_container(format_bytes[:], zero_head[:], empty_head, zero_manifest[:], nil), Error.None)

	// A later Generation has a checkpoint plus one delta, proving that extent
	// descriptors are matched by immutable ID and complete frame metadata.
	checkpoint_payload := make_records([]byte{0x01, 0x02, 0x03})
	defer delete(checkpoint_payload)
	checkpoint_id := test_id(0x70)
	checkpoint := make_object_payload_vector("ODINEXT1", .Semantic_Checkpoint, 1, 1, 3, checkpoint_id, checkpoint_payload[:], 3)
	defer delete(checkpoint)
	checkpoint_object, checkpoint_error := parse_extent(checkpoint[:])
	testing.expect_value(t, checkpoint_error, Error.None)
	delta_payload := make_records([]byte{0x04, 0x06})
	defer delete(delta_payload)
	delta_id := test_id(0x90)
	delta := make_object_payload_vector("ODINEXT1", .Semantic_Delta, 2, 4, 5, delta_id, delta_payload[:], 2)
	defer delete(delta)
	delta_object, delta_error := parse_extent(delta[:])
	testing.expect_value(t, delta_error, Error.None)
	parent_id := test_id(0x50)
	parent_text := "parent"
	parent_digest := digest_bytes(transmute([]byte)parent_text)
	second_root := root_body(2, parent_id, parent_digest, checkpoint_id, 1, dataset_digest, ledger_digest)
	checkpoint_ref, delta_ref := extent_ref_body(checkpoint_object), extent_ref_body(delta_object)
	second_records := []Record_Vector{record_copy(0x40, second_root[:]), record_copy(0x41, checkpoint_ref[:]), record_copy(0x41, delta_ref[:])}
	defer destroy_record_bodies(second_records)
	second_payload := make_payload_vector(second_records)
	defer delete(second_payload)
	second_id := test_id(0xb0)
	second_manifest := make_object_payload_vector("ODINMAN1", .Manifest, 2, 0, 0, second_id, second_payload[:], 3)
	defer delete(second_manifest)
	second_head := make_head_for_manifest(second_manifest[:], second_id, 2, dataset_digest, ledger_digest)
	defer delete(second_head)
	extents := []Extent_Input{{bytes = checkpoint[:]}, {bytes = delta[:]}}
	testing.expect_value(t, verify_container(format_bytes[:], zero_head[:], second_head[:], second_manifest[:], extents), Error.None)

	// A checksum-valid Head that names a different manifest digest must fail;
	// recovery may not hide this by selecting the older Head.
	second_head[60] = 0
	put_u32_le(second_head[:], 4_092, crc32c(second_head[:4_092]))
	testing.expect_value(t, verify_container(format_bytes[:], zero_head[:], second_head[:], second_manifest[:], extents), Error.Digest)
}

@(test)
test_semantic_extent_verifier_accepts_lifetimes_and_rejects_invalid_rdf_shape :: proc(t: ^testing.T) {
	checkpoint_records := []Record_Vector{
		record_owned(0x01, scope_body(1, "import-a")),
		record_owned(0x02, term_body(1, 0, 0, "urn:semantic:subject", "", "")),
		record_owned(0x02, term_body(2, 0, 0, "urn:semantic:predicate", "", "")),
		record_owned(0x02, term_body(3, 2, 0, "value", "", rdf.XSD_STRING)),
		record_owned(0x03, triple_body(1, 1, 2, 3)),
		record_owned(0x04, membership_open_body(1, 0, 1, 1)),
		record_owned(0x06, evidence_body(1, 1, 1, "doc-a", "chunk-a")),
	}
	defer destroy_record_bodies(checkpoint_records)
	checkpoint_payload := make_payload_vector(checkpoint_records)
	defer delete(checkpoint_payload)
	checkpoint := make_object_payload_vector("ODINEXT1", .Semantic_Checkpoint, 1, 1, 7, test_id(0xc0), checkpoint_payload[:], u32(len(checkpoint_records)))
	defer delete(checkpoint)

	delta_records := []Record_Vector{
		record_owned(0x05, membership_close_body(1, 2)),
		record_owned(0x04, membership_open_body(2, 0, 1, 2)),
		record_owned(0x06, evidence_body(2, 2, 2, "doc-b", "chunk-b")),
	}
	defer destroy_record_bodies(delta_records)
	delta_payload := make_payload_vector(delta_records)
	defer delete(delta_payload)
	delta := make_object_payload_vector("ODINEXT1", .Semantic_Delta, 2, 8, 10, test_id(0xd0), delta_payload[:], u32(len(delta_records)))
	defer delete(delta)

	root := Manifest_Root{generation = 2, next_scope = 2, next_term = 4, next_triple = 2, next_membership = 3, next_evidence = 3}
	extents := []Extent_Input{{bytes = checkpoint[:]}, {bytes = delta[:]}}
	testing.expect_value(t, verify_semantic_extent_sequence(extents, 2, root), Error.None)

	// Put the same semantic vectors behind a complete format/Head/manifest
	// closure. The full verifier must reach the same atom-level conclusion.
	checkpoint_object, checkpoint_object_error := parse_extent(checkpoint[:])
	delta_object, delta_object_error := parse_extent(delta[:])
	testing.expect_value(t, checkpoint_object_error, Error.None)
	testing.expect_value(t, delta_object_error, Error.None)
	dataset_digest, ledger_digest, semantic_digest_error := semantic_raw_digests(extents, 2, root)
	testing.expect_value(t, semantic_digest_error, Error.None)
	parent_text := "semantic-parent"
	parent_digest := digest_bytes(transmute([]byte)parent_text)
	manifest_root := root_body(2, test_id(0xf0), parent_digest, checkpoint_object.object_id, 1, dataset_digest, ledger_digest)
	put_u64_le(manifest_root[:], 80, 2)
	put_u64_le(manifest_root[:], 88, 4)
	put_u64_le(manifest_root[:], 96, 2)
	put_u64_le(manifest_root[:], 104, 3)
	put_u64_le(manifest_root[:], 112, 3)
	checkpoint_ref, delta_ref := extent_ref_body(checkpoint_object), extent_ref_body(delta_object)
	manifest_records := []Record_Vector{record_copy(0x40, manifest_root[:]), record_copy(0x41, checkpoint_ref[:]), record_copy(0x41, delta_ref[:])}
	defer destroy_record_bodies(manifest_records)
	manifest_payload := make_payload_vector(manifest_records)
	defer delete(manifest_payload)
	manifest_id := test_id(0xf1)
	manifest := make_object_payload_vector("ODINMAN1", .Manifest, 2, 0, 0, manifest_id, manifest_payload[:], 3)
	defer delete(manifest)
	head := make_head_for_manifest(manifest[:], manifest_id, 2, dataset_digest, ledger_digest)
	defer delete(head)
	empty_head := make([]byte, HEAD_BYTES)
	defer delete(empty_head)
	format_bytes := make_format_vector()
	defer delete(format_bytes)
	testing.expect_value(t, verify_container(format_bytes[:], head[:], empty_head, manifest[:], extents), Error.None)
	manifest_object, manifest_object_error := parse_manifest(manifest[:])
	testing.expect_value(t, manifest_object_error, Error.None)
	_, manifest_records_error := verify_manifest_records(manifest[:], manifest_object, extents)
	testing.expect_value(t, manifest_records_error, Error.None)
	manifest_index, manifest_index_error := parse_manifest_index(manifest[:])
	testing.expect_value(t, manifest_index_error, Error.None)
	defer destroy_manifest_index(&manifest_index)
	testing.expect_value(t, manifest_index.Info.Generation, u64(2))
	testing.expect_value(t, manifest_index.Info.Base_ID, checkpoint_object.object_id)
	testing.expect_value(t, manifest_index.Info.Next_Evidence, u64(3))
	testing.expect_value(t, len(manifest_index.Extents), 2)
	testing.expect_value(t, manifest_index.Extents[0].ID, checkpoint_object.object_id)
	testing.expect_value(t, manifest_index.Extents[1].ID, delta_object.object_id)
	testing.expect_value(t, verify_semantic_container(format_bytes[:], head[:], empty_head, manifest[:], extents), Error.None)

	invalid_records := []Record_Vector{
		record_owned(0x02, term_body(1, 2, 0, "not-an-iri", "", rdf.XSD_STRING)),
		record_owned(0x02, term_body(2, 2, 0, "also-not-an-iri", "", rdf.XSD_STRING)),
		record_owned(0x02, term_body(3, 2, 0, "object", "", rdf.XSD_STRING)),
		record_owned(0x03, triple_body(1, 1, 2, 3)),
	}
	defer destroy_record_bodies(invalid_records)
	invalid_payload := make_payload_vector(invalid_records)
	defer delete(invalid_payload)
	invalid_extent := make_object_payload_vector("ODINEXT1", .Semantic_Checkpoint, 1, 1, 4, test_id(0xe0), invalid_payload[:], u32(len(invalid_records)))
	defer delete(invalid_extent)
	invalid_root := Manifest_Root{generation = 1, next_scope = 1, next_term = 4, next_triple = 2, next_membership = 1, next_evidence = 1}
	testing.expect_value(t, verify_semantic_extent_sequence([]Extent_Input{{bytes = invalid_extent[:]}}, 1, invalid_root), Error.Record)
}

@(test)
test_projection_closure_verifier_rejects_semantically_wrong_but_well_formed_rows :: proc(t: ^testing.T) {
	// One default-graph live Membership is enough to make every ordering
	// concrete. The negative vector changes only the projection subject and
	// recomputes all physical integrity fields, so rejection must come from the
	// independent semantic-closure comparison rather than a checksum failure.
	semantic_records := []Record_Vector{
		record_owned(0x02, term_body(1, 0, 0, "urn:projection:subject", "", "")),
		record_owned(0x02, term_body(2, 0, 0, "urn:projection:predicate", "", "")),
		record_owned(0x02, term_body(3, 2, 0, "value", "", rdf.XSD_STRING)),
		record_owned(0x03, triple_body(1, 1, 2, 3)),
		record_owned(0x04, membership_open_body(1, 0, 1, 1)),
	}
	defer destroy_record_bodies(semantic_records)
	semantic_payload := make_payload_vector(semantic_records)
	defer delete(semantic_payload)
	semantic := make_object_payload_vector("ODINEXT1", .Semantic_Checkpoint, 1, 1, 5, test_id(0xc8), semantic_payload[:], 5)
	defer delete(semantic)
	semantic_object, semantic_object_error := parse_extent(semantic[:])
	testing.expect_value(t, semantic_object_error, Error.None)
	semantic_inputs := []Extent_Input{{bytes = semantic[:]}}
	root := Manifest_Root{generation = 1, next_scope = 1, next_term = 4, next_triple = 2, next_membership = 2, next_evidence = 1}
	dataset_digest, ledger_digest, digest_error := semantic_raw_digests(semantic_inputs, 1, root)
	testing.expect_value(t, digest_error, Error.None)
	parent_text := "projection-parent"
	parent_digest := digest_bytes(transmute([]byte)parent_text)
	root_body_bytes := root_body(1, test_id(0xe8), parent_digest, semantic_object.object_id, 1, dataset_digest, ledger_digest)
	put_u64_le(root_body_bytes[:], 80, 1)
	put_u64_le(root_body_bytes[:], 88, 4)
	put_u64_le(root_body_bytes[:], 96, 2)
	put_u64_le(root_body_bytes[:], 104, 2)
	put_u64_le(root_body_bytes[:], 112, 1)

	row := projection_row_body(1, 0, 1, 2, 3)
	gspo := make_projection_vector(.GSPO, test_id(0xd8), 1, dataset_digest, row)
	defer delete(gspo)
	gosp := make_projection_vector(.GOSP, test_id(0xd9), 1, dataset_digest, row)
	defer delete(gosp)
	gpos := make_projection_vector(.GPOS, test_id(0xda), 1, dataset_digest, row)
	defer delete(gpos)
	posg := make_projection_vector(.POSG, test_id(0xdb), 1, dataset_digest, row)
	defer delete(posg)
	gspo_object, _ := parse_extent(gspo[:])
	gosp_object, _ := parse_extent(gosp[:])
	gpos_object, _ := parse_extent(gpos[:])
	posg_object, _ := parse_extent(posg[:])
	semantic_ref := extent_ref_body(semantic_object)
	gspo_ref := projection_ref_body(gspo_object, .GSPO, 1, dataset_digest)
	gosp_ref := projection_ref_body(gosp_object, .GOSP, 1, dataset_digest)
	gpos_ref := projection_ref_body(gpos_object, .GPOS, 1, dataset_digest)
	posg_ref := projection_ref_body(posg_object, .POSG, 1, dataset_digest)
	manifest_records := []Record_Vector{
		record_copy(0x40, root_body_bytes[:]),
		record_copy(0x41, semantic_ref[:]),
		record_copy(0x42, gspo_ref[:]), record_copy(0x42, gosp_ref[:]),
		record_copy(0x42, gpos_ref[:]), record_copy(0x42, posg_ref[:]),
	}
	defer destroy_record_bodies(manifest_records)
	manifest_payload := make_payload_vector(manifest_records)
	defer delete(manifest_payload)
	manifest_id := test_id(0xf8)
	manifest := make_object_payload_vector("ODINMAN1", .Manifest, 1, 0, 0, manifest_id, manifest_payload[:], 6)
	defer delete(manifest)
	head := make_head_for_manifest(manifest[:], manifest_id, 1, dataset_digest, ledger_digest)
	defer delete(head)
	empty_head := make([]byte, HEAD_BYTES)
	defer delete(empty_head)
	format_bytes := make_format_vector()
	defer delete(format_bytes)
	projection_inputs := []Extent_Input{{bytes = gspo[:]}, {bytes = gosp[:]}, {bytes = gpos[:]}, {bytes = posg[:]}}
	testing.expect_value(t, verify_projection_container(format_bytes[:], head[:], empty_head, manifest[:], semantic_inputs, projection_inputs), Error.None)

	bad_row := projection_row_body(1, 0, 2, 2, 3) // physical framing is sound; semantic triple is not.
	bad_gspo := make_projection_vector(.GSPO, test_id(0xdc), 1, dataset_digest, bad_row)
	defer delete(bad_gspo)
	bad_gspo_object, _ := parse_extent(bad_gspo[:])
	bad_gspo_ref := projection_ref_body(bad_gspo_object, .GSPO, 1, dataset_digest)
	bad_manifest_records := []Record_Vector{
		record_copy(0x40, root_body_bytes[:]),
		record_copy(0x41, semantic_ref[:]),
		record_copy(0x42, bad_gspo_ref[:]), record_copy(0x42, gosp_ref[:]),
		record_copy(0x42, gpos_ref[:]), record_copy(0x42, posg_ref[:]),
	}
	defer destroy_record_bodies(bad_manifest_records)
	bad_manifest_payload := make_payload_vector(bad_manifest_records)
	defer delete(bad_manifest_payload)
	bad_manifest_id := test_id(0xf9)
	bad_manifest := make_object_payload_vector("ODINMAN1", .Manifest, 1, 0, 0, bad_manifest_id, bad_manifest_payload[:], 6)
	defer delete(bad_manifest)
	bad_head := make_head_for_manifest(bad_manifest[:], bad_manifest_id, 1, dataset_digest, ledger_digest)
	defer delete(bad_head)
	bad_inputs := []Extent_Input{{bytes = bad_gspo[:]}, {bytes = gosp[:]}, {bytes = gpos[:]}, {bytes = posg[:]}}
	testing.expect_value(t, verify_projection_container(format_bytes[:], bad_head[:], empty_head, bad_manifest[:], semantic_inputs, bad_inputs), Error.Record)
}

@(test)
test_semantic_digests_match_s2_reference_oracle :: proc(t: ^testing.T) {
	// This is the same semantic history encoded by the complete binary vector
	// above: assert at generation 1; then close and reassert at generation 2.
	// The two implementations retain different local IDs and data structures,
	// so matching both digest values is a meaningful observable-equivalence
	// boundary for the persistent kernel in S4.
	store: reference.Store
	testing.expect_value(t, reference.init(&store), reference.Error.None)
	defer reference.destroy(&store)
	triple := rdf.Triple{
		subject = rdf.iri("urn:semantic:subject"),
		predicate = rdf.iri("urn:semantic:predicate"),
		object = rdf.literal("value"),
	}
	first, first_error := reference.begin(&store)
	testing.expect_value(t, first_error, reference.Error.None)
	_, first_assert_error := reference.assert(&first, false, {}, triple, []reference.Evidence_Input{{source_revision = "doc-a", chunk = "chunk-a"}})
	testing.expect_value(t, first_assert_error, reference.Error.None)
	_, first_commit_error := reference.commit(&first)
	testing.expect_value(t, first_commit_error, reference.Error.None)
	second, second_error := reference.begin(&store)
	testing.expect_value(t, second_error, reference.Error.None)
	testing.expect_value(t, reference.retract(&second, false, {}, triple), reference.Error.None)
	_, second_assert_error := reference.assert(&second, false, {}, triple, []reference.Evidence_Input{{source_revision = "doc-b", chunk = "chunk-b"}})
	testing.expect_value(t, second_assert_error, reference.Error.None)
	_, second_commit_error := reference.commit(&second)
	testing.expect_value(t, second_commit_error, reference.Error.None)

	snapshot, snapshot_error := reference.snapshot(&store)
	testing.expect_value(t, snapshot_error, reference.Error.None)
	defer reference.destroy_snapshot(&snapshot)
	dataset_text := strings.builder_make()
	ledger_text := strings.builder_make()
	defer strings.builder_destroy(&dataset_text)
	defer strings.builder_destroy(&ledger_text)
	dataset_error, canon_error := reference.asserted_dataset_digest(&snapshot, &dataset_text)
	testing.expect_value(t, dataset_error, reference.State_Digest_Error.None)
	testing.expect(t, canon_error == .None)
	testing.expect_value(t, reference.ledger_state_digest(&snapshot, &ledger_text), reference.State_Digest_Error.None)
	reference_dataset, reference_dataset_ok := decode_hex_digest(strings.to_string(dataset_text))
	reference_ledger, reference_ledger_ok := decode_hex_digest(strings.to_string(ledger_text))
	testing.expect(t, reference_dataset_ok)
	testing.expect(t, reference_ledger_ok)

	checkpoint_records := []Record_Vector{
		record_owned(0x01, scope_body(1, "import-a")),
		record_owned(0x02, term_body(1, 0, 0, "urn:semantic:subject", "", "")),
		record_owned(0x02, term_body(2, 0, 0, "urn:semantic:predicate", "", "")),
		record_owned(0x02, term_body(3, 2, 0, "value", "", rdf.XSD_STRING)),
		record_owned(0x03, triple_body(1, 1, 2, 3)),
		record_owned(0x04, membership_open_body(1, 0, 1, 1)),
		record_owned(0x06, evidence_body(1, 1, 1, "doc-a", "chunk-a")),
	}
	defer destroy_record_bodies(checkpoint_records)
	checkpoint_payload := make_payload_vector(checkpoint_records)
	defer delete(checkpoint_payload)
	checkpoint := make_object_payload_vector("ODINEXT1", .Semantic_Checkpoint, 1, 1, 7, test_id(0xa0), checkpoint_payload[:], u32(len(checkpoint_records)))
	defer delete(checkpoint)
	delta_records := []Record_Vector{
		record_owned(0x05, membership_close_body(1, 2)),
		record_owned(0x04, membership_open_body(2, 0, 1, 2)),
		record_owned(0x06, evidence_body(2, 2, 2, "doc-b", "chunk-b")),
	}
	defer destroy_record_bodies(delta_records)
	delta_payload := make_payload_vector(delta_records)
	defer delete(delta_payload)
	delta := make_object_payload_vector("ODINEXT1", .Semantic_Delta, 2, 8, 10, test_id(0xb0), delta_payload[:], u32(len(delta_records)))
	defer delete(delta)
	root := Manifest_Root{generation = 2, next_scope = 2, next_term = 4, next_triple = 2, next_membership = 3, next_evidence = 3}
	dataset_digest, ledger_digest, format_error := semantic_raw_digests([]Extent_Input{{bytes = checkpoint[:]}, {bytes = delta[:]}}, 2, root)
	testing.expect_value(t, format_error, Error.None)
	testing.expect_value(t, dataset_digest, reference_dataset)
	testing.expect_value(t, ledger_digest, reference_ledger)
}

@(test)
test_operational_digest_replays_the_s6_reference_oracle :: proc(t: ^testing.T) {
	// This is intentionally a real two-generation workflow, rather than an
	// arbitrary byte fixture. The reference oracle admits source identity,
	// grounds candidate RDF, and records a later explicit review. The format
	// verifier must compute the same digest despite using an unrelated binary
	// representation and different local IDs as implementation details.
	document_bytes := "A source revision with one grounded concept."
	document_digest := digest_string(document_bytes)
	chunk_digest := digest_string("operational-chunk-0")
	config_digest := digest_string("operational-config-v1")
	candidate := rdf.iri("urn:operational:candidate")
	canonical := rdf.iri("urn:operational:canonical")
	triple := rdf.Triple{
		subject = rdf.iri("urn:operational:concept"),
		predicate = rdf.iri("urn:operational:predicate"),
		object = rdf.literal("grounded concept"),
	}
	document_digest_hex := digest_hex(document_digest)
	defer delete(document_digest_hex)
	revision_builder := strings.builder_make()
	defer strings.builder_destroy(&revision_builder)
	strings.write_string(&revision_builder, "sha256:")
	strings.write_string(&revision_builder, document_digest_hex)
	revision, revision_clone_error := strings.clone(strings.to_string(revision_builder))
	testing.expect(t, revision_clone_error == nil)
	defer delete(revision)

	store: reference.Store
	testing.expect_value(t, reference.init(&store), reference.Error.None)
	defer reference.destroy(&store)
	tx, begin_error := reference.begin(&store)
	testing.expect_value(t, begin_error, reference.Error.None)
	document, locator, document_created, document_error := reference.admit_document_version(&tx, {
		digest = document_digest,
		byte_count = u64(len(document_bytes)),
		source_locator = "memory://operational-source.txt",
		chunks = []reference.Chunk_Input{{ordinal = 0, digest = chunk_digest, start = 0, end = u64(len(document_bytes))}},
	})
	testing.expect_value(t, document_error, reference.Error.None)
	testing.expect(t, document_created)
	// This isolated reference Store has exactly one admitted chunk. The format
	// vector below deliberately uses unrelated physical object IDs; this local
	// record ID merely feeds the oracle's public mutation API.
	chunk := reference.Chunk_ID(1)
	attempt, attempt_created, attempt_error := reference.admit_extraction_attempt(&tx, {
		chunk = chunk,
		profile_version = "operational-profile-v1",
		extractor_config_digest = config_digest,
		candidate_graph = candidate,
	})
	testing.expect_value(t, attempt_error, reference.Error.None)
	testing.expect(t, attempt_created)
	candidate_membership, assert_error := reference.assert(&tx, true, candidate, triple)
	testing.expect_value(t, assert_error, reference.Error.None)
	link, link_created, link_error := reference.attach_evidence_link(&tx, {
		membership = candidate_membership,
		document = document,
		locator = locator,
		chunk = chunk,
		attempt = attempt,
	})
	testing.expect_value(t, link_error, reference.Error.None)
	testing.expect(t, link_created)
	first_generation, first_commit_error := reference.commit(&tx)
	testing.expect_value(t, first_commit_error, reference.Error.None)
	testing.expect_value(t, first_generation, reference.Generation(1))

	review_tx, review_begin_error := reference.begin(&store)
	testing.expect_value(t, review_begin_error, reference.Error.None)
	review, review_created, review_error := reference.apply_review(&review_tx, {
		key = "operational-review-1",
		candidate_graph = candidate,
		canonical_graph = canonical,
		action = .Approve,
		reviewed_at = "2026-07-27T00:00:00Z",
		candidate_memberships = []reference.Membership_ID{candidate_membership},
		evidence_links = []reference.Evidence_Link_ID{link},
		canonical_facts = []rdf.Triple{triple},
	})
	testing.expect_value(t, review_error, reference.Error.None)
	testing.expect(t, review_created)
	second_generation, second_commit_error := reference.commit(&review_tx)
	testing.expect_value(t, second_commit_error, reference.Error.None)
	testing.expect_value(t, second_generation, reference.Generation(2))
	reference_snapshot, snapshot_error := reference.snapshot(&store)
	testing.expect_value(t, snapshot_error, reference.Error.None)
	defer reference.destroy_snapshot(&reference_snapshot)
	reference_hex := strings.builder_make()
	defer strings.builder_destroy(&reference_hex)
	testing.expect_value(t, reference.operational_state_digest(&reference_snapshot, &reference_hex), reference.State_Digest_Error.None)
	reference_digest, reference_digest_ok := decode_hex_digest(strings.to_string(reference_hex))
	testing.expect(t, reference_digest_ok)

	semantic_records := []Record_Vector{
		record_owned(0x02, term_body(1, 0, 0, candidate.value, "", "")),
		record_owned(0x02, term_body(2, 0, 0, triple.subject.value, "", "")),
		record_owned(0x02, term_body(3, 0, 0, triple.predicate.value, "", "")),
		record_owned(0x02, term_body(4, 2, 0, triple.object.value, "", rdf.XSD_STRING)),
		record_owned(0x02, term_body(5, 0, 0, canonical.value, "", "")),
		record_owned(0x03, triple_body(1, 2, 3, 4)),
		record_owned(0x04, membership_open_body(1, 1, 1, 1)),
		record_owned(0x04, membership_open_body(2, 5, 1, 2)),
		record_owned(0x06, evidence_body(1, 1, 1, revision, "0")),
	}
	defer destroy_record_bodies(semantic_records)
	semantic_payload := make_payload_vector(semantic_records)
	defer delete(semantic_payload)
	semantic_extent := make_object_payload_vector("ODINEXT1", .Semantic_Checkpoint, 2, 1, 9, test_id(0xa1), semantic_payload[:], u32(len(semantic_records)))
	defer delete(semantic_extent)
	semantic_inputs := []Extent_Input{{bytes = semantic_extent[:]}}

	anchor := operational_anchor_body(2)
	document_body_bytes := operational_document_body(1, document_digest, u64(len(document_bytes)), 1)
	locator_body_bytes := operational_locator_body(1, 1, 1, "memory://operational-source.txt")
	defer delete(locator_body_bytes)
	chunk_body_bytes := operational_chunk_body(1, 1, 0, chunk_digest, 0, u64(len(document_bytes)), 1)
	attempt_body_bytes := operational_attempt_body(1, 1, 1, 1, config_digest, "operational-profile-v1")
	defer delete(attempt_body_bytes)
	link_body_bytes := operational_evidence_link_body(1, 1, 1, 1, 1, 1, 1, 1)
	review_body_bytes := operational_review_body(1, 1, 5, 0, 2, "2026-07-27T00:00:00Z", "operational-review-1")
	defer delete(review_body_bytes)
	review_member_body := operational_review_link_body(1, 1)
	review_evidence_body := operational_review_link_body(1, 1)
	review_canonical_body := operational_review_link_body(1, 2)
	operational_records := []Record_Vector{
		record_copy(0x29, anchor[:]),
		record_copy(0x20, document_body_bytes[:]),
		record_copy(0x21, locator_body_bytes[:]),
		record_copy(0x22, chunk_body_bytes[:]),
		record_copy(0x23, attempt_body_bytes[:]),
		record_copy(0x24, link_body_bytes[:]),
		record_copy(0x25, review_body_bytes[:]),
		record_copy(0x26, review_member_body[:]),
		record_copy(0x27, review_evidence_body[:]),
		record_copy(0x28, review_canonical_body[:]),
	}
	defer destroy_record_bodies(operational_records)
	operational_payload := make_payload_vector(operational_records)
	defer delete(operational_payload)
	operational_extent := make_object_payload_vector("ODINEXT1", .Operational_Checkpoint, 2, 1, 10, test_id(0xa2), operational_payload[:], u32(len(operational_records)))
	defer delete(operational_extent)
	operational_inputs := []Extent_Input{{bytes = operational_extent[:]}}
	semantic_highs := Semantic_High_Waters{Next_Scope = 1, Next_Term = 6, Next_Triple = 2, Next_Membership = 3, Next_Evidence = 2}
	operational_highs := Operational_High_Waters{Next_Document = 2, Next_Locator = 2, Next_Chunk = 2, Next_Attempt = 2, Next_Evidence_Link = 2, Next_Review = 2}
	format_digest, format_error := operational_digests_from_extents(semantic_inputs, operational_inputs, 2, semantic_highs, operational_highs)
	testing.expect_value(t, format_error, Error.None)
	testing.expect_value(t, format_digest, reference_digest)
	semantic_root := Manifest_Root{generation = 2, next_scope = 1, next_term = 6, next_triple = 2, next_membership = 3, next_evidence = 2}
	semantic_state: Semantic_State
	testing.expect_value(t, load_semantic_state(&semantic_state, semantic_inputs, 2, semantic_root), Error.None)
	defer destroy_semantic_state(&semantic_state)
	operational_state: Operational_State
	testing.expect_value(t, load_operational_state(&operational_state, &semantic_state, operational_inputs, 2, operational_highs), Error.None)
	defer destroy_operational_state(&operational_state)
	// Keep the former complete-line implementation as a test oracle while the
	// production digest sorts typed references. Both must preserve the exact
	// reference byte stream for a fully linked operational state.
	line_digest, line_digest_error := operational_raw_digest_reference(&operational_state, &semantic_state, 2)
	testing.expect_value(t, line_digest_error, Error.None)
	typed_digest, typed_digest_error := operational_raw_digest(&operational_state, &semantic_state, 2)
	testing.expect_value(t, typed_digest_error, Error.None)
	testing.expect_value(t, line_digest, reference_digest)
	testing.expect_value(t, typed_digest, line_digest)

	q6_header := operational_index_header_body(.Q6_Document, 2, format_digest)
	q6_document := q6_document_index_body(1, document_digest)
	q6_chunk := q6_chunk_index_body(1, 1, 0)
	q6_attempt := q6_attempt_index_body(1, 1, 1)
	q6_records := []Record_Vector{record_copy(0x80, q6_header[:]), record_copy(0x81, q6_document[:]), record_copy(0x82, q6_chunk[:]), record_copy(0x83, q6_attempt[:])}
	defer destroy_record_bodies(q6_records)
	q6_payload := make_payload_vector(q6_records)
	defer delete(q6_payload)
	q6_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 2, 1, 4, test_id(0xa4), q6_payload[:], 4)
	defer delete(q6_extent)
	q6_object, q6_object_error := parse_extent(q6_extent[:])
	testing.expect_value(t, q6_object_error, Error.None)
	q6_descriptor := operational_index_descriptor(q6_object, .Q6_Document, 2, format_digest)
	testing.expect_value(t, verify_operational_index_extent(&semantic_state, &operational_state, q6_descriptor, {bytes = q6_extent[:]}), Error.None)

	q7_header := operational_index_header_body(.Q7_Attempt, 2, format_digest)
	q7_attempt := q7_attempt_index_body(1, 1, config_digest, "operational-profile-v1")
	defer delete(q7_attempt)
	q7_records := []Record_Vector{record_copy(0x80, q7_header[:]), record_copy(0x84, q7_attempt[:])}
	defer destroy_record_bodies(q7_records)
	q7_payload := make_payload_vector(q7_records)
	defer delete(q7_payload)
	q7_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 2, 1, 2, test_id(0xa5), q7_payload[:], 2)
	defer delete(q7_extent)
	q7_object, q7_object_error := parse_extent(q7_extent[:])
	testing.expect_value(t, q7_object_error, Error.None)
	q7_descriptor := operational_index_descriptor(q7_object, .Q7_Attempt, 2, format_digest)
	testing.expect_value(t, verify_operational_index_extent(&semantic_state, &operational_state, q7_descriptor, {bytes = q7_extent[:]}), Error.None)

	// Q9 contains only IDs reconstructed from both authority planes: active
	// graph/subject Memberships, Evidence Links, and append-only review links.
	// This vector is physically unrelated to Q6/Q7 and is checked directly so
	// an accidental writer-only implementation cannot make it authoritative.
	q9_header := operational_index_header_body(.Q9_Candidate_Provenance, 2, format_digest)
	q9_candidate_one := q9_candidate_index_body(1, 2, 1)
	q9_candidate_two := q9_candidate_index_body(5, 2, 2)
	q9_link := q9_pair_index_body(1, 1)
	q9_review_member := q9_pair_index_body(1, 1)
	q9_review_evidence := q9_pair_index_body(1, 1)
	q9_records := []Record_Vector{
		record_copy(0x80, q9_header[:]), record_copy(0x85, q9_candidate_one[:]), record_copy(0x85, q9_candidate_two[:]),
		record_copy(0x86, q9_link[:]), record_copy(0x87, q9_review_member[:]), record_copy(0x88, q9_review_evidence[:]),
	}
	defer destroy_record_bodies(q9_records)
	q9_payload := make_payload_vector(q9_records)
	defer delete(q9_payload)
	q9_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 2, 1, 6, test_id(0xb3), q9_payload[:], 6)
	defer delete(q9_extent)
	q9_object, q9_object_error := parse_extent(q9_extent[:])
	testing.expect_value(t, q9_object_error, Error.None)
	q9_descriptor := operational_index_descriptor(q9_object, .Q9_Candidate_Provenance, 2, format_digest)
	testing.expect_value(t, verify_operational_index_extent(&semantic_state, &operational_state, q9_descriptor, {bytes = q9_extent[:]}), Error.None)

	// Recompute all physical fields around an invented candidate subject. The
	// verifier must reject it from authority reconstruction, not from framing.
	bad_q9_candidate := q9_candidate_index_body(1, 3, 1)
	bad_q9_records := []Record_Vector{
		record_copy(0x80, q9_header[:]), record_copy(0x85, bad_q9_candidate[:]), record_copy(0x85, q9_candidate_two[:]),
		record_copy(0x86, q9_link[:]), record_copy(0x87, q9_review_member[:]), record_copy(0x88, q9_review_evidence[:]),
	}
	defer destroy_record_bodies(bad_q9_records)
	bad_q9_payload := make_payload_vector(bad_q9_records)
	defer delete(bad_q9_payload)
	bad_q9_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 2, 1, 6, test_id(0xb4), bad_q9_payload[:], 6)
	defer delete(bad_q9_extent)
	bad_q9_object, bad_q9_object_error := parse_extent(bad_q9_extent[:])
	testing.expect_value(t, bad_q9_object_error, Error.None)
	bad_q9_descriptor := operational_index_descriptor(bad_q9_object, .Q9_Candidate_Provenance, 2, format_digest)
	testing.expect_value(t, verify_operational_index_extent(&semantic_state, &operational_state, bad_q9_descriptor, {bytes = bad_q9_extent[:]}), Error.Record)

	// The Q7 file remains physically valid after a profile byte change. The
	// verifier rejects it because the exact retry-key mapping is no longer the
	// unique mapping reconstructed from the authoritative attempt record.
	bad_q7_attempt := q7_attempt_index_body(1, 1, config_digest, "wrong-profile")
	defer delete(bad_q7_attempt)
	bad_q7_records := []Record_Vector{record_copy(0x80, q7_header[:]), record_copy(0x84, bad_q7_attempt[:])}
	defer destroy_record_bodies(bad_q7_records)
	bad_q7_payload := make_payload_vector(bad_q7_records)
	defer delete(bad_q7_payload)
	bad_q7_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 2, 1, 2, test_id(0xa6), bad_q7_payload[:], 2)
	defer delete(bad_q7_extent)
	bad_q7_object, bad_q7_object_error := parse_extent(bad_q7_extent[:])
	testing.expect_value(t, bad_q7_object_error, Error.None)
	bad_q7_descriptor := operational_index_descriptor(bad_q7_object, .Q7_Attempt, 2, format_digest)
	testing.expect_value(t, verify_operational_index_extent(&semantic_state, &operational_state, bad_q7_descriptor, {bytes = bad_q7_extent[:]}), Error.Record)

	// An index cannot invent an attempt ID that is absent from its authority.
	bad_q6_attempt := q6_attempt_index_body(1, 1, 2)
	bad_q6_records := []Record_Vector{record_copy(0x80, q6_header[:]), record_copy(0x81, q6_document[:]), record_copy(0x82, q6_chunk[:]), record_copy(0x83, bad_q6_attempt[:])}
	defer destroy_record_bodies(bad_q6_records)
	bad_q6_payload := make_payload_vector(bad_q6_records)
	defer delete(bad_q6_payload)
	bad_q6_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 2, 1, 4, test_id(0xae), bad_q6_payload[:], 4)
	defer delete(bad_q6_extent)
	bad_q6_object, bad_q6_object_error := parse_extent(bad_q6_extent[:])
	testing.expect_value(t, bad_q6_object_error, Error.None)
	bad_q6_descriptor := operational_index_descriptor(bad_q6_object, .Q6_Document, 2, format_digest)
	testing.expect_value(t, verify_operational_index_extent(&semantic_state, &operational_state, bad_q6_descriptor, {bytes = bad_q6_extent[:]}), Error.Record)

	// Put all three authority/derived planes behind one feature-bearing Head and
	// manifest. This is the verifier boundary a future native loader must cross
	// before it exposes a Snapshot or derives RAM lookup maps.
	dataset_digest, ledger_digest, semantic_digest_error := semantic_raw_digests(semantic_inputs, 2, semantic_root)
	testing.expect_value(t, semantic_digest_error, Error.None)
	projection_rows := []Projection_Row{
		{Membership = 1, Graph = 1, Subject = 2, Predicate = 3, Object = 4},
		{Membership = 2, Graph = 5, Subject = 2, Predicate = 3, Object = 4},
	}
	gspo := make_projection_rows_vector(.GSPO, test_id(0xa7), 2, dataset_digest, projection_rows)
	defer delete(gspo)
	// The streaming reader is the non-materializing counterpart of
	// parse_projection_extent. It must expose the same header binding and every
	// physical row, then prove the terminal record-count boundary before it
	// reports completion.
	projection_decoder, projection_decoder_error := init_projection_row_decoder(gspo[:])
	testing.expect_value(t, projection_decoder_error, Error.None)
	testing.expect_value(t, projection_decoder.Kind, Projection_Kind.GSPO)
	testing.expect_value(t, projection_decoder.Source_Generation, u64(2))
	testing.expect_value(t, projection_decoder.Dataset_Digest, dataset_digest)
	for expected in projection_rows {
		actual, row_present, row_error := next_projection_row(&projection_decoder)
		testing.expect_value(t, row_error, Error.None)
		testing.expect(t, row_present)
		testing.expect_value(t, actual, expected)
	}
	_, projection_done, projection_done_error := next_projection_row(&projection_decoder)
	testing.expect_value(t, projection_done_error, Error.None)
	testing.expect(t, !projection_done)
	gosp := make_projection_rows_vector(.GOSP, test_id(0xa8), 2, dataset_digest, projection_rows)
	defer delete(gosp)
	gpos := make_projection_rows_vector(.GPOS, test_id(0xa9), 2, dataset_digest, projection_rows)
	defer delete(gpos)
	posg := make_projection_rows_vector(.POSG, test_id(0xaa), 2, dataset_digest, projection_rows)
	defer delete(posg)
	gspo_object, gspo_error := parse_extent(gspo[:])
	gosp_object, gosp_error := parse_extent(gosp[:])
	gpos_object, gpos_error := parse_extent(gpos[:])
	posg_object, posg_error := parse_extent(posg[:])
	testing.expect_value(t, gspo_error, Error.None)
	testing.expect_value(t, gosp_error, Error.None)
	testing.expect_value(t, gpos_error, Error.None)
	testing.expect_value(t, posg_error, Error.None)
	semantic_object, semantic_object_error := parse_extent(semantic_extent[:])
	operational_object, operational_object_error := parse_extent(operational_extent[:])
	testing.expect_value(t, semantic_object_error, Error.None)
	testing.expect_value(t, operational_object_error, Error.None)
	manifest_root_bytes := root_body(2, test_id(0xab), digest_string("operational-parent"), semantic_object.object_id, 2, dataset_digest, ledger_digest)
	put_u64_le(manifest_root_bytes[:], 80, 1)
	put_u64_le(manifest_root_bytes[:], 88, 6)
	put_u64_le(manifest_root_bytes[:], 96, 2)
	put_u64_le(manifest_root_bytes[:], 104, 3)
	put_u64_le(manifest_root_bytes[:], 112, 2)
	operational_root_bytes := operational_root_body(2, format_digest)
	operational_high_offsets := [6]int{8, 16, 24, 32, 40, 48}
	for offset in operational_high_offsets do put_u64_le(operational_root_bytes[:], offset, 2)
	semantic_ref := extent_ref_body(semantic_object)
	gspo_ref := projection_ref_body(gspo_object, .GSPO, 2, dataset_digest)
	gosp_ref := projection_ref_body(gosp_object, .GOSP, 2, dataset_digest)
	gpos_ref := projection_ref_body(gpos_object, .GPOS, 2, dataset_digest)
	posg_ref := projection_ref_body(posg_object, .POSG, 2, dataset_digest)
	operational_ref := extent_ref_body(operational_object)
	q6_ref := operational_index_ref_body(q6_object, .Q6_Document, 2, format_digest)
	q7_ref := operational_index_ref_body(q7_object, .Q7_Attempt, 2, format_digest)
	manifest_records := []Record_Vector{
		record_copy(0x40, manifest_root_bytes[:]), record_copy(0x43, operational_root_bytes[:]), record_copy(0x41, semantic_ref[:]),
		record_copy(0x42, gspo_ref[:]), record_copy(0x42, gosp_ref[:]), record_copy(0x42, gpos_ref[:]), record_copy(0x42, posg_ref[:]),
		record_copy(0x44, operational_ref[:]), record_copy(0x45, q6_ref[:]), record_copy(0x45, q7_ref[:]),
	}
	defer destroy_record_bodies(manifest_records)
	manifest_payload := make_payload_vector(manifest_records)
	defer delete(manifest_payload)
	manifest_id := test_id(0xac)
	manifest := make_object_payload_vector("ODINMAN1", .Manifest, 2, 0, 0, manifest_id, manifest_payload[:], u32(len(manifest_records)))
	defer delete(manifest)
	feature_format := make_format_vector()
	defer delete(feature_format)
	put_u64_le(feature_format[:], 16, REQUIRED_V1_FEATURES | FEATURE_OPERATIONAL_LEDGER)
	put_u32_le(feature_format[:], 4_092, crc32c(feature_format[:4_092]))
	feature_head := make_head_for_manifest(manifest[:], manifest_id, 2, dataset_digest, ledger_digest)
	defer delete(feature_head)
	write_digest(feature_head[:], 156, format_digest)
	put_u32_le(feature_head[:], 4_092, crc32c(feature_head[:4_092]))
	empty_head := make([]byte, HEAD_BYTES)
	defer delete(empty_head)
	projection_inputs := []Extent_Input{{bytes = gspo[:]}, {bytes = gosp[:]}, {bytes = gpos[:]}, {bytes = posg[:]}}
	index_inputs := []Extent_Input{{bytes = q6_extent[:]}, {bytes = q7_extent[:]}}
	testing.expect_value(t, verify_operational_container(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs), Error.None)
	verification_profile, verification_profile_error := profile_operational_container(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs)
	testing.expect_value(t, verification_profile_error, Error.None)
	testing.expect(t, verification_profile.Total_Millis >= verification_profile.Extent_Integrity_Millis)
	testing.expect_value(t, verification_profile.Extent_Integrity_Objects, u64(8))
	testing.expect(t, verification_profile.Extent_Integrity_Payload_Bytes > 0)
	testing.expect(t, verification_profile.Extent_Integrity_CRC_Millis >= 0 && verification_profile.Extent_Integrity_SHA256_Millis >= 0 && verification_profile.Extent_Integrity_Framing_Millis >= 0 && verification_profile.Extent_Integrity_Structural_Millis >= 0 && verification_profile.Extent_Integrity_Descriptor_Millis >= 0)
	// P6.4i test-only bridge: receive each row after local format checks, but
	// before the full closure is returned. The retained raw decoder above is
	// still the independent value oracle.
	consumer_state: Projection_Consumer_Test_State
	init_projection_consumer_test_state(&consumer_state, 2, dataset_digest)
	defer destroy_projection_consumer_test_state(&consumer_state)
	consumer := Projection_Row_Consumer{
		User_Data = rawptr(&consumer_state),
		Begin = projection_consumer_test_begin,
		Row = projection_consumer_test_row,
		Finish = projection_consumer_test_finish,
	}
	consumer_closure, consumer_profile, consumer_error := profile_verified_operational_closure_with_projection_consumer(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs, &consumer)
	testing.expect_value(t, consumer_error, Error.None)
	testing.expect(t, consumer_profile.Total_Millis >= consumer_profile.Extent_Integrity_Millis)
	for index in 0..<4 {
		testing.expect_value(t, consumer_state.begun[index], u64(1))
		testing.expect_value(t, consumer_state.finished[index], u64(1))
		testing.expect_value(t, len(consumer_state.rows[index]), len(projection_rows))
		for expected, position in projection_rows do testing.expect_value(t, consumer_state.rows[index][position], expected)
	}
	destroy_verified_operational_closure(&consumer_closure)

	// A consumer allocation failure does not change a valid closure into a
	// format failure: the wrapper returns it only after the full verifier has
	// succeeded and destroys the otherwise-valid handoff.
	failing_consumer_state: Projection_Consumer_Test_State
	init_projection_consumer_test_state(&failing_consumer_state, 2, dataset_digest)
	defer destroy_projection_consumer_test_state(&failing_consumer_state)
	failing_consumer_state.fail_row = 1
	failing_consumer := Projection_Row_Consumer{
		User_Data = rawptr(&failing_consumer_state),
		Begin = projection_consumer_test_begin,
		Row = projection_consumer_test_row,
		Finish = projection_consumer_test_finish,
	}
	failed_consumer_closure, _, failed_consumer_error := profile_verified_operational_closure_with_projection_consumer(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs, &failing_consumer)
	testing.expect_value(t, failed_consumer_error, Error.Out_Of_Memory)
	_, failed_consumer_closure_error := verified_semantic_counts(&failed_consumer_closure)
	testing.expect_value(t, failed_consumer_closure_error, Error.Record)
	// The same mapping must hold when staging fails after some rows, at the
	// very last row, before any row, or after a terminal count has passed.
	row_failure_points := [2]u64{4, 8}
	for fail_row in row_failure_points {
		row_failure_state: Projection_Consumer_Test_State
		init_projection_consumer_test_state(&row_failure_state, 2, dataset_digest)
		defer destroy_projection_consumer_test_state(&row_failure_state)
		row_failure_state.fail_row = fail_row
		row_failure_consumer := Projection_Row_Consumer{
			User_Data = rawptr(&row_failure_state),
			Begin = projection_consumer_test_begin,
			Row = projection_consumer_test_row,
			Finish = projection_consumer_test_finish,
		}
		row_failure_closure, _, row_failure_error := profile_verified_operational_closure_with_projection_consumer(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs, &row_failure_consumer)
		testing.expect_value(t, row_failure_error, Error.Out_Of_Memory)
		_, row_failure_closure_error := verified_semantic_counts(&row_failure_closure)
		testing.expect_value(t, row_failure_closure_error, Error.Record)
	}
	for failure_phase in 0..<2 {
		phase_failure_state: Projection_Consumer_Test_State
		init_projection_consumer_test_state(&phase_failure_state, 2, dataset_digest)
		defer destroy_projection_consumer_test_state(&phase_failure_state)
		if failure_phase == 0 {
			phase_failure_state.fail_begin = true
		} else {
			phase_failure_state.fail_finish = true
		}
		phase_failure_consumer := Projection_Row_Consumer{
			User_Data = rawptr(&phase_failure_state),
			Begin = projection_consumer_test_begin,
			Row = projection_consumer_test_row,
			Finish = projection_consumer_test_finish,
		}
		phase_failure_closure, _, phase_failure_error := profile_verified_operational_closure_with_projection_consumer(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs, &phase_failure_consumer)
		testing.expect_value(t, phase_failure_error, Error.Out_Of_Memory)
		_, phase_failure_closure_error := verified_semantic_counts(&phase_failure_closure)
		testing.expect_value(t, phase_failure_closure_error, Error.Record)
	}

	// A consumer failure observed on the first valid row must not conceal a
	// later format failure. The second physical row duplicates the first, so
	// strict projection ordering rejects the extent after the callback has
	// already reported its injected allocation failure.
	duplicate_rows := [2]Projection_Row{projection_rows[0], projection_rows[0]}
	duplicate_projection := make_projection_rows_vector(.GSPO, test_id(0xaf), 2, dataset_digest, duplicate_rows[:])
	defer delete(duplicate_projection)
	duplicate_object, duplicate_object_error := parse_extent(duplicate_projection[:])
	testing.expect_value(t, duplicate_object_error, Error.None)
	duplicate_descriptor := Projection_Descriptor{
		Extent = {ID = duplicate_object.object_id, Kind = duplicate_object.kind, Generation = duplicate_object.generation, First_Sequence = duplicate_object.first_sequence, Last_Sequence = duplicate_object.last_sequence, Record_Count = duplicate_object.record_count, Payload_Digest = duplicate_object.payload_digest},
		Kind = .GSPO,
		Format_Version = 1,
		Source_Generation = 2,
		Dataset_Digest = dataset_digest,
	}
	precedence_consumer_state: Projection_Consumer_Test_State
	init_projection_consumer_test_state(&precedence_consumer_state, 2, dataset_digest)
	defer destroy_projection_consumer_test_state(&precedence_consumer_state)
	precedence_consumer_state.fail_row = 1
	precedence_consumer := Projection_Row_Consumer{
		User_Data = rawptr(&precedence_consumer_state),
		Begin = projection_consumer_test_begin,
		Row = projection_consumer_test_row,
		Finish = projection_consumer_test_finish,
	}
	precedence_error := verify_projection_extent(&semantic_state, duplicate_descriptor, {bytes = duplicate_projection[:]}, &precedence_consumer)
	testing.expect_value(t, precedence_error, Error.Record)
	testing.expect_value(t, precedence_consumer.Error, Projection_Row_Consumer_Error.Out_Of_Memory)

	verified_closure, verified_profile, verified_closure_error := profile_verified_operational_closure(feature_format[:], feature_head[:], empty_head[:], manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs)
	testing.expect_value(t, verified_closure_error, Error.None)
	testing.expect(t, verified_profile.Total_Millis >= verified_profile.Extent_Integrity_Millis)
	testing.expect_value(t, verified_profile.Extent_Integrity_Objects, u64(8))
	verified_generation, verified_dataset, verified_ledger, verified_operational, verified_info_error := verified_operational_closure_info(&verified_closure)
	testing.expect_value(t, verified_info_error, Error.None)
	testing.expect_value(t, verified_generation, u64(2))
	testing.expect_value(t, verified_dataset, dataset_digest)
	testing.expect_value(t, verified_ledger, ledger_digest)
	testing.expect_value(t, verified_operational, format_digest)
	verified_counts, verified_counts_error := verified_semantic_counts(&verified_closure)
	testing.expect_value(t, verified_counts_error, Error.None)
	testing.expect_value(t, verified_counts, Verified_Semantic_Counts{Scopes = 0, Terms = 5, Triples = 1, Memberships = 2, Evidence = 1})
	verified_term, verified_term_error := verified_semantic_term(&verified_closure, 1)
	testing.expect_value(t, verified_term_error, Error.None)
	testing.expect_value(t, verified_term.ID, u64(1))
	testing.expect(t, string(verified_term.Value) == candidate.value)
	destroy_verified_operational_closure(&verified_closure)
	_, destroyed_counts_error := verified_semantic_counts(&verified_closure)
	testing.expect_value(t, destroyed_counts_error, Error.Record)

	// The same bytes in an impossible manifest order must not be normalized by
	// the reader. Q7 may not stand in for Q6 even if both extent files verify.
	bad_manifest_records := []Record_Vector{
		record_copy(0x40, manifest_root_bytes[:]), record_copy(0x43, operational_root_bytes[:]), record_copy(0x41, semantic_ref[:]),
		record_copy(0x42, gspo_ref[:]), record_copy(0x42, gosp_ref[:]), record_copy(0x42, gpos_ref[:]), record_copy(0x42, posg_ref[:]),
		record_copy(0x44, operational_ref[:]), record_copy(0x45, q7_ref[:]), record_copy(0x45, q6_ref[:]),
	}
	defer destroy_record_bodies(bad_manifest_records)
	bad_manifest_payload := make_payload_vector(bad_manifest_records)
	defer delete(bad_manifest_payload)
	bad_manifest_id := test_id(0xad)
	bad_manifest := make_object_payload_vector("ODINMAN1", .Manifest, 2, 0, 0, bad_manifest_id, bad_manifest_payload[:], u32(len(bad_manifest_records)))
	defer delete(bad_manifest)
	bad_head := make_head_for_manifest(bad_manifest[:], bad_manifest_id, 2, dataset_digest, ledger_digest)
	defer delete(bad_head)
	write_digest(bad_head[:], 156, format_digest)
	put_u32_le(bad_head[:], 4_092, crc32c(bad_head[:4_092]))
	testing.expect_value(t, verify_operational_container(feature_format[:], bad_head[:], empty_head[:], bad_manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs), Error.Record)
	_, profiled_bad_manifest_error := profile_operational_container(feature_format[:], bad_head[:], empty_head[:], bad_manifest[:], semantic_inputs, projection_inputs, operational_inputs, index_inputs)
	testing.expect_value(t, profiled_bad_manifest_error, Error.Record)

	// A physical vector can have valid framing and checksums while still being
	// semantically impossible: Reject may not carry canonical memberships.
	reject_review_body := operational_review_body(1, 1, 5, 1, 2, "2026-07-27T00:00:00Z", "operational-review-1")
	defer delete(reject_review_body)
	reject_records := []Record_Vector{
		record_copy(0x29, anchor[:]), record_copy(0x20, document_body_bytes[:]), record_copy(0x21, locator_body_bytes[:]),
		record_copy(0x22, chunk_body_bytes[:]), record_copy(0x23, attempt_body_bytes[:]), record_copy(0x24, link_body_bytes[:]),
		record_copy(0x25, reject_review_body[:]), record_copy(0x26, review_member_body[:]), record_copy(0x27, review_evidence_body[:]), record_copy(0x28, review_canonical_body[:]),
	}
	defer destroy_record_bodies(reject_records)
	reject_payload := make_payload_vector(reject_records)
	defer delete(reject_payload)
	reject_extent := make_object_payload_vector("ODINEXT1", .Operational_Checkpoint, 2, 1, 10, test_id(0xa3), reject_payload[:], u32(len(reject_records)))
	defer delete(reject_extent)
	_, reject_error := operational_digests_from_extents(semantic_inputs, []Extent_Input{{bytes = reject_extent[:]}}, 2, semantic_highs, operational_highs)
	testing.expect_value(t, reject_error, Error.Record)
	_ = review
}

@(test)
test_generation_zero_operational_checkpoint_has_no_synthetic_projections :: proc(t: ^testing.T) {
	// The format intentionally permits a verified S6 bootstrap before any RDF
	// Membership exists. Projection extents begin at Generation 1, so forcing
	// four empty Gen-0 projections would violate their own source-generation
	// contract and create a fake derived layer.
	empty_dataset, empty_ledger, empty_error := empty_semantic_digests()
	testing.expect_value(t, empty_error, Error.None)
	anchor := operational_anchor_body(0)
	operational_records := []Record_Vector{record_copy(0x29, anchor[:])}
	defer destroy_record_bodies(operational_records)
	operational_payload := make_payload_vector(operational_records)
	defer delete(operational_payload)
	operational_extent := make_object_payload_vector("ODINEXT1", .Operational_Checkpoint, 0, 1, 1, test_id(0xb0), operational_payload[:], 1)
	defer delete(operational_extent)
	operational_inputs := []Extent_Input{{bytes = operational_extent[:]}}
	semantic_highs := Semantic_High_Waters{Next_Scope = 1, Next_Term = 1, Next_Triple = 1, Next_Membership = 1, Next_Evidence = 1}
	operational_highs := Operational_High_Waters{Next_Document = 1, Next_Locator = 1, Next_Chunk = 1, Next_Attempt = 1, Next_Evidence_Link = 1, Next_Review = 1}
	operational_digest, digest_error := operational_digests_from_extents(nil, operational_inputs, 0, semantic_highs, operational_highs)
	testing.expect_value(t, digest_error, Error.None)
	operational_object, operational_object_error := parse_extent(operational_extent[:])
	testing.expect_value(t, operational_object_error, Error.None)
	q6_header := operational_index_header_body(.Q6_Document, 0, operational_digest)
	q6_records := []Record_Vector{record_copy(0x80, q6_header[:])}
	defer destroy_record_bodies(q6_records)
	q6_payload := make_payload_vector(q6_records)
	defer delete(q6_payload)
	q6_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 0, 1, 1, test_id(0xb1), q6_payload[:], 1)
	defer delete(q6_extent)
	q6_object, q6_object_error := parse_extent(q6_extent[:])
	testing.expect_value(t, q6_object_error, Error.None)
	q7_header := operational_index_header_body(.Q7_Attempt, 0, operational_digest)
	q7_records := []Record_Vector{record_copy(0x80, q7_header[:])}
	defer destroy_record_bodies(q7_records)
	q7_payload := make_payload_vector(q7_records)
	defer delete(q7_payload)
	q7_extent := make_object_payload_vector("ODINEXT1", .Operational_Index, 0, 1, 1, test_id(0xb2), q7_payload[:], 1)
	defer delete(q7_extent)
	q7_object, q7_object_error := parse_extent(q7_extent[:])
	testing.expect_value(t, q7_object_error, Error.None)
	manifest_root := root_body(0, {}, {}, {}, 0, empty_dataset, empty_ledger)
	operational_root := operational_root_body(0, operational_digest)
	operational_ref := extent_ref_body(operational_object)
	q6_ref := operational_index_ref_body(q6_object, .Q6_Document, 0, operational_digest)
	q7_ref := operational_index_ref_body(q7_object, .Q7_Attempt, 0, operational_digest)
	manifest_records := []Record_Vector{record_copy(0x40, manifest_root[:]), record_copy(0x43, operational_root[:]), record_copy(0x44, operational_ref[:]), record_copy(0x45, q6_ref[:]), record_copy(0x45, q7_ref[:])}
	defer destroy_record_bodies(manifest_records)
	manifest_payload := make_payload_vector(manifest_records)
	defer delete(manifest_payload)
	manifest_id := test_id(0xb3)
	manifest := make_object_payload_vector("ODINMAN1", .Manifest, 0, 0, 0, manifest_id, manifest_payload[:], u32(len(manifest_records)))
	defer delete(manifest)
	feature_format := make_format_vector()
	defer delete(feature_format)
	put_u64_le(feature_format[:], 16, REQUIRED_V1_FEATURES | FEATURE_OPERATIONAL_LEDGER)
	put_u32_le(feature_format[:], 4_092, crc32c(feature_format[:4_092]))
	head := make_head_for_manifest(manifest[:], manifest_id, 0, empty_dataset, empty_ledger)
	defer delete(head)
	write_digest(head[:], 156, operational_digest)
	put_u32_le(head[:], 4_092, crc32c(head[:4_092]))
	empty_head := make([]byte, HEAD_BYTES)
	defer delete(empty_head)
	index_inputs := []Extent_Input{{bytes = q6_extent[:]}, {bytes = q7_extent[:]}}
	testing.expect_value(t, verify_operational_container(feature_format[:], head[:], empty_head[:], manifest[:], nil, nil, operational_inputs, index_inputs), Error.None)
}

@(test)
test_factored_dataset_validation_preserves_legacy_acceptance_boundary :: proc(t: ^testing.T) {
	// Two active Memberships reuse the subject/predicate/object but differ in
	// graph. This is the beneficial case: legacy validates the same three Terms
	// twice, while the candidate validates them once without changing success.
	{
		state: Semantic_State
		testing.expect_value(t, init_semantic_state(&state), Error.None)
		defer destroy_semantic_state(&state)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:subject", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:predicate", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 2, 0, "value", "", rdf.XSD_STRING), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:graph", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_triple(&state, 1, 2, 3), Error.None)
		testing.expect_value(t, append_dataset_validation_membership(&state, 0, 1), Error.None)
		testing.expect_value(t, append_dataset_validation_membership(&state, 4, 1), Error.None)
		ids := [2]u64{1, 2}
		match, error := dataset_validation_paths_match(&state, ids[:])
		testing.expect(t, match)
		testing.expect_value(t, error, Error.None)
	}

	// These malformed lexical forms pass record loading and therefore exercise
	// the exact writer-derived Dataset boundary rather than an earlier parser.
	for case_index in 0..<3 {
		state: Semantic_State
		testing.expect_value(t, init_semantic_state(&state), Error.None)
		defer destroy_semantic_state(&state)
		subject := case_index == 0 ? "relative" : "urn:validation:subject"
		language := case_index == 1 ? "en-" : ""
		datatype := case_index == 1 ? rdf.RDF_LANG_STRING : rdf.XSD_STRING
		graph := case_index == 2 ? "relative" : "urn:validation:graph"
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, subject, "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:predicate", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 2, 0, "value", language, datatype), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, graph, "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_triple(&state, 1, 2, 3), Error.None)
		testing.expect_value(t, append_dataset_validation_membership(&state, case_index == 2 ? 4 : 0, 1), Error.None)
		ids := [1]u64{1}
		match, error := dataset_validation_paths_match(&state, ids[:])
		testing.expect(t, match)
		testing.expect_value(t, error, Error.Record)
	}

	// Deliberately bypass record admission to prove the factored path returns
	// the same fail-closed error for references and RDF roles that the regular
	// verifier would reject earlier in an on-disk closure.
	{
		state: Semantic_State
		testing.expect_value(t, init_semantic_state(&state), Error.None)
		defer destroy_semantic_state(&state)
		_, append_error := append(&state.memberships, Membership_Value{id = 1, triple = 99, from = 1})
		testing.expect(t, append_error == nil)
		ids := [1]u64{1}
		match, error := dataset_validation_paths_match(&state, ids[:])
		testing.expect(t, match)
		testing.expect_value(t, error, Error.Record)
	}
	{
		state: Semantic_State
		testing.expect_value(t, init_semantic_state(&state), Error.None)
		defer destroy_semantic_state(&state)
		testing.expect_value(t, append_dataset_validation_term(&state, 2, 0, "literal subject", "", rdf.XSD_STRING), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:predicate", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 2, 0, "value", "", rdf.XSD_STRING), Error.None)
		_, triple_append_error := append(&state.triples, Triple_Value{id = 1, subject = 1, predicate = 2, object = 3})
		_, membership_append_error := append(&state.memberships, Membership_Value{id = 1, triple = 1, from = 1})
		testing.expect(t, triple_append_error == nil && membership_append_error == nil)
		ids := [1]u64{1}
		match, error := dataset_validation_paths_match(&state, ids[:])
		testing.expect(t, match)
		testing.expect_value(t, error, Error.Record)
	}

	// An inactive-only malformed Term is outside the legacy writer's boundary;
	// the candidate must not accidentally turn it into an eager validation.
	{
		state: Semantic_State
		testing.expect_value(t, init_semantic_state(&state), Error.None)
		defer destroy_semantic_state(&state)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:subject", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:predicate", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 2, 0, "value", "", rdf.XSD_STRING), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "relative", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_triple(&state, 1, 2, 3), Error.None)
		testing.expect_value(t, append_dataset_validation_membership(&state, 0, 1), Error.None)
		ids := [1]u64{1}
		match, error := dataset_validation_paths_match(&state, ids[:])
		testing.expect(t, match)
		testing.expect_value(t, error, Error.None)
	}

	// Blank-node Datasets deliberately retain RDFC canonicalization and never
	// reach the non-blank factored path.
	{
		state: Semantic_State
		testing.expect_value(t, init_semantic_state(&state), Error.None)
		defer destroy_semantic_state(&state)
		scope := scope_body(1, "validation-blank-scope")
		defer delete(scope)
		testing.expect_value(t, add_scope(&state, scope[:]), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 1, 1, "blank-subject", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 0, 0, "urn:validation:predicate", "", ""), Error.None)
		testing.expect_value(t, append_dataset_validation_term(&state, 2, 0, "value", "", rdf.XSD_STRING), Error.None)
		testing.expect_value(t, append_dataset_validation_triple(&state, 1, 2, 3), Error.None)
		testing.expect_value(t, append_dataset_validation_membership(&state, 0, 1), Error.None)
		testing.expect(t, has_blank_term(&state))
		_, digest_error := asserted_dataset_raw_digest(&state, 1, nil)
		testing.expect_value(t, digest_error, Error.None)
	}
}
