// Native bootstrap encoding for the S6 operational feature. This first slice
// deliberately writes only the verified Generation-0 checkpoint: it proves
// that a native directory can own the new immutable closure before S6.3 adds
// admission/retry/review mutation APIs.
package native

import "core:sort"
import store_format "../format"

@(private) Operational_Bootstrap :: struct {
	ledger_bytes:       [dynamic]byte,
	q6_index_bytes:     [dynamic]byte,
	q7_index_bytes:     [dynamic]byte,
	q9_index_bytes:     [dynamic]byte,
	ledger:              store_format.Extent_Descriptor,
	q6_index:            store_format.Operational_Index_Descriptor,
	q7_index:            store_format.Operational_Index_Descriptor,
	q9_index:            store_format.Operational_Index_Descriptor,
	operational_digest:  [32]byte,
}

@(private) destroy_operational_bootstrap :: proc(value: ^Operational_Bootstrap) {
	if value == nil do return
	delete(value.ledger_bytes)
	delete(value.q6_index_bytes)
	delete(value.q7_index_bytes)
	delete(value.q9_index_bytes)
	value^ = {}
}

@(private) extent_descriptor_from_object :: proc(object: store_format.Object) -> store_format.Extent_Descriptor {
	return {
		ID = object.object_id,
		Kind = object.kind,
		Generation = object.generation,
		First_Sequence = object.first_sequence,
		Last_Sequence = object.last_sequence,
		Record_Count = object.record_count,
		Payload_Digest = object.payload_digest,
	}
}

@(private) make_operational_root_body :: proc(generation: u64, highs: store_format.Operational_High_Waters, digest: [32]byte) -> [96]byte {
	body: [96]byte
	put_u64_le(body[:], 0, generation)
	put_u64_le(body[:], 8, highs.Next_Document)
	put_u64_le(body[:], 16, highs.Next_Locator)
	put_u64_le(body[:], 24, highs.Next_Chunk)
	put_u64_le(body[:], 32, highs.Next_Attempt)
	put_u64_le(body[:], 40, highs.Next_Evidence_Link)
	put_u64_le(body[:], 48, highs.Next_Review)
	write_digest(body[:], 56, digest)
	return body
}

@(private) make_operational_index_header :: proc(kind: store_format.Operational_Index_Kind, generation: u64, digest: [32]byte) -> [48]byte {
	body: [48]byte
	put_u16_le(body[:], 0, u16(kind))
	put_u16_le(body[:], 2, 1)
	put_u64_le(body[:], 8, generation)
	write_digest(body[:], 16, digest)
	return body
}

@(private) make_operational_index_descriptor :: proc(object: store_format.Object, kind: store_format.Operational_Index_Kind, generation: u64, digest: [32]byte) -> store_format.Operational_Index_Descriptor {
	return {
		Extent = extent_descriptor_from_object(object),
		Kind = kind,
		Format_Version = 1,
		Source_Generation = generation,
		Operational_Digest = digest,
	}
}

@(private) make_operational_index_ref_body :: proc(descriptor: store_format.Operational_Index_Descriptor) -> [136]byte {
	body: [136]byte
	extent := make_extent_ref_body(descriptor.Extent)
	copy(body[:88], extent[:])
	put_u16_le(body[:], 88, u16(descriptor.Kind))
	put_u16_le(body[:], 90, descriptor.Format_Version)
	put_u64_le(body[:], 96, descriptor.Source_Generation)
	write_digest(body[:], 104, descriptor.Operational_Digest)
	return body
}

@(private) make_empty_operational_index :: proc(kind: store_format.Operational_Index_Kind, digest: [32]byte, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Operational_Index_Descriptor, error: Error) {
	header := make_operational_index_header(kind, 0, digest)
	payload := make([dynamic]byte)
	defer delete(payload)
	if error = append_record(&payload, 0x80, header[:]); error != .None do return nil, {}, error
	bytes = make_object("ODINEXT1", .Operational_Index, id, 0, 1, 1, 1, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	descriptor = make_operational_index_descriptor(object, kind, 0, digest)
	return bytes, descriptor, .None
}

// make_operational_bootstrap produces the smallest complete S6 closure: an
// anchor-only operational checkpoint and exact-but-empty Q6/Q7/Q9 indexes.
@(private) make_operational_bootstrap :: proc() -> (result: Operational_Bootstrap, error: Error) {
	anchor: [8]byte
	payload := make([dynamic]byte)
	defer delete(payload)
	if error = append_record(&payload, 0x29, anchor[:]); error != .None do return
	result.ledger_bytes = make_object("ODINEXT1", .Operational_Checkpoint, new_id(), 0, 1, 1, 1, payload[:])
	ledger_object, ledger_error := store_format.parse_extent(result.ledger_bytes[:])
	if ledger_error != .None { destroy_operational_bootstrap(&result); return {}, format_error(ledger_error) }
	result.ledger = extent_descriptor_from_object(ledger_object)
	semantic_highs := store_format.Semantic_High_Waters{Next_Scope = 1, Next_Term = 1, Next_Triple = 1, Next_Membership = 1, Next_Evidence = 1}
	operational_highs := store_format.Operational_High_Waters{Next_Document = 1, Next_Locator = 1, Next_Chunk = 1, Next_Attempt = 1, Next_Evidence_Link = 1, Next_Review = 1}
	inputs := []store_format.Extent_Input{{bytes = result.ledger_bytes[:]}}
	computed_digest, digest_error := store_format.operational_digests_from_extents(nil, inputs, 0, semantic_highs, operational_highs)
	if digest_error != .None { destroy_operational_bootstrap(&result); return {}, format_error(digest_error) }
	result.operational_digest = computed_digest
	q6_bytes, q6_descriptor, q6_error := make_empty_operational_index(.Q6_Document, result.operational_digest, new_id())
	if q6_error != .None { destroy_operational_bootstrap(&result); return {}, q6_error }
	result.q6_index_bytes, result.q6_index = q6_bytes, q6_descriptor
	q7_bytes, q7_descriptor, q7_error := make_empty_operational_index(.Q7_Attempt, result.operational_digest, new_id())
	if q7_error != .None { destroy_operational_bootstrap(&result); return {}, q7_error }
	result.q7_index_bytes, result.q7_index = q7_bytes, q7_descriptor
	q9_bytes, q9_descriptor, q9_error := make_empty_operational_index(.Q9_Candidate_Provenance, result.operational_digest, new_id())
	if q9_error != .None { destroy_operational_bootstrap(&result); return {}, q9_error }
	result.q9_index_bytes, result.q9_index = q9_bytes, q9_descriptor
	return result, .None
}

@(private) make_empty_operational_manifest :: proc(id: [16]byte, dataset_digest, ledger_digest: [32]byte, bootstrap: ^Operational_Bootstrap) -> (bytes: [dynamic]byte, error: Error) {
	if bootstrap == nil do return nil, .Invalid_Transaction
	semantic_highs := store_format.Semantic_High_Waters{Next_Scope = 1, Next_Term = 1, Next_Triple = 1, Next_Membership = 1, Next_Evidence = 1}
	operational_highs := store_format.Operational_High_Waters{Next_Document = 1, Next_Locator = 1, Next_Chunk = 1, Next_Attempt = 1, Next_Evidence_Link = 1, Next_Review = 1}
	semantic_root := make_manifest_root_body(0, {}, {}, {}, 0, semantic_highs, dataset_digest, ledger_digest)
	operational_root := make_operational_root_body(0, operational_highs, bootstrap.operational_digest)
	operational_ref := make_extent_ref_body(bootstrap.ledger)
	q6_ref := make_operational_index_ref_body(bootstrap.q6_index)
	q7_ref := make_operational_index_ref_body(bootstrap.q7_index)
	q9_ref := make_operational_index_ref_body(bootstrap.q9_index)
	payload := make([dynamic]byte)
	defer delete(payload)
	if error = append_record(&payload, 0x40, semantic_root[:]); error != .None do return nil, error
	if error = append_record(&payload, 0x43, operational_root[:]); error != .None do return nil, error
	if error = append_record(&payload, 0x44, operational_ref[:]); error != .None do return nil, error
	if error = append_record(&payload, 0x45, q6_ref[:]); error != .None do return nil, error
	if error = append_record(&payload, 0x45, q7_ref[:]); error != .None do return nil, error
	if error = append_record(&payload, 0x45, q9_ref[:]); error != .None do return nil, error
	bytes = make_object("ODINMAN1", .Manifest, id, 0, 0, 0, 6, payload[:])
	if _, manifest_error := store_format.parse_manifest(bytes[:]); manifest_error != .None { delete(bytes); return nil, format_error(manifest_error) }
	return bytes, .None
}

// make_generation_operational_manifest binds one complete nonempty semantic
// and operational closure into the S6 record order.  It deliberately takes
// descriptors rather than paths: filenames remain a reader concern, while
// this encoder can be verified before any immutable file is published.
@(private) make_generation_operational_manifest :: proc(id: [16]byte, generation: u64, parent_id: [16]byte, parent_digest: [32]byte, base: store_format.Extent_Descriptor, semantic_references: []store_format.Extent_Descriptor, projections: []store_format.Projection_Descriptor, operational_references: []store_format.Extent_Descriptor, operational_indexes: []store_format.Operational_Index_Descriptor, semantic_highs: store_format.Semantic_High_Waters, operational_highs: store_format.Operational_High_Waters, dataset_digest, ledger_digest, operational_digest: [32]byte) -> (bytes: [dynamic]byte, error: Error) {
	if generation == 0 || zero_id(parent_id) || zero_id(base.ID) || len(semantic_references) == 0 || len(projections) != 4 || len(operational_references) == 0 || len(operational_indexes) != 3 do return nil, .Corruption
	if semantic_references[0].Kind != .Semantic_Checkpoint || !id_equal(semantic_references[0].ID, base.ID) ||
		operational_references[0].Kind != .Operational_Checkpoint ||
		operational_indexes[0].Kind != .Q6_Document || operational_indexes[1].Kind != .Q7_Attempt || operational_indexes[2].Kind != .Q9_Candidate_Provenance ||
		operational_indexes[0].Source_Generation != generation || operational_indexes[1].Source_Generation != generation || operational_indexes[2].Source_Generation != generation ||
		!digest_equal(operational_indexes[0].Operational_Digest, operational_digest) || !digest_equal(operational_indexes[1].Operational_Digest, operational_digest) || !digest_equal(operational_indexes[2].Operational_Digest, operational_digest) {
		return nil, .Corruption
	}
	payload := make([dynamic]byte)
	defer delete(payload)
	semantic_root := make_manifest_root_body(generation, parent_id, parent_digest, base.ID, base.Generation, semantic_highs, dataset_digest, ledger_digest)
	operational_root := make_operational_root_body(generation, operational_highs, operational_digest)
	if error = append_record(&payload, 0x40, semantic_root[:]); error != .None do return nil, error
	if error = append_record(&payload, 0x43, operational_root[:]); error != .None do return nil, error
	for descriptor in semantic_references {
		body := make_extent_ref_body(descriptor)
		if error = append_record(&payload, 0x41, body[:]); error != .None do return nil, error
	}
	for descriptor in projections {
		body := make_projection_ref_body(descriptor)
		if error = append_record(&payload, 0x42, body[:]); error != .None do return nil, error
	}
	for descriptor in operational_references {
		body := make_extent_ref_body(descriptor)
		if error = append_record(&payload, 0x44, body[:]); error != .None do return nil, error
	}
	for descriptor in operational_indexes {
		body := make_operational_index_ref_body(descriptor)
		if error = append_record(&payload, 0x45, body[:]); error != .None do return nil, error
	}
	record_count := 2 + len(semantic_references) + len(projections) + len(operational_references) + len(operational_indexes)
	if record_count > int(max(u32)) do return nil, .Corruption
	bytes = make_object("ODINMAN1", .Manifest, id, generation, 0, 0, u32(record_count), payload[:])
	parsed_manifest, manifest_error := store_format.parse_manifest_index(bytes[:])
	if manifest_error != .None { delete(bytes); return nil, format_error(manifest_error) }
	store_format.destroy_manifest_index(&parsed_manifest)
	return bytes, .None
}

@(private) append_operational_document_record :: proc(payload: ^[dynamic]byte, value: Operational_Document_Entry) -> Error {
	body: [56]byte
	put_u64_le(body[:], 0, value.id)
	write_digest(body[:], 8, value.digest)
	put_u64_le(body[:], 40, value.byte_count)
	put_u64_le(body[:], 48, value.from)
	return append_record(payload, 0x20, body[:])
}

@(private) append_operational_locator_record :: proc(payload: ^[dynamic]byte, value: Operational_Locator_Entry) -> Error {
	body := make([dynamic]byte, 24)
	defer delete(body)
	put_u64_le(body[:], 0, value.id)
	put_u64_le(body[:], 8, value.document)
	put_u64_le(body[:], 16, value.from)
	if field_error := append_field(&body, value.locator); field_error != .None do return field_error
	return append_record(payload, 0x21, body[:])
}

@(private) append_operational_chunk_record :: proc(payload: ^[dynamic]byte, value: Operational_Chunk_Entry) -> Error {
	body: [80]byte
	put_u64_le(body[:], 0, value.id)
	put_u64_le(body[:], 8, value.document)
	put_u32_le(body[:], 16, value.ordinal)
	write_digest(body[:], 24, value.digest)
	put_u64_le(body[:], 56, value.start)
	put_u64_le(body[:], 64, value.end)
	put_u64_le(body[:], 72, value.from)
	return append_record(payload, 0x22, body[:])
}

@(private) append_operational_attempt_record :: proc(payload: ^[dynamic]byte, value: Operational_Attempt_Entry) -> Error {
	body := make([dynamic]byte, 64)
	defer delete(body)
	put_u64_le(body[:], 0, value.id)
	put_u64_le(body[:], 8, value.chunk)
	put_u64_le(body[:], 16, value.candidate_graph)
	put_u64_le(body[:], 24, value.from)
	write_digest(body[:], 32, value.config_digest)
	if field_error := append_field(&body, value.profile); field_error != .None do return field_error
	return append_record(payload, 0x23, body[:])
}

@(private) append_operational_link_record :: proc(payload: ^[dynamic]byte, value: Operational_Evidence_Link_Entry) -> Error {
	body: [64]byte
	put_u64_le(body[:], 0, value.id)
	put_u64_le(body[:], 8, value.evidence)
	put_u64_le(body[:], 16, value.membership)
	put_u64_le(body[:], 24, value.document)
	put_u64_le(body[:], 32, value.locator)
	put_u64_le(body[:], 40, value.chunk)
	put_u64_le(body[:], 48, value.attempt)
	put_u64_le(body[:], 56, value.from)
	return append_record(payload, 0x24, body[:])
}

@(private) append_operational_review_record :: proc(payload: ^[dynamic]byte, value: Operational_Review_Entry) -> Error {
	body := make([dynamic]byte, 40)
	defer delete(body)
	put_u64_le(body[:], 0, value.id)
	put_u64_le(body[:], 8, value.candidate_graph)
	put_u64_le(body[:], 16, value.canonical_graph)
	body[24] = value.action
	put_u64_le(body[:], 32, value.from)
	if reviewed_error := append_field(&body, value.reviewed_at); reviewed_error != .None do return reviewed_error
	if key_error := append_field(&body, value.key); key_error != .None do return key_error
	return append_record(payload, 0x25, body[:])
}

@(private) append_operational_review_link_record :: proc(payload: ^[dynamic]byte, record_type: u8, review, target: u64) -> Error {
	body: [16]byte
	put_u64_le(body[:], 0, review)
	put_u64_le(body[:], 8, target)
	return append_record(payload, record_type, body[:])
}

// make_operational_checkpoint serializes the complete operational authority in
// deterministic record-phase order. The format verifier remains the authority
// for relationship validation; this encoder only emits the native state it was
// given and then re-parses its immutable object framing.
@(private) make_operational_checkpoint :: proc(state: ^Operational_State, generation: u64, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Extent_Descriptor, error: Error) {
	if state == nil do return nil, {}, .Invalid_Transaction
	payload := make([dynamic]byte)
	defer delete(payload)
	anchor: [8]byte
	put_u64_le(anchor[:], 0, generation)
	if error = append_record(&payload, 0x29, anchor[:]); error != .None do return
	record_count := u32(1)
	for value in state.documents { if error = append_operational_document_record(&payload, value); error != .None do return; record_count += 1 }
	for value in state.locators { if error = append_operational_locator_record(&payload, value); error != .None do return; record_count += 1 }
	for value in state.chunks { if error = append_operational_chunk_record(&payload, value); error != .None do return; record_count += 1 }
	for value in state.attempts { if error = append_operational_attempt_record(&payload, value); error != .None do return; record_count += 1 }
	for value in state.evidence_links { if error = append_operational_link_record(&payload, value); error != .None do return; record_count += 1 }
	for value in state.reviews { if error = append_operational_review_record(&payload, value); error != .None do return; record_count += 1 }
	for value in state.review_members { if error = append_operational_review_link_record(&payload, 0x26, value.review, value.membership); error != .None do return; record_count += 1 }
	for value in state.review_evidence { if error = append_operational_review_link_record(&payload, 0x27, value.review, value.evidence_link); error != .None do return; record_count += 1 }
	for value in state.review_canonical { if error = append_operational_review_link_record(&payload, 0x28, value.review, value.membership); error != .None do return; record_count += 1 }
	bytes = make_object("ODINEXT1", .Operational_Checkpoint, id, generation, 1, u64(record_count), record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	descriptor = extent_descriptor_from_object(object)
	return bytes, descriptor, .None
}

@(private) Operational_Index_Object :: struct {
	bytes:      [dynamic]byte,
	descriptor: store_format.Operational_Index_Descriptor,
}

@(private) destroy_operational_index_objects :: proc(objects: ^[dynamic]Operational_Index_Object) {
	if objects == nil do return
	for object in objects^ do delete(object.bytes)
	delete(objects^)
}

@(private) compare_operational_digest :: proc(left, right: [32]byte) -> int {
	for index in 0..<len(left) {
		if left[index] < right[index] do return -1
		if left[index] > right[index] do return 1
	}
	return 0
}

@(private) compare_operational_string_bytes :: proc(left, right: string) -> int {
	shared := min(len(left), len(right))
	for index in 0..<shared {
		if left[index] < right[index] do return -1
		if left[index] > right[index] do return 1
	}
	if len(left) < len(right) do return -1
	if len(left) > len(right) do return 1
	return 0
}

@(private) operational_document_at :: proc(state: ^Operational_State, id: u64) -> (^Operational_Document_Entry, bool) {
	if state == nil || id == 0 || id > u64(len(state.documents)) do return nil, false
	return &state.documents[int(id - 1)], true
}

@(private) operational_chunk_at :: proc(state: ^Operational_State, id: u64) -> (^Operational_Chunk_Entry, bool) {
	if state == nil || id == 0 || id > u64(len(state.chunks)) do return nil, false
	return &state.chunks[int(id - 1)], true
}

@(private) sort_operational_document_indices :: proc(state: ^Operational_State, values: []int) {
	for index in 1..<len(values) {
		cursor := index
		for cursor > 0 {
			left, right := state.documents[values[cursor - 1]], state.documents[values[cursor]]
			if compare_operational_digest(left.digest, right.digest) < 0 do break
			values[cursor - 1], values[cursor] = values[cursor], values[cursor - 1]
			cursor -= 1
		}
	}
}

@(private) sort_operational_chunk_indices :: proc(state: ^Operational_State, values: []int) -> Error {
	for index in 1..<len(values) {
		cursor := index
		for cursor > 0 {
			left, right := state.chunks[values[cursor - 1]], state.chunks[values[cursor]]
			left_document, left_found := operational_document_at(state, left.document)
			right_document, right_found := operational_document_at(state, right.document)
			if !left_found || !right_found do return .Corruption
			order := compare_operational_digest(left_document.digest, right_document.digest)
			if order < 0 || (order == 0 && left.ordinal < right.ordinal) do break
			values[cursor - 1], values[cursor] = values[cursor], values[cursor - 1]
			cursor -= 1
		}
	}
	return .None
}

@(private) sort_operational_attempt_indices_q6 :: proc(state: ^Operational_State, values: []int) -> Error {
	for index in 1..<len(values) {
		cursor := index
		for cursor > 0 {
			left, right := state.attempts[values[cursor - 1]], state.attempts[values[cursor]]
			left_chunk, left_chunk_found := operational_chunk_at(state, left.chunk)
			right_chunk, right_chunk_found := operational_chunk_at(state, right.chunk)
			if !left_chunk_found || !right_chunk_found do return .Corruption
			left_document, left_document_found := operational_document_at(state, left_chunk.document)
			right_document, right_document_found := operational_document_at(state, right_chunk.document)
			if !left_document_found || !right_document_found do return .Corruption
			order := compare_operational_digest(left_document.digest, right_document.digest)
			if order == 0 {
				if left_chunk.ordinal != right_chunk.ordinal do order = left_chunk.ordinal < right_chunk.ordinal ? -1 : 1
				else if left.id != right.id do order = left.id < right.id ? -1 : 1
			}
			if order < 0 do break
			values[cursor - 1], values[cursor] = values[cursor], values[cursor - 1]
			cursor -= 1
		}
	}
	return .None
}

@(private) sort_operational_attempt_indices_q7 :: proc(state: ^Operational_State, values: []int) {
	for index in 1..<len(values) {
		cursor := index
		for cursor > 0 {
			left, right := state.attempts[values[cursor - 1]], state.attempts[values[cursor]]
			order := left.chunk == right.chunk ? compare_operational_string_bytes(left.profile, right.profile) : (left.chunk < right.chunk ? -1 : 1)
			if order == 0 do order = compare_operational_digest(left.config_digest, right.config_digest)
			if order < 0 do break
			values[cursor - 1], values[cursor] = values[cursor], values[cursor - 1]
			cursor -= 1
		}
	}
}

@(private) append_q6_document_row :: proc(payload: ^[dynamic]byte, value: Operational_Document_Entry) -> Error {
	body: [40]byte
	put_u64_le(body[:], 0, value.id)
	write_digest(body[:], 8, value.digest)
	return append_record(payload, 0x81, body[:])
}

@(private) append_q6_chunk_row :: proc(payload: ^[dynamic]byte, value: Operational_Chunk_Entry) -> Error {
	body: [24]byte
	put_u64_le(body[:], 0, value.document)
	put_u64_le(body[:], 8, value.id)
	put_u32_le(body[:], 16, value.ordinal)
	return append_record(payload, 0x82, body[:])
}

@(private) append_q6_attempt_row :: proc(payload: ^[dynamic]byte, state: ^Operational_State, value: Operational_Attempt_Entry) -> Error {
	chunk, chunk_found := operational_chunk_at(state, value.chunk)
	if !chunk_found do return .Corruption
	body: [24]byte
	put_u64_le(body[:], 0, chunk.document)
	put_u64_le(body[:], 8, value.chunk)
	put_u64_le(body[:], 16, value.id)
	return append_record(payload, 0x83, body[:])
}

@(private) append_q7_attempt_row :: proc(payload: ^[dynamic]byte, value: Operational_Attempt_Entry) -> Error {
	body := make([dynamic]byte, 48)
	defer delete(body)
	put_u64_le(body[:], 0, value.id)
	put_u64_le(body[:], 8, value.chunk)
	write_digest(body[:], 16, value.config_digest)
	if field_error := append_field(&body, value.profile); field_error != .None do return field_error
	return append_record(payload, 0x84, body[:])
}

@(private) make_q6_index :: proc(state: ^Operational_State, generation: u64, digest: [32]byte, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Operational_Index_Descriptor, error: Error) {
	if state == nil do return nil, {}, .Invalid_Transaction
	payload := make([dynamic]byte)
	defer delete(payload)
	header := make_operational_index_header(.Q6_Document, generation, digest)
	if error = append_record(&payload, 0x80, header[:]); error != .None do return
	documents, chunks, attempts := make([dynamic]int), make([dynamic]int), make([dynamic]int)
	defer delete(documents)
	defer delete(chunks)
	defer delete(attempts)
	for index in 0..<len(state.documents) do if _, append_error := append(&documents, index); append_error != nil { error = .Out_Of_Memory; return }
	for index in 0..<len(state.chunks) do if _, append_error := append(&chunks, index); append_error != nil { error = .Out_Of_Memory; return }
	for index in 0..<len(state.attempts) do if _, append_error := append(&attempts, index); append_error != nil { error = .Out_Of_Memory; return }
	sort_operational_document_indices(state, documents[:])
	if error = sort_operational_chunk_indices(state, chunks[:]); error != .None do return
	if error = sort_operational_attempt_indices_q6(state, attempts[:]); error != .None do return
	record_count := u32(1)
	for index in documents { if error = append_q6_document_row(&payload, state.documents[index]); error != .None do return; record_count += 1 }
	for index in chunks { if error = append_q6_chunk_row(&payload, state.chunks[index]); error != .None do return; record_count += 1 }
	for index in attempts { if error = append_q6_attempt_row(&payload, state, state.attempts[index]); error != .None do return; record_count += 1 }
	bytes = make_object("ODINEXT1", .Operational_Index, id, generation, 1, u64(record_count), record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	descriptor = make_operational_index_descriptor(object, .Q6_Document, generation, digest)
	return bytes, descriptor, .None
}

@(private) make_q7_index :: proc(state: ^Operational_State, generation: u64, digest: [32]byte, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Operational_Index_Descriptor, error: Error) {
	if state == nil do return nil, {}, .Invalid_Transaction
	payload := make([dynamic]byte)
	defer delete(payload)
	header := make_operational_index_header(.Q7_Attempt, generation, digest)
	if error = append_record(&payload, 0x80, header[:]); error != .None do return
	attempts := make([dynamic]int)
	defer delete(attempts)
	for index in 0..<len(state.attempts) do if _, append_error := append(&attempts, index); append_error != nil { error = .Out_Of_Memory; return }
	sort_operational_attempt_indices_q7(state, attempts[:])
	record_count := u32(1)
	for index in attempts { if error = append_q7_attempt_row(&payload, state.attempts[index]); error != .None do return; record_count += 1 }
	bytes = make_object("ODINEXT1", .Operational_Index, id, generation, 1, u64(record_count), record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	descriptor = make_operational_index_descriptor(object, .Q7_Attempt, generation, digest)
	return bytes, descriptor, .None
}

// C1 contains more than a million live Memberships, so Q9 must not use an
// insertion sort while producing its derived closure.
@(private) Q9_Candidate_Sort_Context :: struct { semantic: ^Semantic_State, values: ^[dynamic]int }

@(private) q9_candidate_sort_interface :: proc(ctx: ^Q9_Candidate_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Q9_Candidate_Sort_Context)it.collection).values^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			ctx := cast(^Q9_Candidate_Sort_Context)it.collection
			left_membership, right_membership := ctx.semantic.memberships[ctx.values[left]], ctx.semantic.memberships[ctx.values[right]]
			left_triple, left_found := triple_at(ctx.semantic, left_membership.triple)
			right_triple, right_found := triple_at(ctx.semantic, right_membership.triple)
			if !left_found || !right_found do return left_found && !right_found
			if left_membership.graph != right_membership.graph do return left_membership.graph < right_membership.graph
			if left_triple.subject != right_triple.subject do return left_triple.subject < right_triple.subject
			return left_membership.id < right_membership.id
		},
		swap = proc(it: sort.Interface, left, right: int) {
			ctx := cast(^Q9_Candidate_Sort_Context)it.collection
			ctx.values[left], ctx.values[right] = ctx.values[right], ctx.values[left]
		},
	}
}

@(private) sort_q9_candidate_membership_indices :: proc(semantic: ^Semantic_State, values: ^[dynamic]int) -> Error {
	if semantic == nil || values == nil do return .Invalid_Transaction
	ctx := Q9_Candidate_Sort_Context{semantic = semantic, values = values}
	sort.sort(q9_candidate_sort_interface(&ctx))
	return .None
}

@(private) Q9_Evidence_Link_Sort_Context :: struct { state: ^Operational_State, values: ^[dynamic]int }

@(private) q9_evidence_link_sort_interface :: proc(ctx: ^Q9_Evidence_Link_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Q9_Evidence_Link_Sort_Context)it.collection).values^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			ctx := cast(^Q9_Evidence_Link_Sort_Context)it.collection
			left_link, right_link := ctx.state.evidence_links[ctx.values[left]], ctx.state.evidence_links[ctx.values[right]]
			return left_link.membership != right_link.membership ? left_link.membership < right_link.membership : left_link.id < right_link.id
		},
		swap = proc(it: sort.Interface, left, right: int) {
			ctx := cast(^Q9_Evidence_Link_Sort_Context)it.collection
			ctx.values[left], ctx.values[right] = ctx.values[right], ctx.values[left]
		},
	}
}

@(private) sort_q9_evidence_link_indices :: proc(state: ^Operational_State, values: ^[dynamic]int) {
	if state == nil || values == nil do return
	ctx := Q9_Evidence_Link_Sort_Context{state = state, values = values}
	sort.sort(q9_evidence_link_sort_interface(&ctx))
}

@(private) Q9_Review_Member_Sort_Context :: struct { state: ^Operational_State, values: ^[dynamic]int }

@(private) q9_review_member_sort_interface :: proc(ctx: ^Q9_Review_Member_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Q9_Review_Member_Sort_Context)it.collection).values^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			ctx := cast(^Q9_Review_Member_Sort_Context)it.collection
			left_row, right_row := ctx.state.review_members[ctx.values[left]], ctx.state.review_members[ctx.values[right]]
			return left_row.membership != right_row.membership ? left_row.membership < right_row.membership : left_row.review < right_row.review
		},
		swap = proc(it: sort.Interface, left, right: int) {
			ctx := cast(^Q9_Review_Member_Sort_Context)it.collection
			ctx.values[left], ctx.values[right] = ctx.values[right], ctx.values[left]
		},
	}
}

@(private) sort_q9_review_member_indices :: proc(state: ^Operational_State, values: ^[dynamic]int) {
	if state == nil || values == nil do return
	ctx := Q9_Review_Member_Sort_Context{state = state, values = values}
	sort.sort(q9_review_member_sort_interface(&ctx))
}

@(private) Q9_Review_Evidence_Sort_Context :: struct { state: ^Operational_State, values: ^[dynamic]int }

@(private) q9_review_evidence_sort_interface :: proc(ctx: ^Q9_Review_Evidence_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Q9_Review_Evidence_Sort_Context)it.collection).values^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			ctx := cast(^Q9_Review_Evidence_Sort_Context)it.collection
			left_row, right_row := ctx.state.review_evidence[ctx.values[left]], ctx.state.review_evidence[ctx.values[right]]
			return left_row.evidence_link != right_row.evidence_link ? left_row.evidence_link < right_row.evidence_link : left_row.review < right_row.review
		},
		swap = proc(it: sort.Interface, left, right: int) {
			ctx := cast(^Q9_Review_Evidence_Sort_Context)it.collection
			ctx.values[left], ctx.values[right] = ctx.values[right], ctx.values[left]
		},
	}
}

@(private) sort_q9_review_evidence_indices :: proc(state: ^Operational_State, values: ^[dynamic]int) {
	if state == nil || values == nil do return
	ctx := Q9_Review_Evidence_Sort_Context{state = state, values = values}
	sort.sort(q9_review_evidence_sort_interface(&ctx))
}

@(private) append_q9_candidate_row :: proc(payload: ^[dynamic]byte, semantic: ^Semantic_State, value: Membership_Entry) -> Error {
	if semantic == nil || value.until != 0 do return .Corruption
	triple, triple_found := triple_at(semantic, value.triple)
	if !triple_found do return .Corruption
	body: [24]byte
	put_u64_le(body[:], 0, value.graph)
	put_u64_le(body[:], 8, triple.subject)
	put_u64_le(body[:], 16, value.id)
	return append_record(payload, 0x85, body[:])
}

@(private) append_q9_evidence_link_row :: proc(payload: ^[dynamic]byte, value: Operational_Evidence_Link_Entry) -> Error {
	body: [16]byte
	put_u64_le(body[:], 0, value.membership)
	put_u64_le(body[:], 8, value.id)
	return append_record(payload, 0x86, body[:])
}

@(private) append_q9_review_member_row :: proc(payload: ^[dynamic]byte, value: Operational_Review_Member_Entry) -> Error {
	body: [16]byte
	put_u64_le(body[:], 0, value.membership)
	put_u64_le(body[:], 8, value.review)
	return append_record(payload, 0x87, body[:])
}

@(private) append_q9_review_evidence_row :: proc(payload: ^[dynamic]byte, value: Operational_Review_Evidence_Entry) -> Error {
	body: [16]byte
	put_u64_le(body[:], 0, value.evidence_link)
	put_u64_le(body[:], 8, value.review)
	return append_record(payload, 0x88, body[:])
}

// make_q9_index persists only the four read relationships proven necessary by
// P7.7. It is a digest-bound derivative of semantic Membership/Triple and the
// operational evidence/review ledger; it neither contains source text nor
// replaces either authority plane.
@(private) make_q9_index :: proc(semantic: ^Semantic_State, state: ^Operational_State, generation: u64, digest: [32]byte, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Operational_Index_Descriptor, error: Error) {
	if semantic == nil || state == nil do return nil, {}, .Invalid_Transaction
	payload := make([dynamic]byte)
	defer delete(payload)
	header := make_operational_index_header(.Q9_Candidate_Provenance, generation, digest)
	if error = append_record(&payload, 0x80, header[:]); error != .None do return
	memberships, links, review_members, review_evidence := make([dynamic]int), make([dynamic]int), make([dynamic]int), make([dynamic]int)
	defer delete(memberships)
	defer delete(links)
	defer delete(review_members)
	defer delete(review_evidence)
	for value, index in semantic.memberships do if value.until == 0 { if _, append_error := append(&memberships, index); append_error != nil { error = .Out_Of_Memory; return } }
	for index in 0..<len(state.evidence_links) do if _, append_error := append(&links, index); append_error != nil { error = .Out_Of_Memory; return }
	for index in 0..<len(state.review_members) do if _, append_error := append(&review_members, index); append_error != nil { error = .Out_Of_Memory; return }
	for index in 0..<len(state.review_evidence) do if _, append_error := append(&review_evidence, index); append_error != nil { error = .Out_Of_Memory; return }
	if error = sort_q9_candidate_membership_indices(semantic, &memberships); error != .None do return
	sort_q9_evidence_link_indices(state, &links)
	sort_q9_review_member_indices(state, &review_members)
	sort_q9_review_evidence_indices(state, &review_evidence)
	record_count := u32(1)
	for index in memberships { if error = append_q9_candidate_row(&payload, semantic, semantic.memberships[index]); error != .None do return; record_count += 1 }
	for index in links { if error = append_q9_evidence_link_row(&payload, state.evidence_links[index]); error != .None do return; record_count += 1 }
	for index in review_members { if error = append_q9_review_member_row(&payload, state.review_members[index]); error != .None do return; record_count += 1 }
	for index in review_evidence { if error = append_q9_review_evidence_row(&payload, state.review_evidence[index]); error != .None do return; record_count += 1 }
	bytes = make_object("ODINEXT1", .Operational_Index, id, generation, 1, u64(record_count), record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	descriptor = make_operational_index_descriptor(object, .Q9_Candidate_Provenance, generation, digest)
	return bytes, descriptor, .None
}

@(private) make_operational_index_objects :: proc(semantic: ^Semantic_State, state: ^Operational_State, generation: u64, digest: [32]byte) -> (objects: [dynamic]Operational_Index_Object, error: Error) {
	if semantic == nil || state == nil do return nil, .Invalid_Transaction
	objects = make([dynamic]Operational_Index_Object)
	q6_bytes, q6_descriptor, q6_error := make_q6_index(state, generation, digest, new_id())
	if q6_error != .None { destroy_operational_index_objects(&objects); return nil, q6_error }
	if _, append_error := append(&objects, Operational_Index_Object{bytes = q6_bytes, descriptor = q6_descriptor}); append_error != nil { delete(q6_bytes); destroy_operational_index_objects(&objects); return nil, .Out_Of_Memory }
	q7_bytes, q7_descriptor, q7_error := make_q7_index(state, generation, digest, new_id())
	if q7_error != .None { destroy_operational_index_objects(&objects); return nil, q7_error }
	if _, append_error := append(&objects, Operational_Index_Object{bytes = q7_bytes, descriptor = q7_descriptor}); append_error != nil { delete(q7_bytes); destroy_operational_index_objects(&objects); return nil, .Out_Of_Memory }
	q9_bytes, q9_descriptor, q9_error := make_q9_index(semantic, state, generation, digest, new_id())
	if q9_error != .None { destroy_operational_index_objects(&objects); return nil, q9_error }
	if _, append_error := append(&objects, Operational_Index_Object{bytes = q9_bytes, descriptor = q9_descriptor}); append_error != nil { delete(q9_bytes); destroy_operational_index_objects(&objects); return nil, .Out_Of_Memory }
	return objects, .None
}
