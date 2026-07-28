// In-memory representation of the S6 operational authority. It mirrors only
// immutable ledger facts; Q6/Q7 remain derived lookup layers and therefore do
// not become part of this state.
package native

import "core:strings"
import store_format "../format"

@(private) Operational_Document_Entry :: struct {
	id:         u64,
	digest:     [32]byte,
	byte_count: u64,
	from:       u64,
}

@(private) Operational_Locator_Entry :: struct { id, document, from: u64, locator: string }
@(private) Operational_Chunk_Entry :: struct { id, document: u64, ordinal: u32, digest: [32]byte, start, end, from: u64 }
@(private) Operational_Attempt_Entry :: struct { id, chunk: u64, profile: string, config_digest: [32]byte, candidate_graph, from: u64 }
@(private) Operational_Evidence_Link_Entry :: struct { id, evidence, membership, document, locator, chunk, attempt, from: u64 }
@(private) Operational_Review_Entry :: struct { id: u64, key: string, candidate_graph, canonical_graph: u64, action: u8, reviewed_at: string, from: u64 }
@(private) Operational_Review_Member_Entry :: struct { review, membership: u64 }
@(private) Operational_Review_Evidence_Entry :: struct { review, evidence_link: u64 }
@(private) Operational_Review_Canonical_Entry :: struct { review, membership: u64 }

@(private) Operational_State :: struct {
	documents:        [dynamic]Operational_Document_Entry,
	locators:         [dynamic]Operational_Locator_Entry,
	chunks:           [dynamic]Operational_Chunk_Entry,
	attempts:         [dynamic]Operational_Attempt_Entry,
	evidence_links:   [dynamic]Operational_Evidence_Link_Entry,
	reviews:          [dynamic]Operational_Review_Entry,
	review_members:   [dynamic]Operational_Review_Member_Entry,
	review_evidence:  [dynamic]Operational_Review_Evidence_Entry,
	review_canonical: [dynamic]Operational_Review_Canonical_Entry,
	owned:            [dynamic]string,
}

@(private) init_operational_state :: proc(state: ^Operational_State) -> Error {
	if state == nil do return .Invalid_Transaction
	state^ = {
		documents = make([dynamic]Operational_Document_Entry),
		locators = make([dynamic]Operational_Locator_Entry),
		chunks = make([dynamic]Operational_Chunk_Entry),
		attempts = make([dynamic]Operational_Attempt_Entry),
		evidence_links = make([dynamic]Operational_Evidence_Link_Entry),
		reviews = make([dynamic]Operational_Review_Entry),
		review_members = make([dynamic]Operational_Review_Member_Entry),
		review_evidence = make([dynamic]Operational_Review_Evidence_Entry),
		review_canonical = make([dynamic]Operational_Review_Canonical_Entry),
		owned = make([dynamic]string),
	}
	return .None
}

@(private) destroy_operational_state :: proc(state: ^Operational_State) {
	if state == nil do return
	for value in state.owned do delete(value)
	delete(state.owned)
	delete(state.review_canonical)
	delete(state.review_evidence)
	delete(state.review_members)
	delete(state.reviews)
	delete(state.evidence_links)
	delete(state.attempts)
	delete(state.chunks)
	delete(state.locators)
	delete(state.documents)
	state^ = {}
}

@(private) own_operational_string :: proc(state: ^Operational_State, value: string) -> (string, Error) {
	if len(value) == 0 do return "", .None
	owned, clone_error := strings.clone(value)
	if clone_error != nil do return "", .Out_Of_Memory
	if _, append_error := append(&state.owned, owned); append_error != nil { delete(owned); return "", .Out_Of_Memory }
	return owned, .None
}

@(private) clone_operational_state :: proc(source, destination: ^Operational_State) -> Error {
	if init_error := init_operational_state(destination); init_error != .None do return init_error
	for record in source.documents do if _, append_error := append(&destination.documents, record); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	for record in source.locators {
		locator, locator_error := own_operational_string(destination, record.locator)
		if locator_error != .None { destroy_operational_state(destination); return locator_error }
		if _, append_error := append(&destination.locators, Operational_Locator_Entry{id = record.id, document = record.document, from = record.from, locator = locator}); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	}
	for record in source.chunks do if _, append_error := append(&destination.chunks, record); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	for record in source.attempts {
		profile, profile_error := own_operational_string(destination, record.profile)
		if profile_error != .None { destroy_operational_state(destination); return profile_error }
		if _, append_error := append(&destination.attempts, Operational_Attempt_Entry{id = record.id, chunk = record.chunk, profile = profile, config_digest = record.config_digest, candidate_graph = record.candidate_graph, from = record.from}); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	}
	for record in source.evidence_links do if _, append_error := append(&destination.evidence_links, record); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	for record in source.reviews {
		key, key_error := own_operational_string(destination, record.key)
		if key_error != .None { destroy_operational_state(destination); return key_error }
		reviewed_at, reviewed_at_error := own_operational_string(destination, record.reviewed_at)
		if reviewed_at_error != .None { destroy_operational_state(destination); return reviewed_at_error }
		if _, append_error := append(&destination.reviews, Operational_Review_Entry{id = record.id, key = key, candidate_graph = record.candidate_graph, canonical_graph = record.canonical_graph, action = record.action, reviewed_at = reviewed_at, from = record.from}); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	}
	for record in source.review_members do if _, append_error := append(&destination.review_members, record); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	for record in source.review_evidence do if _, append_error := append(&destination.review_evidence, record); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	for record in source.review_canonical do if _, append_error := append(&destination.review_canonical, record); append_error != nil { destroy_operational_state(destination); return .Out_Of_Memory }
	return .None
}

@(private) operational_high_waters :: proc(state: ^Operational_State) -> store_format.Operational_High_Waters {
	return {
		Next_Document = u64(len(state.documents) + 1),
		Next_Locator = u64(len(state.locators) + 1),
		Next_Chunk = u64(len(state.chunks) + 1),
		Next_Attempt = u64(len(state.attempts) + 1),
		Next_Evidence_Link = u64(len(state.evidence_links) + 1),
		Next_Review = u64(len(state.reviews) + 1),
	}
}

@(private) operational_record_phase :: proc(record_type: u8) -> int {
	switch record_type {
	case 0x29: return 0
	case 0x20: return 1
	case 0x21: return 2
	case 0x22: return 3
	case 0x23: return 4
	case 0x24: return 5
	case 0x25: return 6
	case 0x26: return 7
	case 0x27: return 8
	case 0x28: return 9
	}
	return -1
}

@(private) operational_field :: proc(state: ^Operational_State, body: []byte, position: ^int) -> (string, Error) {
	value, field_ok := read_field_string(body, position, 8 * 1024 * 1024)
	if !field_ok do return "", .Corruption
	return own_operational_string(state, value)
}

@(private) append_loaded_operational_document :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 56 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	digest: [32]byte
	copy(digest[:], body[8:40])
	byte_count, byte_count_ok := read_u64_le(body, 40)
	from, from_ok := read_u64_le(body, 48)
	if !id_ok || !byte_count_ok || !from_ok || id != u64(len(state.documents) + 1) do return .Corruption
	if _, append_error := append(&state.documents, Operational_Document_Entry{id = id, digest = digest, byte_count = byte_count, from = from}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_operational_locator :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) < 28 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	document, document_ok := read_u64_le(body, 8)
	from, from_ok := read_u64_le(body, 16)
	position := 24
	locator, locator_error := operational_field(state, body, &position)
	if !id_ok || !document_ok || !from_ok || locator_error != .None || position != len(body) || id != u64(len(state.locators) + 1) do return locator_error != .None ? locator_error : .Corruption
	if _, append_error := append(&state.locators, Operational_Locator_Entry{id = id, document = document, from = from, locator = locator}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_operational_chunk :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 80 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	document, document_ok := read_u64_le(body, 8)
	ordinal, ordinal_ok := read_u32_le(body, 16)
	digest: [32]byte
	copy(digest[:], body[24:56])
	start, start_ok := read_u64_le(body, 56)
	end, end_ok := read_u64_le(body, 64)
	from, from_ok := read_u64_le(body, 72)
	if !id_ok || !document_ok || !ordinal_ok || !start_ok || !end_ok || !from_ok || id != u64(len(state.chunks) + 1) do return .Corruption
	if _, append_error := append(&state.chunks, Operational_Chunk_Entry{id = id, document = document, ordinal = ordinal, digest = digest, start = start, end = end, from = from}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_operational_attempt :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) < 68 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	candidate_graph, graph_ok := read_u64_le(body, 16)
	from, from_ok := read_u64_le(body, 24)
	config_digest: [32]byte
	copy(config_digest[:], body[32:64])
	position := 64
	profile, profile_error := operational_field(state, body, &position)
	if !id_ok || !chunk_ok || !graph_ok || !from_ok || profile_error != .None || position != len(body) || id != u64(len(state.attempts) + 1) do return profile_error != .None ? profile_error : .Corruption
	if _, append_error := append(&state.attempts, Operational_Attempt_Entry{id = id, chunk = chunk, profile = profile, config_digest = config_digest, candidate_graph = candidate_graph, from = from}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_operational_link :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 64 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	evidence, evidence_ok := read_u64_le(body, 8)
	membership, membership_ok := read_u64_le(body, 16)
	document, document_ok := read_u64_le(body, 24)
	locator, locator_ok := read_u64_le(body, 32)
	chunk, chunk_ok := read_u64_le(body, 40)
	attempt, attempt_ok := read_u64_le(body, 48)
	from, from_ok := read_u64_le(body, 56)
	if !id_ok || !evidence_ok || !membership_ok || !document_ok || !locator_ok || !chunk_ok || !attempt_ok || !from_ok || id != u64(len(state.evidence_links) + 1) do return .Corruption
	if _, append_error := append(&state.evidence_links, Operational_Evidence_Link_Entry{id = id, evidence = evidence, membership = membership, document = document, locator = locator, chunk = chunk, attempt = attempt, from = from}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_operational_review :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) < 48 do return .Corruption
	id, id_ok := read_u64_le(body, 0)
	candidate_graph, candidate_ok := read_u64_le(body, 8)
	canonical_graph, canonical_ok := read_u64_le(body, 16)
	action := body[24]
	from, from_ok := read_u64_le(body, 32)
	position := 40
	reviewed_at, reviewed_at_error := operational_field(state, body, &position)
	key, key_error := operational_field(state, body, &position)
	if !id_ok || !candidate_ok || !canonical_ok || !from_ok || reviewed_at_error != .None || key_error != .None || position != len(body) || id != u64(len(state.reviews) + 1) do return reviewed_at_error != .None ? reviewed_at_error : (key_error != .None ? key_error : .Corruption)
	if _, append_error := append(&state.reviews, Operational_Review_Entry{id = id, key = key, candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = action, reviewed_at = reviewed_at, from = from}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_operational_review_link :: proc(state: ^Operational_State, record_type: u8, body: []byte) -> Error {
	if len(body) != 16 do return .Corruption
	review, review_ok := read_u64_le(body, 0)
	target, target_ok := read_u64_le(body, 8)
	if !review_ok || !target_ok do return .Corruption
	switch record_type {
	case 0x26:
		if _, append_error := append(&state.review_members, Operational_Review_Member_Entry{review = review, membership = target}); append_error != nil do return .Out_Of_Memory
	case 0x27:
		if _, append_error := append(&state.review_evidence, Operational_Review_Evidence_Entry{review = review, evidence_link = target}); append_error != nil do return .Out_Of_Memory
	case 0x28:
		if _, append_error := append(&state.review_canonical, Operational_Review_Canonical_Entry{review = review, membership = target}); append_error != nil do return .Out_Of_Memory
	case: return .Corruption
	}
	return .None
}

@(private) load_operational_extent :: proc(state: ^Operational_State, data: []byte, generation: u64, require_anchor: bool) -> Error {
	if _, parse_error := store_format.parse_extent(data); parse_error != .None do return format_error(parse_error)
	if len(data) < store_format.OBJECT_HEADER_BYTES do return .Corruption
	kind_raw := u16(data[10]) | u16(data[11]) << 8
	object_generation, generation_ok := read_u64_le(data, 32)
	record_count, count_ok := read_u32_le(data, 56)
	payload_bytes, payload_ok := read_u64_le(data, 64)
	if !generation_ok || !count_ok || !payload_ok || object_generation > generation || (require_anchor && kind_raw != u16(store_format.Object_Kind.Operational_Checkpoint)) || (!require_anchor && kind_raw != u16(store_format.Object_Kind.Operational_Delta)) || payload_bytes > u64(len(data) - store_format.OBJECT_HEADER_BYTES) do return .Corruption
	payload := data[store_format.OBJECT_HEADER_BYTES:store_format.OBJECT_HEADER_BYTES + int(payload_bytes)]
	position, decoded_count, phase := 0, u32(0), -1
	first := true
	for {
		record_type, body, present, record_error := next_semantic_record(payload, &position)
		if record_error != .None do return record_error
		if !present do break
		current_phase := operational_record_phase(record_type)
		if current_phase < 0 || current_phase < phase || (first && require_anchor && record_type != 0x29) || (!first && record_type == 0x29) || (!require_anchor && record_type == 0x29) do return .Corruption
		phase = current_phase
		apply_error: Error
		switch record_type {
		case 0x29:
			anchor_generation, anchor_ok := read_u64_le(body, 0)
			if len(body) != 8 || !anchor_ok || anchor_generation != object_generation do return .Corruption
		case 0x20: apply_error = append_loaded_operational_document(state, body)
		case 0x21: apply_error = append_loaded_operational_locator(state, body)
		case 0x22: apply_error = append_loaded_operational_chunk(state, body)
		case 0x23: apply_error = append_loaded_operational_attempt(state, body)
		case 0x24: apply_error = append_loaded_operational_link(state, body)
		case 0x25: apply_error = append_loaded_operational_review(state, body)
		case 0x26, 0x27, 0x28: apply_error = append_loaded_operational_review_link(state, record_type, body)
		}
		if apply_error != .None do return apply_error
		if decoded_count == max(u32) do return .Corruption
		decoded_count += 1
		first = false
	}
	return decoded_count == record_count && position == len(payload) && !first ? .None : .Corruption
}

// load_operational_closure runs only after format.verify_operational_container
// has proved the semantic cross-links, digest, and derived indexes. It owns
// the native strings and records needed by later Snapshot/API paths.
@(private) load_operational_closure :: proc(state: ^Operational_State, inputs: []store_format.Extent_Input, info: store_format.Operational_Manifest_Info) -> Error {
	if len(inputs) == 0 do return .Corruption
	if init_error := init_operational_state(state); init_error != .None do return init_error
	for input, index in inputs {
		if load_error := load_operational_extent(state, input.bytes, info.Generation, index == 0); load_error != .None { destroy_operational_state(state); return load_error }
	}
	highs := operational_high_waters(state)
	if highs.Next_Document != info.Next_Document || highs.Next_Locator != info.Next_Locator || highs.Next_Chunk != info.Next_Chunk || highs.Next_Attempt != info.Next_Attempt || highs.Next_Evidence_Link != info.Next_Evidence_Link || highs.Next_Review != info.Next_Review {
		destroy_operational_state(state)
		return .Corruption
	}
	return .None
}

// load_verified_operational_closure copies the verified operational authority
// into native-owned records without parsing its immutable extents a second
// time. Q6/Q7 remain independently decoded from their persisted index bytes.
@(private) load_verified_operational_closure :: proc(state: ^Operational_State, closure: ^store_format.Verified_Operational_Closure, info: store_format.Operational_Manifest_Info) -> Error {
	if state == nil do return .Invalid_Transaction
	generation, _, _, _, closure_error := store_format.verified_operational_closure_info(closure)
	if closure_error != .None || generation != info.Generation do return .Corruption
	counts, counts_error := store_format.verified_operational_counts(closure)
	if counts_error != .None || info.Next_Document != counts.Documents + 1 || info.Next_Locator != counts.Locators + 1 ||
		info.Next_Chunk != counts.Chunks + 1 || info.Next_Attempt != counts.Attempts + 1 ||
		info.Next_Evidence_Link != counts.Evidence_Links + 1 || info.Next_Review != counts.Reviews + 1 {
		return .Corruption
	}
	if init_error := init_operational_state(state); init_error != .None do return init_error
	completed := false
	defer if !completed do destroy_operational_state(state)
	for id in u64(1)..<counts.Documents + 1 {
		value, value_error := store_format.verified_operational_document(closure, id)
		if value_error != .None || value.ID != id do return .Corruption
		if _, append_error := append(&state.documents, Operational_Document_Entry{id = value.ID, digest = value.Digest, byte_count = value.Byte_Count, from = value.From}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Locators + 1 {
		value, value_error := store_format.verified_operational_locator(closure, id)
		if value_error != .None || value.ID != id || len(value.Locator) == 0 do return .Corruption
		locator, locator_error := own_operational_string(state, string(value.Locator))
		if locator_error != .None do return locator_error
		if _, append_error := append(&state.locators, Operational_Locator_Entry{id = value.ID, document = value.Document, from = value.From, locator = locator}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Chunks + 1 {
		value, value_error := store_format.verified_operational_chunk(closure, id)
		if value_error != .None || value.ID != id do return .Corruption
		if _, append_error := append(&state.chunks, Operational_Chunk_Entry{id = value.ID, document = value.Document, ordinal = value.Ordinal, digest = value.Digest, start = value.Start, end = value.End, from = value.From}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Attempts + 1 {
		value, value_error := store_format.verified_operational_attempt(closure, id)
		if value_error != .None || value.ID != id || len(value.Profile) == 0 do return .Corruption
		profile, profile_error := own_operational_string(state, string(value.Profile))
		if profile_error != .None do return profile_error
		if _, append_error := append(&state.attempts, Operational_Attempt_Entry{id = value.ID, chunk = value.Chunk, profile = profile, config_digest = value.Config_Digest, candidate_graph = value.Candidate_Graph, from = value.From}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Evidence_Links + 1 {
		value, value_error := store_format.verified_operational_evidence_link(closure, id)
		if value_error != .None || value.ID != id do return .Corruption
		if _, append_error := append(&state.evidence_links, Operational_Evidence_Link_Entry{id = value.ID, evidence = value.Evidence, membership = value.Membership, document = value.Document, locator = value.Locator, chunk = value.Chunk, attempt = value.Attempt, from = value.From}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Reviews + 1 {
		value, value_error := store_format.verified_operational_review(closure, id)
		if value_error != .None || value.ID != id || len(value.Key) == 0 || len(value.Reviewed_At) == 0 do return .Corruption
		key, key_error := own_operational_string(state, string(value.Key))
		if key_error != .None do return key_error
		reviewed_at, reviewed_at_error := own_operational_string(state, string(value.Reviewed_At))
		if reviewed_at_error != .None do return reviewed_at_error
		if _, append_error := append(&state.reviews, Operational_Review_Entry{id = value.ID, key = key, candidate_graph = value.Candidate_Graph, canonical_graph = value.Canonical_Graph, action = value.Action, reviewed_at = reviewed_at, from = value.From}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Review_Members + 1 {
		value, value_error := store_format.verified_operational_review_membership(closure, id)
		if value_error != .None do return .Corruption
		if _, append_error := append(&state.review_members, Operational_Review_Member_Entry{review = value.Review, membership = value.Membership}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Review_Evidence + 1 {
		value, value_error := store_format.verified_operational_review_evidence(closure, id)
		if value_error != .None do return .Corruption
		if _, append_error := append(&state.review_evidence, Operational_Review_Evidence_Entry{review = value.Review, evidence_link = value.Evidence_Link}); append_error != nil do return .Out_Of_Memory
	}
	for id in u64(1)..<counts.Review_Canonical + 1 {
		value, value_error := store_format.verified_operational_review_canonical(closure, id)
		if value_error != .None do return .Corruption
		if _, append_error := append(&state.review_canonical, Operational_Review_Canonical_Entry{review = value.Review, membership = value.Membership}); append_error != nil do return .Out_Of_Memory
	}
	completed = true
	return .None
}
