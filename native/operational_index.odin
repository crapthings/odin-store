// Decoded, immutable views of the persisted S6 operational indexes. These are not
// rebuilt from Operational_State: the loader consumes the already verified
// Q6/Q7 extent bytes and retains only the rows needed by narrow Snapshot
// queries.
package native

import "core:strings"
import store_format "../format"

@(private) Q6_Document_Index_Row :: struct { document: u64, digest: [32]byte }
@(private) Q6_Chunk_Index_Row :: struct { document, chunk: u64, ordinal: u32 }
@(private) Q6_Attempt_Index_Row :: struct { document, chunk, attempt: u64 }
@(private) Q7_Attempt_Index_Row :: struct { attempt, chunk: u64, profile: string, config_digest: [32]byte }
@(private) Q9_Candidate_Index_Row :: struct { graph, subject, membership: u64 }
@(private) Q9_Evidence_Link_Index_Row :: struct { membership, evidence_link: u64 }
@(private) Q9_Review_Membership_Index_Row :: struct { membership, review: u64 }
@(private) Q9_Review_Evidence_Index_Row :: struct { evidence_link, review: u64 }
@(private) Q9_Review_Key :: struct { review, target: u64 }

@(private) Operational_Query_Indexes :: struct {
	q6_documents: [dynamic]Q6_Document_Index_Row,
	q6_chunks:    [dynamic]Q6_Chunk_Index_Row,
	q6_attempts:  [dynamic]Q6_Attempt_Index_Row,
	q7_attempts:  [dynamic]Q7_Attempt_Index_Row,
	q9_candidates: [dynamic]Q9_Candidate_Index_Row,
	q9_evidence_links: [dynamic]Q9_Evidence_Link_Index_Row,
	q9_review_members: [dynamic]Q9_Review_Membership_Index_Row,
	q9_review_evidence: [dynamic]Q9_Review_Evidence_Index_Row,
	owned:         [dynamic]string,
	has_q9:        bool,
	valid:         bool,
}

@(private) init_operational_query_indexes :: proc(indexes: ^Operational_Query_Indexes) -> Error {
	if indexes == nil do return .Invalid_Transaction
	indexes^ = {
		q6_documents = make([dynamic]Q6_Document_Index_Row),
		q6_chunks = make([dynamic]Q6_Chunk_Index_Row),
		q6_attempts = make([dynamic]Q6_Attempt_Index_Row),
		q7_attempts = make([dynamic]Q7_Attempt_Index_Row),
		q9_candidates = make([dynamic]Q9_Candidate_Index_Row),
		q9_evidence_links = make([dynamic]Q9_Evidence_Link_Index_Row),
		q9_review_members = make([dynamic]Q9_Review_Membership_Index_Row),
		q9_review_evidence = make([dynamic]Q9_Review_Evidence_Index_Row),
		owned = make([dynamic]string),
	}
	return .None
}

@(private) destroy_operational_query_indexes :: proc(indexes: ^Operational_Query_Indexes) {
	if indexes == nil do return
	for value in indexes.owned do delete(value)
	delete(indexes.owned)
	delete(indexes.q9_review_evidence)
	delete(indexes.q9_review_members)
	delete(indexes.q9_evidence_links)
	delete(indexes.q9_candidates)
	delete(indexes.q7_attempts)
	delete(indexes.q6_attempts)
	delete(indexes.q6_chunks)
	delete(indexes.q6_documents)
	indexes^ = {}
}

@(private) own_operational_index_string :: proc(indexes: ^Operational_Query_Indexes, value: string) -> (string, Error) {
	if len(value) == 0 do return "", .None
	owned, clone_error := strings.clone(value)
	if clone_error != nil do return "", .Out_Of_Memory
	if _, append_error := append(&indexes.owned, owned); append_error != nil { delete(owned); return "", .Out_Of_Memory }
	return owned, .None
}

@(private) clone_operational_query_indexes :: proc(source, destination: ^Operational_Query_Indexes) -> Error {
	if init_error := init_operational_query_indexes(destination); init_error != .None do return init_error
	for row in source.q6_documents do if _, append_error := append(&destination.q6_documents, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	for row in source.q6_chunks do if _, append_error := append(&destination.q6_chunks, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	for row in source.q6_attempts do if _, append_error := append(&destination.q6_attempts, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	for row in source.q7_attempts {
		profile, profile_error := own_operational_index_string(destination, row.profile)
		if profile_error != .None { destroy_operational_query_indexes(destination); return profile_error }
		if _, append_error := append(&destination.q7_attempts, Q7_Attempt_Index_Row{attempt = row.attempt, chunk = row.chunk, profile = profile, config_digest = row.config_digest}); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	}
	for row in source.q9_candidates do if _, append_error := append(&destination.q9_candidates, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	for row in source.q9_evidence_links do if _, append_error := append(&destination.q9_evidence_links, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	for row in source.q9_review_members do if _, append_error := append(&destination.q9_review_members, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	for row in source.q9_review_evidence do if _, append_error := append(&destination.q9_review_evidence, row); append_error != nil { destroy_operational_query_indexes(destination); return .Out_Of_Memory }
	destination.has_q9 = source.has_q9
	destination.valid = source.valid
	return .None
}

@(private) all_zero_bytes :: proc(data: []byte) -> bool {
	for value in data do if value != 0 do return false
	return true
}

@(private) parse_operational_index_payload :: proc(data: []byte, descriptor: store_format.Operational_Index_Descriptor, expected_kind: store_format.Operational_Index_Kind, generation: u64, digest: [32]byte) -> (payload: []byte, record_count: u32, error: Error) {
	if descriptor.Kind != expected_kind || descriptor.Format_Version != 1 || descriptor.Source_Generation != generation || !digest_equal(descriptor.Operational_Digest, digest) do return nil, 0, .Corruption
	if _, parse_error := store_format.parse_extent(data); parse_error != .None do return nil, 0, format_error(parse_error)
	if len(data) < store_format.OBJECT_HEADER_BYTES do return nil, 0, .Corruption
	kind := u16(data[10]) | u16(data[11]) << 8
	object_generation, generation_ok := read_u64_le(data, 32)
	parsed_count, count_ok := read_u32_le(data, 56)
	record_count = parsed_count
	payload_bytes, payload_ok := read_u64_le(data, 64)
	object_id: [16]byte
	copy(object_id[:], data[16:32])
	if kind != u16(store_format.Object_Kind.Operational_Index) || !generation_ok || !count_ok || !payload_ok || object_generation != generation || !id_equal(object_id, descriptor.Extent.ID) || descriptor.Extent.Kind != .Operational_Index || descriptor.Extent.Generation != generation || descriptor.Extent.Record_Count != record_count || payload_bytes > u64(len(data) - store_format.OBJECT_HEADER_BYTES) do return nil, 0, .Corruption
	return data[store_format.OBJECT_HEADER_BYTES:store_format.OBJECT_HEADER_BYTES + int(payload_bytes)], record_count, .None
}

@(private) parse_operational_index_header :: proc(body: []byte, expected_kind: store_format.Operational_Index_Kind, generation: u64, digest: [32]byte) -> Error {
	if len(body) != 48 || !all_zero_bytes(body[4:8]) do return .Corruption
	kind := u16(body[0]) | u16(body[1]) << 8
	version := u16(body[2]) | u16(body[3]) << 8
	source_generation, generation_ok := read_u64_le(body, 8)
	stored_digest: [32]byte
	copy(stored_digest[:], body[16:48])
	if kind != u16(expected_kind) || version != 1 || !generation_ok || source_generation != generation || !digest_equal(stored_digest, digest) do return .Corruption
	return .None
}

@(private) append_loaded_q6_document :: proc(indexes: ^Operational_Query_Indexes, state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 40 do return .Corruption
	document, document_ok := read_u64_le(body, 0)
	digest: [32]byte
	copy(digest[:], body[8:40])
	authority, found := operational_document_at(state, document)
	if !document_ok || !found || !digest_equal(authority.digest, digest) do return .Corruption
	if _, append_error := append(&indexes.q6_documents, Q6_Document_Index_Row{document = document, digest = digest}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_q6_chunk :: proc(indexes: ^Operational_Query_Indexes, state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 24 || !all_zero_bytes(body[20:24]) do return .Corruption
	document, document_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	ordinal, ordinal_ok := read_u32_le(body, 16)
	authority, found := operational_chunk_at(state, chunk)
	if !document_ok || !chunk_ok || !ordinal_ok || !found || authority.document != document || authority.ordinal != ordinal do return .Corruption
	if _, append_error := append(&indexes.q6_chunks, Q6_Chunk_Index_Row{document = document, chunk = chunk, ordinal = ordinal}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_q6_attempt :: proc(indexes: ^Operational_Query_Indexes, state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 24 do return .Corruption
	document, document_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	attempt, attempt_ok := read_u64_le(body, 16)
	attempt_authority, attempt_found := operational_attempt_for(state, attempt)
	chunk_authority, chunk_found := operational_chunk_at(state, chunk)
	if !document_ok || !chunk_ok || !attempt_ok || !attempt_found || !chunk_found || attempt_authority.chunk != chunk || chunk_authority.document != document do return .Corruption
	if _, append_error := append(&indexes.q6_attempts, Q6_Attempt_Index_Row{document = document, chunk = chunk, attempt = attempt}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_loaded_q7_attempt :: proc(indexes: ^Operational_Query_Indexes, state: ^Operational_State, body: []byte) -> Error {
	if len(body) < 52 do return .Corruption
	attempt, attempt_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	config_digest: [32]byte
	copy(config_digest[:], body[16:48])
	position := 48
	profile, profile_ok := read_field_string(body, &position, 8 * 1024 * 1024)
	authority, found := operational_attempt_for(state, attempt)
	if !attempt_ok || !chunk_ok || !profile_ok || position != len(body) || len(profile) == 0 || !found || authority.chunk != chunk || authority.profile != profile || !digest_equal(authority.config_digest, config_digest) do return .Corruption
	owned_profile, own_error := own_operational_index_string(indexes, profile)
	if own_error != .None do return own_error
	if _, append_error := append(&indexes.q7_attempts, Q7_Attempt_Index_Row{attempt = attempt, chunk = chunk, profile = owned_profile, config_digest = config_digest}); append_error != nil do return .Out_Of_Memory
	return .None
}

@(private) load_q6_index :: proc(indexes: ^Operational_Query_Indexes, state: ^Operational_State, data: []byte, descriptor: store_format.Operational_Index_Descriptor, generation: u64, digest: [32]byte) -> Error {
	payload, record_count, payload_error := parse_operational_index_payload(data, descriptor, .Q6_Document, generation, digest)
	if payload_error != .None do return payload_error
	position, decoded_count, phase := 0, u32(0), -1
	first := true
	for {
		record_type, body, present, record_error := next_semantic_record(payload, &position)
		if record_error != .None do return record_error
		if !present do break
		current_phase := record_type == 0x80 ? 0 : (record_type == 0x81 ? 1 : (record_type == 0x82 ? 2 : (record_type == 0x83 ? 3 : -1)))
		if current_phase < 0 || current_phase < phase || (first && record_type != 0x80) || (!first && record_type == 0x80) do return .Corruption
		phase = current_phase
		row_error: Error
		switch record_type {
		case 0x80: row_error = parse_operational_index_header(body, .Q6_Document, generation, digest)
		case 0x81: row_error = append_loaded_q6_document(indexes, state, body)
		case 0x82: row_error = append_loaded_q6_chunk(indexes, state, body)
		case 0x83: row_error = append_loaded_q6_attempt(indexes, state, body)
		}
		if row_error != .None do return row_error
		if decoded_count == max(u32) do return .Corruption
		decoded_count += 1
		first = false
	}
	return decoded_count == record_count && position == len(payload) && !first ? .None : .Corruption
}

@(private) load_q7_index :: proc(indexes: ^Operational_Query_Indexes, state: ^Operational_State, data: []byte, descriptor: store_format.Operational_Index_Descriptor, generation: u64, digest: [32]byte) -> Error {
	payload, record_count, payload_error := parse_operational_index_payload(data, descriptor, .Q7_Attempt, generation, digest)
	if payload_error != .None do return payload_error
	position, decoded_count := 0, u32(0)
	first := true
	for {
		record_type, body, present, record_error := next_semantic_record(payload, &position)
		if record_error != .None do return record_error
		if !present do break
		if (first && record_type != 0x80) || (!first && record_type != 0x84) do return .Corruption
		row_error := record_type == 0x80 ? parse_operational_index_header(body, .Q7_Attempt, generation, digest) : append_loaded_q7_attempt(indexes, state, body)
		if row_error != .None do return row_error
		if decoded_count == max(u32) do return .Corruption
		decoded_count += 1
		first = false
	}
	return decoded_count == record_count && position == len(payload) && !first ? .None : .Corruption
}

@(private) q9_candidate_before :: proc(left, right: Q9_Candidate_Index_Row) -> bool {
	if left.graph != right.graph do return left.graph < right.graph
	if left.subject != right.subject do return left.subject < right.subject
	return left.membership < right.membership
}

@(private) q9_evidence_link_before :: proc(left, right: Q9_Evidence_Link_Index_Row) -> bool {
	if left.membership != right.membership do return left.membership < right.membership
	return left.evidence_link < right.evidence_link
}

@(private) q9_review_membership_before :: proc(left, right: Q9_Review_Membership_Index_Row) -> bool {
	if left.membership != right.membership do return left.membership < right.membership
	return left.review < right.review
}

@(private) q9_review_evidence_before :: proc(left, right: Q9_Review_Evidence_Index_Row) -> bool {
	if left.evidence_link != right.evidence_link do return left.evidence_link < right.evidence_link
	return left.review < right.review
}

@(private) q9_review_exists :: proc(state: ^Operational_State, review: u64) -> bool {
	return state != nil && review != 0 && review <= u64(len(state.reviews)) && state.reviews[int(review - 1)].id == review
}

// load_q9_index decodes the already independently verified Q9 bytes into
// sorted immutable rows. It repeats authority/coverage checks so a proposed
// local commit cannot retain a malformed Q9 even before a fresh process open.
@(private) load_q9_index :: proc(indexes: ^Operational_Query_Indexes, semantic: ^Semantic_State, state: ^Operational_State, data: []byte, descriptor: store_format.Operational_Index_Descriptor, generation: u64, digest: [32]byte) -> Error {
	if indexes == nil || semantic == nil || state == nil do return .Invalid_Transaction
	payload, record_count, payload_error := parse_operational_index_payload(data, descriptor, .Q9_Candidate_Provenance, generation, digest)
	if payload_error != .None do return payload_error
	position, decoded_count := 0, u32(0)
	record_type, body, present, first_error := next_semantic_record(payload, &position)
	if first_error != .None || !present || record_type != 0x80 do return .Corruption
	if header_error := parse_operational_index_header(body, .Q9_Candidate_Provenance, generation, digest); header_error != .None do return header_error
	decoded_count = 1
	row_error: Error
	candidate_seen := make([]bool, len(semantic.memberships))
	defer delete(candidate_seen)
	link_seen := make([]bool, len(state.evidence_links))
	defer delete(link_seen)
	review_member_seen := make(map[Q9_Review_Key]bool)
	defer delete(review_member_seen)
	review_evidence_seen := make(map[Q9_Review_Key]bool)
	defer delete(review_evidence_seen)
	candidate_count, link_count, review_member_count, review_evidence_count := 0, 0, 0, 0
	previous_candidate: Q9_Candidate_Index_Row
	previous_link: Q9_Evidence_Link_Index_Row
	previous_review_member: Q9_Review_Membership_Index_Row
	previous_review_evidence: Q9_Review_Evidence_Index_Row
	has_previous_candidate, has_previous_link, has_previous_review_member, has_previous_review_evidence := false, false, false, false
	phase := 0
	for {
		record_type, body, present, row_error = next_semantic_record(payload, &position)
		if row_error != .None do return row_error
		if !present do break
		current_phase: int
		switch record_type {
		case 0x85: current_phase = 1
		case 0x86: current_phase = 2
		case 0x87: current_phase = 3
		case 0x88: current_phase = 4
		case: return .Corruption
		}
		if current_phase < phase do return .Corruption
		phase = current_phase
		switch record_type {
		case 0x85:
			if len(body) != 24 do return .Corruption
			graph, graph_ok := read_u64_le(body, 0)
			subject, subject_ok := read_u64_le(body, 8)
			membership_id, membership_ok := read_u64_le(body, 16)
			membership, membership_found := membership_at(semantic, membership_id)
			triple: Triple_Entry
			triple_found := false
			if membership_found do triple, triple_found = triple_at(semantic, membership.triple)
			row := Q9_Candidate_Index_Row{graph = graph, subject = subject, membership = membership_id}
			if !graph_ok || !subject_ok || !membership_ok || !membership_found || !triple_found || membership.until != 0 || membership.graph != graph || triple.subject != subject ||
				candidate_seen[int(membership_id - 1)] || (has_previous_candidate && !q9_candidate_before(previous_candidate, row)) {
				return .Corruption
			}
			if _, append_error := append(&indexes.q9_candidates, row); append_error != nil do return .Out_Of_Memory
			candidate_seen[int(membership_id - 1)] = true
			previous_candidate, has_previous_candidate = row, true
			candidate_count += 1
		case 0x86:
			if len(body) != 16 do return .Corruption
			membership, membership_ok := read_u64_le(body, 0)
			link_id, link_ok := read_u64_le(body, 8)
			link, link_found := operational_link_for(state, link_id)
			row := Q9_Evidence_Link_Index_Row{membership = membership, evidence_link = link_id}
			if !membership_ok || !link_ok || !link_found || link.membership != membership || link_seen[int(link_id - 1)] ||
				(has_previous_link && !q9_evidence_link_before(previous_link, row)) {
				return .Corruption
			}
			if _, append_error := append(&indexes.q9_evidence_links, row); append_error != nil do return .Out_Of_Memory
			link_seen[int(link_id - 1)] = true
			previous_link, has_previous_link = row, true
			link_count += 1
		case 0x87:
			if len(body) != 16 do return .Corruption
			membership, membership_ok := read_u64_le(body, 0)
			review, review_ok := read_u64_le(body, 8)
			if _, membership_found := membership_at(semantic, membership); !membership_found do return .Corruption
			key := Q9_Review_Key{review = review, target = membership}
			row := Q9_Review_Membership_Index_Row{membership = membership, review = review}
			if !membership_ok || !review_ok || !q9_review_exists(state, review) || !operational_review_has_member(state, review, membership) || review_member_seen[key] ||
				(has_previous_review_member && !q9_review_membership_before(previous_review_member, row)) {
				return .Corruption
			}
			if _, append_error := append(&indexes.q9_review_members, row); append_error != nil do return .Out_Of_Memory
			review_member_seen[key] = true
			previous_review_member, has_previous_review_member = row, true
			review_member_count += 1
		case 0x88:
			if len(body) != 16 do return .Corruption
			link_id, link_ok := read_u64_le(body, 0)
			review, review_ok := read_u64_le(body, 8)
			if _, link_found := operational_link_for(state, link_id); !link_found do return .Corruption
			key := Q9_Review_Key{review = review, target = link_id}
			row := Q9_Review_Evidence_Index_Row{evidence_link = link_id, review = review}
			if !link_ok || !review_ok || !q9_review_exists(state, review) || !operational_review_has_evidence(state, review, link_id) || review_evidence_seen[key] ||
				(has_previous_review_evidence && !q9_review_evidence_before(previous_review_evidence, row)) {
				return .Corruption
			}
			if _, append_error := append(&indexes.q9_review_evidence, row); append_error != nil do return .Out_Of_Memory
			review_evidence_seen[key] = true
			previous_review_evidence, has_previous_review_evidence = row, true
			review_evidence_count += 1
		}
		if decoded_count == max(u32) do return .Corruption
		decoded_count += 1
	}
	active_candidates := 0
	for membership in semantic.memberships do if membership.until == 0 do active_candidates += 1
	if decoded_count != record_count || position != len(payload) || candidate_count != active_candidates || link_count != len(state.evidence_links) ||
		review_member_count != len(state.review_members) || review_evidence_count != len(state.review_evidence) {
		return .Corruption
	}
	indexes.has_q9 = true
	return .None
}

// load_operational_query_indexes takes the exact bytes already accepted by
// verify_operational_container. It deliberately does not derive Q6/Q7 from
// the checkpoint state, so the query API below remains a consumer of the
// persisted index contract.
@(private) load_operational_query_indexes :: proc(indexes: ^Operational_Query_Indexes, semantic: ^Semantic_State, state: ^Operational_State, descriptors: []store_format.Operational_Index_Descriptor, inputs: []store_format.Extent_Input, generation: u64, digest: [32]byte) -> Error {
	if (len(descriptors) != 2 && len(descriptors) != 3) || len(inputs) != len(descriptors) || semantic == nil || state == nil || descriptors[0].Kind != .Q6_Document || descriptors[1].Kind != .Q7_Attempt do return .Corruption
	if len(descriptors) == 3 && descriptors[2].Kind != .Q9_Candidate_Provenance do return .Corruption
	if init_error := init_operational_query_indexes(indexes); init_error != .None do return init_error
	if q6_error := load_q6_index(indexes, state, inputs[0].bytes, descriptors[0], generation, digest); q6_error != .None { destroy_operational_query_indexes(indexes); return q6_error }
	if q7_error := load_q7_index(indexes, state, inputs[1].bytes, descriptors[1], generation, digest); q7_error != .None { destroy_operational_query_indexes(indexes); return q7_error }
	if len(descriptors) == 3 {
		if q9_error := load_q9_index(indexes, semantic, state, inputs[2].bytes, descriptors[2], generation, digest); q9_error != .None { destroy_operational_query_indexes(indexes); return q9_error }
	}
	indexes.valid = true
	return .None
}

// Operational_Document_Attempt is one Q6 result. IDs are native opaque
// handles; callers should retain them only as inputs to the matching native
// operational APIs within the same container lineage.
Operational_Document_Attempt :: struct {
	Document:      u64,
	Chunk:         u64,
	Chunk_Ordinal: u32,
	Attempt:       u64,
}

Operational_Document_Attempt_Sink :: #type proc(value: Operational_Document_Attempt, user_data: rawptr) -> bool

Operational_Query_Statistics :: struct { Candidates, Emitted: u64, Stopped: bool }

// q6_document_attempts streams attempts for one immutable document digest
// directly from decoded Q6 rows. The digest, rather than a local ID, is the
// stable document identity exposed by the admission contract.
q6_document_attempts :: proc(view: ^Snapshot, digest: [32]byte, sink: Operational_Document_Attempt_Sink, user_data: rawptr = nil) -> (Operational_Query_Statistics, Error) {
	if view == nil || !view.valid || !view.operational_ledger || !view.operational_query_indexes.valid do return {}, .Invalid_Transaction
	if sink == nil do return {}, .Invalid_Sink
	document: u64
	for row in view.operational_query_indexes.q6_documents {
		if digest_equal(row.digest, digest) { document = row.document; break }
	}
	statistics: Operational_Query_Statistics
	if document == 0 do return statistics, .None
	for row in view.operational_query_indexes.q6_attempts {
		statistics.Candidates += 1
		if row.document != document do continue
		ordinal: u32
		chunk_found := false
		for chunk in view.operational_query_indexes.q6_chunks {
			if chunk.document == document && chunk.chunk == row.chunk { ordinal, chunk_found = chunk.ordinal, true; break }
		}
		if !chunk_found do return {}, .Corruption
		statistics.Emitted += 1
		if !sink({Document = row.document, Chunk = row.chunk, Chunk_Ordinal = ordinal, Attempt = row.attempt}, user_data) { statistics.Stopped = true; break }
	}
	return statistics, .None
}

// q7_attempt resolves the exact retry key (chunk, profile, configuration)
// through decoded Q7 rows. A missing key is a successful empty lookup.
q7_attempt :: proc(view: ^Snapshot, chunk: u64, profile: string, config_digest: [32]byte) -> (attempt: u64, found: bool, error: Error) {
	if view == nil || !view.valid || !view.operational_ledger || !view.operational_query_indexes.valid do return 0, false, .Invalid_Transaction
	if chunk == 0 || len(profile) == 0 do return 0, false, .Invalid_Attempt
	for row in view.operational_query_indexes.q7_attempts {
		if row.chunk == chunk && row.profile == profile && digest_equal(row.config_digest, config_digest) do return row.attempt, true, .None
	}
	return 0, false, .None
}
