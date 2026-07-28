// Immutable projection extent parsing and semantic-closure verification.
// A projection is never an authority for RDF truth: these records merely make
// the live Membership relation available in one measured physical order.
package format

import "core:time"

Projection_Row :: struct {
	Membership: u64,
	Graph:      u64,
	Subject:    u64,
	Predicate:  u64,
	Object:     u64,
}

// Projection_Row_Consumer is an optional, verifier-local bridge for a
// consumer-owned staging representation. It receives value copies only after
// a row has passed framing, order, uniqueness, and semantic-identity checks.
// A consumer failure is recorded while format verification continues; callers
// map it only after the complete closure has no format failure.
Projection_Row_Consumer_Error :: enum u8 { None, Out_Of_Memory, Record }
Projection_Row_Consumer_Begin :: #type proc(kind: Projection_Kind, generation: u64, dataset_digest: [32]byte, user_data: rawptr) -> Projection_Row_Consumer_Error
Projection_Row_Consumer_Row :: #type proc(kind: Projection_Kind, row: Projection_Row, user_data: rawptr) -> Projection_Row_Consumer_Error
Projection_Row_Consumer_Finish :: #type proc(kind: Projection_Kind, row_count: u64, user_data: rawptr) -> Projection_Row_Consumer_Error

Projection_Row_Consumer :: struct {
	User_Data: rawptr,
	Begin:     Projection_Row_Consumer_Begin,
	Row:       Projection_Row_Consumer_Row,
	Finish:    Projection_Row_Consumer_Finish,
	Error:     Projection_Row_Consumer_Error,
}

@(private) projection_consumer_record_error :: proc(consumer: ^Projection_Row_Consumer, error: Projection_Row_Consumer_Error) {
	if consumer == nil || consumer.Error != .None || error == .None do return
	consumer.Error = error
}

@(private) projection_consumer_begin :: proc(consumer: ^Projection_Row_Consumer, kind: Projection_Kind, generation: u64, dataset_digest: [32]byte) {
	if consumer == nil || consumer.Error != .None do return
	if consumer.Begin == nil { projection_consumer_record_error(consumer, .Record); return }
	projection_consumer_record_error(consumer, consumer.Begin(kind, generation, dataset_digest, consumer.User_Data))
}

@(private) projection_consumer_row :: proc(consumer: ^Projection_Row_Consumer, kind: Projection_Kind, row: Projection_Row) {
	if consumer == nil || consumer.Error != .None do return
	if consumer.Row == nil { projection_consumer_record_error(consumer, .Record); return }
	projection_consumer_record_error(consumer, consumer.Row(kind, row, consumer.User_Data))
}

@(private) projection_consumer_finish :: proc(consumer: ^Projection_Row_Consumer, kind: Projection_Kind, row_count: u64) {
	if consumer == nil || consumer.Error != .None do return
	if consumer.Finish == nil { projection_consumer_record_error(consumer, .Record); return }
	projection_consumer_record_error(consumer, consumer.Finish(kind, row_count, consumer.User_Data))
}

Projection_Extent :: struct {
	Kind:              Projection_Kind,
	Source_Generation: u64,
	Dataset_Digest:    [32]byte,
	Entries:           [dynamic]Projection_Row,
}

// Projection_Row_Decoder exposes framing-checked projection rows without
// retaining a verifier-local copy. Its backing bytes remain owned by the
// caller; consumers must finish decoding before releasing that extent input.
Projection_Row_Decoder :: struct {
	Kind:              Projection_Kind,
	Source_Generation: u64,
	Dataset_Digest:    [32]byte,
	payload:           []byte,
	position:          int,
	record_count:      u32,
	row_count:         u32,
	finished:          bool,
}

destroy_projection_extent :: proc(extent: ^Projection_Extent) {
	if extent == nil do return
	delete(extent.Entries)
	extent^ = {}
}

@(private) parse_projection_header :: proc(body: []byte) -> (Projection_Kind, u64, [32]byte, Error) {
	if len(body) != 48 do return {}, 0, {}, .Record
	kind_raw, kind_ok := read_u16_le(body, 0)
	version, version_ok := read_u16_le(body, 2)
	source_generation, generation_ok := read_u64_le(body, 8)
	dataset_digest, digest_ok := copy_32(body, 16)
	kind, projection_ok := parse_projection_kind(kind_raw)
	if !kind_ok || !version_ok || !generation_ok || !digest_ok || !projection_ok || version != 1 || source_generation == 0 || !all_zero(body[4:8]) do return {}, 0, {}, .Record
	return kind, source_generation, dataset_digest, .None
}

@(private) parse_projection_row :: proc(body: []byte) -> (Projection_Row, Error) {
	if len(body) != 40 do return {}, .Record
	membership, membership_ok := read_u64_le(body, 0)
	graph, graph_ok := read_u64_le(body, 8)
	subject, subject_ok := read_u64_le(body, 16)
	predicate, predicate_ok := read_u64_le(body, 24)
	object, object_ok := read_u64_le(body, 32)
	if !membership_ok || !graph_ok || !subject_ok || !predicate_ok || !object_ok || membership == 0 || subject == 0 || predicate == 0 || object == 0 do return {}, .Record
	return {Membership = membership, Graph = graph, Subject = subject, Predicate = predicate, Object = object}, .None
}

// init_projection_row_decoder validates projection-specific framing before a
// caller consumes its rows. It cannot establish semantic completeness without
// the manifest's semantic closure; verify_projection_container does that.
init_projection_row_decoder :: proc(data: []byte) -> (Projection_Row_Decoder, Error) {
	object, object_error := parse_extent(data)
	if object_error != .None do return {}, object_error
	if object.kind != .Projection || object.generation == 0 || object.record_count == 0 || object.first_sequence != 1 || object.last_sequence != u64(object.record_count) do return {}, .Record
	payload := object_payload(data, object)
	position := 0
	header, present, header_error := next_record(payload, &position)
	if header_error != .None || !present || header.type != 0x70 do return {}, .Record
	kind, source_generation, dataset_digest, parse_error := parse_projection_header(header.body)
	if parse_error != .None || source_generation != object.generation do return {}, parse_error == .None ? .Record : parse_error
	return {Kind = kind, Source_Generation = source_generation, Dataset_Digest = dataset_digest, payload = payload, position = position, record_count = object.record_count}, .None
}

// next_projection_row returns one encoded row in physical order. `present`
// becomes false only after it proves the declared record count and payload end
// exactly match what was consumed.
next_projection_row :: proc(decoder: ^Projection_Row_Decoder) -> (row: Projection_Row, present: bool, error: Error) {
	if decoder == nil do return {}, false, .Record
	if decoder.finished do return {}, false, .None
	for {
		record, row_present, row_error := next_record(decoder.payload, &decoder.position)
		if row_error != .None do return {}, false, row_error
		if !row_present {
			decoder.finished = true
			if decoder.position != len(decoder.payload) || decoder.row_count == max(u32) || decoder.record_count != decoder.row_count + 1 do return {}, false, .Record
			return {}, false, .None
		}
		if record.type != 0x71 do return {}, false, .Record
		parsed, row_parse_error := parse_projection_row(record.body)
		if row_parse_error != .None do return {}, false, row_parse_error
		if decoder.row_count == max(u32) - 1 do return {}, false, .Record
		decoder.row_count += 1
		return parsed, true, .None
	}
	return {}, false, .Record
}

// parse_projection_extent retains the materialized convenience API for code
// that genuinely needs all rows at once. Streaming users should use the
// decoder above to avoid this temporary allocation.
parse_projection_extent :: proc(data: []byte) -> (Projection_Extent, Error) {
	decoder, decoder_error := init_projection_row_decoder(data)
	if decoder_error != .None do return {}, decoder_error
	result := Projection_Extent{Kind = decoder.Kind, Source_Generation = decoder.Source_Generation, Dataset_Digest = decoder.Dataset_Digest, Entries = make([dynamic]Projection_Row)}
	for {
		row, present, row_error := next_projection_row(&decoder)
		if row_error != .None { destroy_projection_extent(&result); return {}, row_error }
		if !present do break
		if _, append_error := append(&result.Entries, row); append_error != nil { destroy_projection_extent(&result); return {}, .Out_Of_Memory }
	}
	return result, .None
}

@(private) compare_projection_rows :: proc(kind: Projection_Kind, left, right: Projection_Row) -> int {
	if kind == .GSPO {
		if left.Graph != right.Graph do return left.Graph < right.Graph ? -1 : 1
		if left.Subject != right.Subject do return left.Subject < right.Subject ? -1 : 1
		if left.Predicate != right.Predicate do return left.Predicate < right.Predicate ? -1 : 1
		if left.Object != right.Object do return left.Object < right.Object ? -1 : 1
	} else if kind == .GOSP {
		if left.Graph != right.Graph do return left.Graph < right.Graph ? -1 : 1
		if left.Object != right.Object do return left.Object < right.Object ? -1 : 1
		if left.Subject != right.Subject do return left.Subject < right.Subject ? -1 : 1
		if left.Predicate != right.Predicate do return left.Predicate < right.Predicate ? -1 : 1
	} else if kind == .GPOS {
		if left.Graph != right.Graph do return left.Graph < right.Graph ? -1 : 1
		if left.Predicate != right.Predicate do return left.Predicate < right.Predicate ? -1 : 1
		if left.Object != right.Object do return left.Object < right.Object ? -1 : 1
		if left.Subject != right.Subject do return left.Subject < right.Subject ? -1 : 1
	} else {
		if left.Predicate != right.Predicate do return left.Predicate < right.Predicate ? -1 : 1
		if left.Object != right.Object do return left.Object < right.Object ? -1 : 1
		if left.Subject != right.Subject do return left.Subject < right.Subject ? -1 : 1
		if left.Graph != right.Graph do return left.Graph < right.Graph ? -1 : 1
	}
	if left.Membership != right.Membership do return left.Membership < right.Membership ? -1 : 1
	return 0
}

@(private) verify_projection_extent :: proc(state: ^Semantic_State, descriptor: Projection_Descriptor, input: Extent_Input, consumer: ^Projection_Row_Consumer = nil) -> Error {
	object, object_error := parse_extent(input.bytes)
	if object_error != .None do return object_error
	if !id_equal(object.object_id, descriptor.Extent.ID) || object.kind != .Projection ||
		object.generation != descriptor.Extent.Generation || object.first_sequence != descriptor.Extent.First_Sequence ||
		object.last_sequence != descriptor.Extent.Last_Sequence || object.record_count != descriptor.Extent.Record_Count ||
		!digest_equal(object.payload_digest, descriptor.Extent.Payload_Digest) {
		return .Header
	}
	// This mirrors parse_projection_extent's framing checks, but validates each
	// derived row as it is decoded. Keeping a full second copy of all rows here
	// would only serve this verifier: native loading decodes its own final
	// projection state after the complete closure has been accepted.
	if object.generation == 0 || object.record_count == 0 || object.first_sequence != 1 || object.last_sequence != u64(object.record_count) do return .Record
	payload := object_payload(input.bytes, object)
	position := 0
	header, header_present, header_error := next_record(payload, &position)
	if header_error != .None || !header_present || header.type != 0x70 do return .Record
	kind, source_generation, dataset_digest, header_parse_error := parse_projection_header(header.body)
	if header_parse_error != .None || source_generation != object.generation do return header_parse_error == .None ? .Record : header_parse_error
	if kind != descriptor.Kind || source_generation != descriptor.Source_Generation ||
		!digest_equal(dataset_digest, descriptor.Dataset_Digest) {
		return .Record
	}
	projection_consumer_begin(consumer, kind, source_generation, dataset_digest)
	live_count := 0
	for membership in state.memberships do if membership_live(membership) do live_count += 1
	seen := make([]bool, len(state.memberships))
	defer delete(seen)
	entry_count := 0
	previous: Projection_Row
	has_previous := false
	for {
		record, entry_present, entry_error := next_record(payload, &position)
		if entry_error != .None do return entry_error
		if !entry_present do break
		if record.type != 0x71 do return .Record
		entry, entry_parse_error := parse_projection_row(record.body)
		if entry_parse_error != .None do return entry_parse_error
		if has_previous && compare_projection_rows(kind, previous, entry) >= 0 do return .Record
		if entry.Membership == 0 || entry.Membership > u64(len(state.memberships)) do return .Record
		membership := state.memberships[int(entry.Membership - 1)]
		if !membership_live(membership) || seen[int(entry.Membership - 1)] || membership.graph != entry.Graph do return .Record
		triple, triple_found := triple_for(state, membership.triple)
		if !triple_found || triple.subject != entry.Subject || triple.predicate != entry.Predicate || triple.object != entry.Object do return .Record
		seen[int(entry.Membership - 1)] = true
		previous = entry
		has_previous = true
		entry_count += 1
		projection_consumer_row(consumer, kind, entry)
	}
	if position != len(payload) || object.record_count != u32(1 + entry_count) || entry_count != live_count do return .Record
	projection_consumer_finish(consumer, kind, u64(entry_count))
	return .None
}

// Extent_Integrity_Profile breaks the required physical check into its object
// framing, checksum, and digest components. It observes no authority beyond
// the immutable bytes already supplied to the normal verifier.
@(private) Extent_Integrity_Profile :: struct {
	Object:                Object_Parse_Profile,
	Descriptor_Millis:     f64,
}

@(private) verify_descriptor_input :: proc(descriptor: Extent_Descriptor, input: Extent_Input) -> Error {
	return verify_descriptor_input_with_profile(descriptor, input, nil)
}

@(private) verify_descriptor_input_with_profile :: proc(descriptor: Extent_Descriptor, input: Extent_Input, profile: ^Extent_Integrity_Profile) -> Error {
	object_profile := profile == nil ? nil : &profile.Object
	object, object_error := parse_extent_with_profile(input.bytes, object_profile)
	if object_error != .None do return object_error
	matches := false
	if profile == nil {
		matches = id_equal(object.object_id, descriptor.ID) && object.kind == descriptor.Kind && object.generation == descriptor.Generation &&
			object.first_sequence == descriptor.First_Sequence && object.last_sequence == descriptor.Last_Sequence &&
			object.record_count == descriptor.Record_Count && digest_equal(object.payload_digest, descriptor.Payload_Digest)
	} else {
		started := time.tick_now()
		matches = id_equal(object.object_id, descriptor.ID) && object.kind == descriptor.Kind && object.generation == descriptor.Generation &&
			object.first_sequence == descriptor.First_Sequence && object.last_sequence == descriptor.Last_Sequence &&
			object.record_count == descriptor.Record_Count && digest_equal(object.payload_digest, descriptor.Payload_Digest)
		profile.Descriptor_Millis += time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
	if !matches {
		return .Header
	}
	return .None
}

@(private) manifest_root_from_bytes :: proc(manifest_bytes: []byte, manifest: Object) -> (Manifest_Root, Error) {
	payload := object_payload(manifest_bytes, manifest)
	position := 0
	first, present, record_error := next_record(payload, &position)
	if record_error != .None || !present || first.type != 0x40 do return {}, .Record
	root, root_error := parse_manifest_root(first.body)
	if root_error != .None || root.generation != manifest.generation do return {}, root_error == .None ? .Record : root_error
	return root, .None
}

// verify_projection_container is the complete read-only closure verifier for
// a manifest with all four persisted layouts. Semantic inputs and projection
// inputs must be supplied in their respective manifest orders. It first proves
// semantic truth, then proves that every projection is an exact derived view.
verify_projection_container :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, semantic_inputs, projection_inputs: []Extent_Input) -> Error {
	format_header, format_error := parse_format(format_bytes)
	if format_error != .None do return format_error
	if format_header.operational_ledger do return .Feature
	head, head_error := select_published_head(head_a, head_b)
	if head_error != .None do return head_error
	if !id_equal(head.container_id, format_header.container_id) || !sha256_matches(manifest_bytes, head.manifest_digest) do return .Header
	manifest, manifest_error := parse_manifest(manifest_bytes)
	if manifest_error != .None do return manifest_error
	if !id_equal(manifest.object_id, head.manifest_id) || manifest.generation != head.generation do return .Header
	index, index_error := parse_manifest_index(manifest_bytes)
	if index_error != .None do return index_error
	defer destroy_manifest_index(&index)
	if index.Info.Generation != head.generation || !digest_equal(index.Info.Dataset_Digest, head.dataset_digest) ||
		!digest_equal(index.Info.Ledger_Digest, head.ledger_digest) || len(index.Projections) != 4 ||
		len(semantic_inputs) != len(index.Extents) || len(projection_inputs) != len(index.Projections) {
		return .Record
	}
	for input, position in semantic_inputs {
		if descriptor_error := verify_descriptor_input(index.Extents[position], input); descriptor_error != .None do return descriptor_error
	}
	for input, position in projection_inputs {
		if descriptor_error := verify_descriptor_input(index.Projections[position].Extent, input); descriptor_error != .None do return descriptor_error
	}
	root, root_error := manifest_root_from_bytes(manifest_bytes, manifest)
	if root_error != .None do return root_error
	if semantic_error := verify_semantic_extent_sequence(semantic_inputs, head.generation, root); semantic_error != .None do return semantic_error
	dataset_digest, ledger_digest, digest_error := semantic_raw_digests(semantic_inputs, head.generation, root)
	if digest_error != .None do return digest_error
	if !digest_equal(dataset_digest, root.dataset_digest) || !digest_equal(ledger_digest, root.ledger_digest) do return .Digest
	state: Semantic_State
	if state_error := load_semantic_state(&state, semantic_inputs, head.generation, root); state_error != .None {
		destroy_semantic_state(&state)
		return state_error
	}
	defer destroy_semantic_state(&state)
	for input, position in projection_inputs {
		if projection_error := verify_projection_extent(&state, index.Projections[position], input); projection_error != .None do return projection_error
	}
	return .None
}
