// The first changing transaction publishes a full semantic checkpoint; each
// later commit derives a delta on top of the verified immutable closure.
package native

import "core:crypto/hash"
import "core:os"
import rdf "odin-rdf:rdf"
import store_format "../format"

@(private) append_bytes :: proc(data: ^[dynamic]byte, source: []byte) -> Error {
	start := len(data^)
	if resize_error := resize(data, start + len(source)); resize_error != nil do return .Out_Of_Memory
	copy(data^[start:], source)
	return .None
}

@(private) append_zeros :: proc(data: ^[dynamic]byte, count: int) -> Error {
	if count < 0 do return .Corruption
	start := len(data^)
	if resize_error := resize(data, start + count); resize_error != nil do return .Out_Of_Memory
	return .None
}

@(private) append_u32 :: proc(data: ^[dynamic]byte, value: u32) -> Error {
	start := len(data^)
	if resize_error := resize(data, start + 4); resize_error != nil do return .Out_Of_Memory
	put_u32_le(data^[:], start, value)
	return .None
}

@(private) append_u64 :: proc(data: ^[dynamic]byte, value: u64) -> Error {
	start := len(data^)
	if resize_error := resize(data, start + 8); resize_error != nil do return .Out_Of_Memory
	put_u64_le(data^[:], start, value)
	return .None
}

@(private) append_field :: proc(data: ^[dynamic]byte, value: string) -> Error {
	if len(value) > 8 * 1024 * 1024 || len(value) > int(max(u32)) do return .Corruption
	if length_error := append_u32(data, u32(len(value))); length_error != .None do return length_error
	return append_bytes(data, transmute([]byte)value)
}

@(private) append_record :: proc(payload: ^[dynamic]byte, record_type: u8, body: []byte) -> Error {
	if record_type == 0 || len(body) > store_format.MAX_RECORD_PAYLOAD || len(body) > int(max(u32)) do return .Corruption
	start := len(payload^)
	padded_end := (start + 8 + len(body) + 7) & ~int(7)
	if padded_end < start || padded_end < start + 8 + len(body) do return .Corruption
	if resize_error := resize(payload, padded_end); resize_error != nil do return .Out_Of_Memory
	payload^[start] = record_type
	payload^[start + 1] = 1
	put_u32_le(payload^[:], start + 4, u32(len(body)))
	copy(payload^[start + 8:start + 8 + len(body)], body)
	return .None
}

@(private) make_scope_body :: proc(record: Scope_Entry) -> (body: [dynamic]byte, error: Error) {
	body = make([dynamic]byte)
	if error = append_u64(&body, record.id); error != .None do return
	error = append_field(&body, record.key)
	return
}

@(private) make_term_body :: proc(id: u64, term: rdf.Term) -> (body: [dynamic]byte, error: Error) {
	body = make([dynamic]byte)
	if error = append_u64(&body, id); error != .None do return
	if resize_error := resize(&body, len(body) + 8); resize_error != nil { error = .Out_Of_Memory; return }
	body[8] = u8(term.kind)
	if error = append_u64(&body, u64(term.scope)); error != .None do return
	if error = append_field(&body, term.value); error != .None do return
	if error = append_field(&body, term.language); error != .None do return
	error = append_field(&body, term.datatype)
	return
}

@(private) make_triple_body :: proc(record: Triple_Entry) -> [32]byte {
	body: [32]byte
	put_u64_le(body[:], 0, record.id)
	put_u64_le(body[:], 8, record.subject)
	put_u64_le(body[:], 16, record.predicate)
	put_u64_le(body[:], 24, record.object)
	return body
}

@(private) make_membership_open_body :: proc(record: Membership_Entry) -> [32]byte {
	body: [32]byte
	put_u64_le(body[:], 0, record.id)
	put_u64_le(body[:], 8, record.graph)
	put_u64_le(body[:], 16, record.triple)
	put_u64_le(body[:], 24, record.from)
	return body
}

@(private) make_membership_close_body :: proc(record: Membership_Entry) -> [16]byte {
	body: [16]byte
	put_u64_le(body[:], 0, record.id)
	put_u64_le(body[:], 8, record.until)
	return body
}

@(private) make_evidence_body :: proc(record: Evidence_Entry) -> (body: [dynamic]byte, error: Error) {
	body = make([dynamic]byte)
	if error = append_u64(&body, record.id); error != .None do return
	if error = append_u64(&body, record.membership); error != .None do return
	if error = append_u64(&body, record.from); error != .None do return
	if error = append_field(&body, record.source); error != .None do return
	error = append_field(&body, record.locator)
	return
}

@(private) Membership_Event :: struct {
	membership: int,
	close:      bool,
	generation: u64,
}

@(private) sort_membership_events :: proc(events: []Membership_Event) {
	for index in 1..<len(events) {
		cursor := index
		for cursor > 0 {
			left, right := events[cursor - 1], events[cursor]
			if left.generation < right.generation || (left.generation == right.generation && (left.close || !right.close)) do break
			events[cursor - 1], events[cursor] = events[cursor], events[cursor - 1]
			cursor -= 1
		}
	}
}

@(private) make_checkpoint_payload :: proc(state: ^Semantic_State) -> (payload: [dynamic]byte, record_count: u32, error: Error) {
	payload = make([dynamic]byte)
	for record in state.scopes {
		body, body_error := make_scope_body(record)
		if body_error == .None do body_error = append_record(&payload, 0x01, body[:])
		delete(body)
		if body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	for term, index in state.terms {
		body, body_error := make_term_body(u64(index + 1), term)
		if body_error == .None do body_error = append_record(&payload, 0x02, body[:])
		delete(body)
		if body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	for record in state.triples {
		body := make_triple_body(record)
		if record_error := append_record(&payload, 0x03, body[:]); record_error != .None { delete(payload); return nil, 0, record_error }
		record_count += 1
	}
	events := make([dynamic]Membership_Event)
	defer delete(events)
	for record, index in state.memberships {
		if _, append_error := append(&events, Membership_Event{membership = index, generation = record.from}); append_error != nil { delete(payload); return nil, 0, .Out_Of_Memory }
		if record.until != 0 {
			if _, append_error := append(&events, Membership_Event{membership = index, close = true, generation = record.until}); append_error != nil { delete(payload); return nil, 0, .Out_Of_Memory }
		}
	}
	sort_membership_events(events[:])
	for event in events {
		record := state.memberships[event.membership]
		if event.close {
			body := make_membership_close_body(record)
			if record_error := append_record(&payload, 0x05, body[:]); record_error != .None { delete(payload); return nil, 0, record_error }
		} else {
			body := make_membership_open_body(record)
			if record_error := append_record(&payload, 0x04, body[:]); record_error != .None { delete(payload); return nil, 0, record_error }
		}
		record_count += 1
	}
	for record in state.evidence {
		body, body_error := make_evidence_body(record)
		if body_error == .None do body_error = append_record(&payload, 0x06, body[:])
		delete(body)
		if body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	if record_count == 0 {
		delete(payload)
		return nil, 0, .Invalid_Transaction
	}
	return payload, record_count, .None
}

@(private) make_object :: proc(magic: string, kind: store_format.Object_Kind, object_id: [16]byte, generation, first_sequence, last_sequence: u64, record_count: u32, payload: []byte) -> [dynamic]byte {
	padded := (len(payload) + 7) & ~int(7)
	data := make([dynamic]byte, store_format.OBJECT_HEADER_BYTES + padded + store_format.OBJECT_FOOTER_BYTES)
	copy(data[:8], magic)
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, u16(kind))
	put_u16_le(data[:], 12, 1)
	write_id(data[:], 16, object_id)
	put_u64_le(data[:], 32, generation)
	put_u64_le(data[:], 40, first_sequence)
	put_u64_le(data[:], 48, last_sequence)
	put_u32_le(data[:], 56, record_count)
	put_u32_le(data[:], 60, store_format.OBJECT_HEADER_BYTES)
	put_u64_le(data[:], 64, u64(len(payload)))
	put_u64_le(data[:], 72, u64(len(payload)))
	copy(data[store_format.OBJECT_HEADER_BYTES:store_format.OBJECT_HEADER_BYTES + len(payload)], payload)
	digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, payload, digest[:])
	write_digest(data[:], 80, digest)
	put_u32_le(data[:], 124, store_format.crc32c(data[:124]))
	footer := data[store_format.OBJECT_HEADER_BYTES + padded:]
	copy(footer[:8], "ODINEND1")
	put_u64_le(footer, 8, u64(len(payload)))
	write_digest(footer, 16, digest)
	put_u32_le(footer, 48, record_count)
	put_u32_le(footer, 52, store_format.crc32c(footer[:52]))
	return data
}

@(private) make_checkpoint :: proc(state: ^Semantic_State, generation: u64, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Extent_Descriptor, error: Error) {
	payload, record_count, payload_error := make_checkpoint_payload(state)
	if payload_error != .None do return nil, {}, payload_error
	defer delete(payload)
	bytes = make_object("ODINEXT1", .Semantic_Checkpoint, id, generation, 1, u64(record_count), record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	return bytes, {
		ID = object.object_id,
		Kind = object.kind,
		Generation = object.generation,
		First_Sequence = object.first_sequence,
		Last_Sequence = object.last_sequence,
		Record_Count = object.record_count,
		Payload_Digest = object.payload_digest,
	}, .None
}

// make_delta_payload derives physical records from the base/staged semantic
// states rather than trusting a mutating operation log. This makes the delta
// encoder itself check the immutable-ID and append-only assumptions.
@(private) make_delta_payload :: proc(base, staged: ^Semantic_State) -> (payload: [dynamic]byte, record_count: u32, error: Error) {
	if len(staged.scopes) < len(base.scopes) || len(staged.terms) < len(base.terms) ||
		len(staged.triples) < len(base.triples) || len(staged.memberships) < len(base.memberships) || len(staged.evidence) < len(base.evidence) {
		return nil, 0, .Corruption
	}
	payload = make([dynamic]byte)
	for index in len(base.scopes)..<len(staged.scopes) {
		body, body_error := make_scope_body(staged.scopes[index])
		if body_error == .None do body_error = append_record(&payload, 0x01, body[:])
		delete(body)
		if body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	for index in len(base.terms)..<len(staged.terms) {
		body, body_error := make_term_body(u64(index + 1), staged.terms[index])
		if body_error == .None do body_error = append_record(&payload, 0x02, body[:])
		delete(body)
		if body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	for index in len(base.triples)..<len(staged.triples) {
		body := make_triple_body(staged.triples[index])
		if body_error := append_record(&payload, 0x03, body[:]); body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	// The semantic format requires closes before opens at one Generation.
	for index in 0..<len(base.memberships) {
		before, after := base.memberships[index], staged.memberships[index]
		if before.id != after.id || before.graph != after.graph || before.triple != after.triple || before.from != after.from || (before.until != 0 && before.until != after.until) {
			delete(payload)
			return nil, 0, .Corruption
		}
		if before.until == 0 && after.until != 0 {
			body := make_membership_close_body(after)
			if body_error := append_record(&payload, 0x05, body[:]); body_error != .None { delete(payload); return nil, 0, body_error }
			record_count += 1
		}
	}
	for index in len(base.memberships)..<len(staged.memberships) {
		body := make_membership_open_body(staged.memberships[index])
		if body_error := append_record(&payload, 0x04, body[:]); body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	for index in len(base.evidence)..<len(staged.evidence) {
		body, body_error := make_evidence_body(staged.evidence[index])
		if body_error == .None do body_error = append_record(&payload, 0x06, body[:])
		delete(body)
		if body_error != .None { delete(payload); return nil, 0, body_error }
		record_count += 1
	}
	if record_count == 0 { delete(payload); return nil, 0, .Invalid_Transaction }
	return payload, record_count, .None
}

@(private) make_delta :: proc(base, staged: ^Semantic_State, generation, first_sequence: u64, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Extent_Descriptor, error: Error) {
	payload, record_count, payload_error := make_delta_payload(base, staged)
	if payload_error != .None do return nil, {}, payload_error
	defer delete(payload)
	if first_sequence == 0 || u64(record_count) - 1 > max(u64) - first_sequence do return nil, {}, .Corruption
	bytes = make_object("ODINEXT1", .Semantic_Delta, id, generation, first_sequence, first_sequence + u64(record_count) - 1, record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	return bytes, {
		ID = object.object_id,
		Kind = object.kind,
		Generation = object.generation,
		First_Sequence = object.first_sequence,
		Last_Sequence = object.last_sequence,
		Record_Count = object.record_count,
		Payload_Digest = object.payload_digest,
	}, .None
}

@(private) make_manifest_root_body :: proc(generation: u64, parent_id: [16]byte, parent_digest: [32]byte, base_id: [16]byte, base_generation: u64, highs: store_format.Semantic_High_Waters, dataset_digest, ledger_digest: [32]byte) -> [184]byte {
	body: [184]byte
	put_u64_le(body[:], 0, generation)
	write_id(body[:], 8, parent_id)
	write_digest(body[:], 24, parent_digest)
	write_id(body[:], 56, base_id)
	put_u64_le(body[:], 72, base_generation)
	put_u64_le(body[:], 80, highs.Next_Scope)
	put_u64_le(body[:], 88, highs.Next_Term)
	put_u64_le(body[:], 96, highs.Next_Triple)
	put_u64_le(body[:], 104, highs.Next_Membership)
	put_u64_le(body[:], 112, highs.Next_Evidence)
	write_digest(body[:], 120, dataset_digest)
	write_digest(body[:], 152, ledger_digest)
	return body
}

@(private) make_extent_ref_body :: proc(descriptor: store_format.Extent_Descriptor) -> [88]byte {
	body: [88]byte
	write_id(body[:], 0, descriptor.ID)
	put_u16_le(body[:], 16, u16(descriptor.Kind))
	put_u64_le(body[:], 24, descriptor.Generation)
	put_u64_le(body[:], 32, descriptor.First_Sequence)
	put_u64_le(body[:], 40, descriptor.Last_Sequence)
	put_u32_le(body[:], 48, descriptor.Record_Count)
	write_digest(body[:], 56, descriptor.Payload_Digest)
	return body
}

@(private) make_projection_ref_body :: proc(descriptor: store_format.Projection_Descriptor) -> [136]byte {
	body: [136]byte
	write_id(body[:], 0, descriptor.Extent.ID)
	put_u16_le(body[:], 16, u16(descriptor.Extent.Kind))
	put_u64_le(body[:], 24, descriptor.Extent.Generation)
	put_u64_le(body[:], 32, descriptor.Extent.First_Sequence)
	put_u64_le(body[:], 40, descriptor.Extent.Last_Sequence)
	put_u32_le(body[:], 48, descriptor.Extent.Record_Count)
	write_digest(body[:], 56, descriptor.Extent.Payload_Digest)
	put_u16_le(body[:], 88, u16(descriptor.Kind))
	put_u16_le(body[:], 90, descriptor.Format_Version)
	put_u64_le(body[:], 96, descriptor.Source_Generation)
	write_digest(body[:], 104, descriptor.Dataset_Digest)
	return body
}

@(private) make_generation_manifest :: proc(id: [16]byte, generation: u64, parent_id: [16]byte, parent_digest: [32]byte, base: store_format.Extent_Descriptor, references: []store_format.Extent_Descriptor, projections: []store_format.Projection_Descriptor, highs: store_format.Semantic_High_Waters, dataset_digest, ledger_digest: [32]byte) -> (bytes: [dynamic]byte, error: Error) {
	payload := make([dynamic]byte)
	root := make_manifest_root_body(generation, parent_id, parent_digest, base.ID, base.Generation, highs, dataset_digest, ledger_digest)
	error = append_record(&payload, 0x40, root[:])
	for reference in references {
		if error != .None do break
		body := make_extent_ref_body(reference)
		error = append_record(&payload, 0x41, body[:])
	}
	for projection in projections {
		if error != .None do break
		body := make_projection_ref_body(projection)
		error = append_record(&payload, 0x42, body[:])
	}
	if error != .None || len(references) == 0 || len(projections) != 4 { delete(payload); return nil, error == .None ? .Corruption : error }
	bytes = make_object("ODINMAN1", .Manifest, id, generation, 0, 0, u32(1 + len(references) + len(projections)), payload[:])
	delete(payload)
	if _, object_error := store_format.parse_manifest(bytes[:]); object_error != .None { delete(bytes); return nil, format_error(object_error) }
	return bytes, .None
}

@(private) semantic_high_waters :: proc(state: ^Semantic_State) -> store_format.Semantic_High_Waters {
	return {
		Next_Scope = u64(len(state.scopes) + 1),
		Next_Term = u64(len(state.terms) + 1),
		Next_Triple = u64(len(state.triples) + 1),
		Next_Membership = u64(len(state.memberships) + 1),
		Next_Evidence = u64(len(state.evidence) + 1),
	}
}

@(private) make_transaction_staging :: proc(root: string, id: [16]byte) -> (string, Error) {
	staging, staging_error := join_path(root, "staging")
	if staging_error != .None do return "", staging_error
	defer delete(staging)
	hex: [32]byte
	store_format.hex_16(id, &hex)
	transaction_directory, transaction_error := join_path(staging, string(hex[:]))
	if transaction_error != .None do return "", transaction_error
	if make_error := os.make_directory(transaction_directory); make_error != nil { delete(transaction_directory); return "", os_error(make_error) }
	if sync_error := sync_directory(staging); sync_error != .None { delete(transaction_directory); return "", sync_error }
	return transaction_directory, .None
}

// commit writes a checkpoint for the first change and a manifest-ordered
// semantic delta thereafter. In both cases the proposed complete closure is
// verified before any immutable file is published.
commit :: proc(transaction: ^Transaction) -> (u64, Error) {
	if transaction == nil || !transaction.active || transaction.base == nil do return 0, .Invalid_Transaction
	if transaction.operational_ledger do return commit_operational(transaction)
	if !transaction.changed {
		generation := transaction.base.generation
		abort(transaction)
		return generation, .None
	}
	base := transaction.base
	generation := transaction.next
	extent_id := new_id()
	extent_bytes: [dynamic]byte
	new_descriptor: store_format.Extent_Descriptor
	references := make([dynamic]store_format.Extent_Descriptor)
	defer delete(references)
	if base.generation == 0 {
		checkpoint, descriptor, checkpoint_error := make_checkpoint(&transaction.state, generation, extent_id)
		if checkpoint_error != .None do return 0, checkpoint_error
		extent_bytes = checkpoint
		new_descriptor = descriptor
		if _, append_error := append(&references, new_descriptor); append_error != nil { delete(extent_bytes); return 0, .Out_Of_Memory }
	} else {
		if len(base.extents) == 0 || base.extents[0].Kind != .Semantic_Checkpoint || base.extents[0].First_Sequence != 1 do return 0, .Corruption
		last_sequence := base.extents[len(base.extents) - 1].Last_Sequence
		if last_sequence == max(u64) do return 0, .Corruption
		delta, descriptor, delta_error := make_delta(&base.state, &transaction.state, generation, last_sequence + 1, extent_id)
		if delta_error != .None do return 0, delta_error
		extent_bytes = delta
		new_descriptor = descriptor
		for existing_descriptor in base.extents {
			if _, append_error := append(&references, existing_descriptor); append_error != nil { delete(extent_bytes); return 0, .Out_Of_Memory }
		}
		if _, append_error := append(&references, new_descriptor); append_error != nil { delete(extent_bytes); return 0, .Out_Of_Memory }
	}
	defer delete(extent_bytes)
	closure, closure_error := read_extent_descriptors(base.root, base.extents[:])
	if closure_error != .None do return 0, closure_error
	defer destroy_extent_inputs(&closure)
	all_inputs := make([dynamic]store_format.Extent_Input)
	defer delete(all_inputs)
	for input in closure {
		if _, append_error := append(&all_inputs, input); append_error != nil do return 0, .Out_Of_Memory
	}
	if _, append_error := append(&all_inputs, store_format.Extent_Input{bytes = extent_bytes[:]}); append_error != nil do return 0, .Out_Of_Memory
	highs := semantic_high_waters(&transaction.state)
	dataset_digest, ledger_digest, digest_error := store_format.semantic_digests_from_extents(all_inputs[:], generation, highs)
	if digest_error != .None do return 0, format_error(digest_error)
	candidate_view := Snapshot{generation = generation, dataset_digest = dataset_digest, state = transaction.state, valid = true}
	projection_set, projection_set_error := rebuild_projection_set(&candidate_view)
	if projection_set_error != .None do return 0, projection_set_error
	defer destroy_projection_set(&projection_set)
	projection_objects, projection_object_error := make_projection_objects(&projection_set, generation, dataset_digest)
	if projection_object_error != .None do return 0, projection_object_error
	defer destroy_projection_objects(&projection_objects)
	projection_descriptors := make([dynamic]store_format.Projection_Descriptor)
	defer delete(projection_descriptors)
	projection_inputs := make([dynamic]store_format.Extent_Input)
	defer delete(projection_inputs)
	for projection in projection_objects {
		if _, append_error := append(&projection_descriptors, projection.Descriptor); append_error != nil do return 0, .Out_Of_Memory
		if _, append_error := append(&projection_inputs, store_format.Extent_Input{bytes = projection.Bytes[:]}); append_error != nil do return 0, .Out_Of_Memory
	}
	manifest_id := new_id()
	base_checkpoint := references[0]
	manifest, manifest_error := make_generation_manifest(manifest_id, generation, base.manifest_id, base.manifest_digest, base_checkpoint, references[:], projection_descriptors[:], highs, dataset_digest, ledger_digest)
	if manifest_error != .None do return 0, manifest_error
	defer delete(manifest)
	manifest_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, manifest[:], manifest_digest[:])
	new_head := make_head(base.container_id, manifest_id, base.head_epoch + 1, generation, manifest_digest, dataset_digest, ledger_digest)
	defer delete(new_head)

	format_bytes, format_read_error := read_named(base.root, "FORMAT")
	if format_read_error != .None do return 0, format_read_error
	defer delete(format_bytes)
	head_a, head_a_read_error := read_named(base.root, "HEAD.A")
	if head_a_read_error != .None do return 0, head_a_read_error
	defer delete(head_a)
	head_b, head_b_read_error := read_named(base.root, "HEAD.B")
	if head_b_read_error != .None do return 0, head_b_read_error
	defer delete(head_b)
	if base.active_head_a {
		if verify_error := store_format.verify_projection_container(format_bytes[:], head_a[:], new_head[:], manifest[:], all_inputs[:], projection_inputs[:]); verify_error != .None do return 0, format_error(verify_error)
	} else {
		if verify_error := store_format.verify_projection_container(format_bytes[:], new_head[:], head_b[:], manifest[:], all_inputs[:], projection_inputs[:]); verify_error != .None do return 0, format_error(verify_error)
	}

	transaction_directory, staging_error := make_transaction_staging(base.root, new_id())
	if staging_error != .None do return 0, staging_error
	defer delete(transaction_directory)
	extents_directory, extents_directory_error := join_path(base.root, "extents")
	if extents_directory_error != .None do return 0, extents_directory_error
	defer delete(extents_directory)
	extent_name := extent_filename(extent_id)
	terminate_at(.Before_Extent_Write)
	if write_error := write_staged(transaction_directory, "extent", extents_directory, string(extent_name[:]), extent_bytes[:], .Extent); write_error != .None do return 0, write_error
	for projection in projection_objects {
		projection_name := extent_filename(projection.Descriptor.Extent.ID)
		stage_name := "projection"
		switch projection.Kind {
		case .GSPO: stage_name = "projection-gspo"
		case .GOSP: stage_name = "projection-gosp"
		case .GPOS: stage_name = "projection-gpos"
		case .POSG: stage_name = "projection-posg"
		}
		terminate_at(.Before_Projection_Write)
		if write_error := write_staged(transaction_directory, stage_name, extents_directory, string(projection_name[:]), projection.Bytes[:], .Projection); write_error != .None do return 0, write_error
	}
	manifests_directory, manifests_directory_error := join_path(base.root, "manifests")
	if manifests_directory_error != .None do return 0, manifests_directory_error
	defer delete(manifests_directory)
	manifest_name := manifest_filename(manifest_id)
	terminate_at(.Before_Manifest_Write)
	if write_error := write_staged(transaction_directory, "manifest", manifests_directory, string(manifest_name[:]), manifest[:], .Manifest); write_error != .None do return 0, write_error
	target_head := base.active_head_a ? "HEAD.B" : "HEAD.A"
	terminate_at(.Before_Head_Write)
	if write_error := write_staged(transaction_directory, "head", base.root, target_head, new_head[:], .Head); write_error != .None do return 0, write_error
	// A successful publish leaves its staging directory empty. Cleanup is
	// intentionally non-authoritative: a crash or cleanup failure merely leaves
	// ignored recovery evidence, never changes the selected Head closure.
	if remove_error := os.remove(transaction_directory); remove_error == nil {
		staging_root, staging_root_error := join_path(base.root, "staging")
		if staging_root_error == .None {
			_ = sync_directory(staging_root)
			delete(staging_root)
		}
	}

	destroy_semantic_state(&base.state)
	delete(base.extents)
	destroy_projection_set(&base.projections)
	base.state = transaction.state
	base.extents = references
	base.projections = projection_set
	base.has_projections = true
	transaction.state = {}
	references = {}
	projection_set = {}
	base.manifest_id = manifest_id
	base.manifest_digest = manifest_digest
	base.head_epoch += 1
	base.active_head_a = !base.active_head_a
	base.generation = generation
	base.dataset_digest = dataset_digest
	base.ledger_digest = ledger_digest
	base.writer_active = false
	release_writer_lock(&transaction.lock)
	destroy_transaction_indexes(transaction)
	transaction^ = {}
	return generation, .None
}
