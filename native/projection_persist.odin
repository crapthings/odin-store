// Native encoding/decoding for the four manifest-backed Layout-C projections.
// The format package verifies their semantic closure; this file only bridges
// those verified rows to the Snapshot-local scan structures.
package native

import store_format "../format"

@(private) Projection_Object :: struct {
	Kind:       store_format.Projection_Kind,
	Bytes:      [dynamic]byte,
	Descriptor: store_format.Projection_Descriptor,
}

@(private) destroy_projection_objects :: proc(objects: ^[dynamic]Projection_Object) {
	if objects == nil do return
	for object in objects^ do delete(object.Bytes)
	delete(objects^)
}

@(private) clone_projection_set :: proc(source, destination: ^Projection_Set) -> Error {
	if source == nil || destination == nil do return .Invalid_Transaction
	if !source.valid { destination^ = {}; return .None }
	destination^ = {
		gspo = {generation = source.gspo.generation, dataset_digest = source.gspo.dataset_digest, entries = make([dynamic]GSPO_Entry), valid = source.gspo.valid},
		gosp = {generation = source.gosp.generation, dataset_digest = source.gosp.dataset_digest, entries = make([dynamic]GOSP_Entry), valid = source.gosp.valid},
		gpos = {generation = source.gpos.generation, dataset_digest = source.gpos.dataset_digest, entries = make([dynamic]GPOS_Entry), valid = source.gpos.valid},
		posg = {generation = source.posg.generation, dataset_digest = source.posg.dataset_digest, entries = make([dynamic]POSG_Entry), valid = source.posg.valid},
		valid = source.valid,
	}
	for entry in source.gspo.entries do if _, append_error := append(&destination.gspo.entries, entry); append_error != nil { destroy_projection_set(destination); return .Out_Of_Memory }
	for entry in source.gosp.entries do if _, append_error := append(&destination.gosp.entries, entry); append_error != nil { destroy_projection_set(destination); return .Out_Of_Memory }
	for entry in source.gpos.entries do if _, append_error := append(&destination.gpos.entries, entry); append_error != nil { destroy_projection_set(destination); return .Out_Of_Memory }
	for entry in source.posg.entries do if _, append_error := append(&destination.posg.entries, entry); append_error != nil { destroy_projection_set(destination); return .Out_Of_Memory }
	return .None
}

@(private) projection_entry_count :: proc(set: ^Projection_Set, kind: store_format.Projection_Kind) -> int {
	if set == nil do return -1
	switch kind {
	case .GSPO: return len(set.gspo.entries)
	case .GOSP: return len(set.gosp.entries)
	case .GPOS: return len(set.gpos.entries)
	case .POSG: return len(set.posg.entries)
	}
	return -1
}

@(private) append_projection_row :: proc(payload: ^[dynamic]byte, membership, graph, subject, predicate, object: u64) -> Error {
	body: [40]byte
	put_u64_le(body[:], 0, membership)
	put_u64_le(body[:], 8, graph)
	put_u64_le(body[:], 16, subject)
	put_u64_le(body[:], 24, predicate)
	put_u64_le(body[:], 32, object)
	return append_record(payload, 0x71, body[:])
}

@(private) append_projection_rows :: proc(payload: ^[dynamic]byte, set: ^Projection_Set, kind: store_format.Projection_Kind) -> Error {
	if set == nil do return .Invalid_Projection
	switch kind {
	case .GSPO:
		for entry in set.gspo.entries {
			if error := append_projection_row(payload, entry.membership, entry.graph, entry.subject, entry.predicate, entry.object); error != .None do return error
		}
	case .GOSP:
		for entry in set.gosp.entries {
			if error := append_projection_row(payload, entry.membership, entry.graph, entry.subject, entry.predicate, entry.object); error != .None do return error
		}
	case .GPOS:
		for entry in set.gpos.entries {
			if error := append_projection_row(payload, entry.membership, entry.graph, entry.subject, entry.predicate, entry.object); error != .None do return error
		}
	case .POSG:
		for entry in set.posg.entries {
			if error := append_projection_row(payload, entry.membership, entry.graph, entry.subject, entry.predicate, entry.object); error != .None do return error
		}
	}
	return .None
}

@(private) make_projection_extent :: proc(set: ^Projection_Set, kind: store_format.Projection_Kind, generation: u64, dataset_digest: [32]byte, id: [16]byte) -> (bytes: [dynamic]byte, descriptor: store_format.Projection_Descriptor, error: Error) {
	if set == nil || !set.valid || generation == 0 || !projection_set_matches(set, generation, dataset_digest) do return nil, {}, .Invalid_Projection
	entry_count := projection_entry_count(set, kind)
	if entry_count < 0 || entry_count > int(max(u32) - 1) do return nil, {}, .Corruption
	payload := make([dynamic]byte)
	defer delete(payload)
	header: [48]byte
	put_u16_le(header[:], 0, u16(kind))
	put_u16_le(header[:], 2, 1)
	put_u64_le(header[:], 8, generation)
	write_digest(header[:], 16, dataset_digest)
	if error = append_record(&payload, 0x70, header[:]); error != .None do return nil, {}, error
	if error = append_projection_rows(&payload, set, kind); error != .None do return nil, {}, error
	record_count := u32(1 + entry_count)
	bytes = make_object("ODINEXT1", .Projection, id, generation, 1, u64(record_count), record_count, payload[:])
	object, object_error := store_format.parse_extent(bytes[:])
	if object_error != .None { delete(bytes); return nil, {}, format_error(object_error) }
	parsed, parse_error := store_format.parse_projection_extent(bytes[:])
	if parse_error != .None { delete(bytes); return nil, {}, format_error(parse_error) }
	store_format.destroy_projection_extent(&parsed)
	descriptor = {
		Extent = {ID = object.object_id, Kind = object.kind, Generation = object.generation, First_Sequence = object.first_sequence, Last_Sequence = object.last_sequence, Record_Count = object.record_count, Payload_Digest = object.payload_digest},
		Kind = kind,
		Format_Version = 1,
		Source_Generation = generation,
		Dataset_Digest = dataset_digest,
	}
	return bytes, descriptor, .None
}

@(private) make_projection_objects :: proc(set: ^Projection_Set, generation: u64, dataset_digest: [32]byte) -> (objects: [dynamic]Projection_Object, error: Error) {
	objects = make([dynamic]Projection_Object)
	kinds := [4]store_format.Projection_Kind{.GSPO, .GOSP, .GPOS, .POSG}
	for kind in kinds {
		bytes, descriptor, make_error := make_projection_extent(set, kind, generation, dataset_digest, new_id())
		if make_error != .None {
			destroy_projection_objects(&objects)
			return nil, make_error
		}
		if _, append_error := append(&objects, Projection_Object{Kind = kind, Bytes = bytes, Descriptor = descriptor}); append_error != nil {
			delete(bytes)
			destroy_projection_objects(&objects)
			return nil, .Out_Of_Memory
		}
	}
	return objects, .None
}

@(private) projection_set_matches :: proc(set: ^Projection_Set, generation: u64, dataset_digest: [32]byte) -> bool {
	if set == nil || !set.valid do return false
	for index in 0..<len(dataset_digest) do if set.gspo.dataset_digest[index] != dataset_digest[index] || set.gosp.dataset_digest[index] != dataset_digest[index] || set.gpos.dataset_digest[index] != dataset_digest[index] || set.posg.dataset_digest[index] != dataset_digest[index] do return false
	return set.gspo.valid && set.gosp.valid && set.gpos.valid && set.posg.valid &&
		set.gspo.generation == generation && set.gosp.generation == generation && set.gpos.generation == generation && set.posg.generation == generation
}

@(private) append_loaded_projection_row :: proc(set: ^Projection_Set, kind: store_format.Projection_Kind, row: store_format.Projection_Row, generation: u64, dataset_digest: [32]byte) -> Error {
	switch kind {
	case .GSPO:
		if _, append_error := append(&set.gspo.entries, GSPO_Entry{membership = row.Membership, graph = row.Graph, subject = row.Subject, predicate = row.Predicate, object = row.Object}); append_error != nil do return .Out_Of_Memory
	case .GOSP:
		if _, append_error := append(&set.gosp.entries, GOSP_Entry{membership = row.Membership, graph = row.Graph, object = row.Object, subject = row.Subject, predicate = row.Predicate}); append_error != nil do return .Out_Of_Memory
	case .GPOS:
		if _, append_error := append(&set.gpos.entries, GPOS_Entry{membership = row.Membership, graph = row.Graph, predicate = row.Predicate, object = row.Object, subject = row.Subject}); append_error != nil do return .Out_Of_Memory
	case .POSG:
		if _, append_error := append(&set.posg.entries, POSG_Entry{membership = row.Membership, predicate = row.Predicate, object = row.Object, subject = row.Subject, graph = row.Graph}); append_error != nil do return .Out_Of_Memory
	}
	return .None
}

// Projection_Row_Staging is deliberately test-only plumbing for P6.4i.2.
// It owns native-value copies while format continues to validate every raw
// row. Ordinary open still uses load_persisted_projection_set until the full
// differential and failure matrix has qualified this handoff.
@(private) Projection_Row_Staging :: struct {
	set:            Projection_Set,
	generation:     u64,
	dataset_digest: [32]byte,
	begun:          [4]bool,
	finished:       [4]bool,
	row_calls:      u64,
	fail_row:       u64,
}

@(private) projection_staging_index :: proc(kind: store_format.Projection_Kind) -> int {
	index := int(u16(kind)) - 1
	return index >= 0 && index < 4 ? index : -1
}

@(private) init_projection_row_staging :: proc(staging: ^Projection_Row_Staging, generation: u64, dataset_digest: [32]byte) -> Error {
	if staging == nil || generation == 0 do return .Corruption
	staging^ = {
		set = {
			gspo = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]GSPO_Entry)},
			gosp = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]GOSP_Entry)},
			gpos = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]GPOS_Entry)},
			posg = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]POSG_Entry)},
		},
		generation = generation,
		dataset_digest = dataset_digest,
	}
	return .None
}

@(private) destroy_projection_row_staging :: proc(staging: ^Projection_Row_Staging) {
	if staging == nil do return
	destroy_projection_set(&staging.set)
	staging^ = {}
}

@(private) projection_staging_begin :: proc(kind: store_format.Projection_Kind, generation: u64, dataset_digest: [32]byte, user_data: rawptr) -> store_format.Projection_Row_Consumer_Error {
	staging := cast(^Projection_Row_Staging)user_data
	index := projection_staging_index(kind)
	if staging == nil || index < 0 || generation != staging.generation || !digest_equal(dataset_digest, staging.dataset_digest) || staging.begun[index] do return .Record
	staging.begun[index] = true
	return .None
}

@(private) projection_staging_row :: proc(kind: store_format.Projection_Kind, row: store_format.Projection_Row, user_data: rawptr) -> store_format.Projection_Row_Consumer_Error {
	staging := cast(^Projection_Row_Staging)user_data
	index := projection_staging_index(kind)
	if staging == nil || index < 0 || !staging.begun[index] || staging.finished[index] do return .Record
	staging.row_calls += 1
	if staging.fail_row != 0 && staging.row_calls == staging.fail_row do return .Out_Of_Memory
	if row_error := append_loaded_projection_row(&staging.set, kind, row, staging.generation, staging.dataset_digest); row_error != .None do return row_error == .Out_Of_Memory ? .Out_Of_Memory : .Record
	return .None
}

@(private) projection_staging_finish :: proc(kind: store_format.Projection_Kind, row_count: u64, user_data: rawptr) -> store_format.Projection_Row_Consumer_Error {
	staging := cast(^Projection_Row_Staging)user_data
	index := projection_staging_index(kind)
	entry_count := projection_entry_count(staging == nil ? nil : &staging.set, kind)
	if staging == nil || index < 0 || !staging.begun[index] || staging.finished[index] || entry_count < 0 || row_count != u64(entry_count) do return .Record
	staging.finished[index] = true
	return .None
}

@(private) finish_projection_row_staging :: proc(staging: ^Projection_Row_Staging) -> Error {
	if staging == nil do return .Corruption
	for index in 0..<4 do if !staging.begun[index] || !staging.finished[index] do return .Corruption
	staging.set.gspo.valid, staging.set.gosp.valid, staging.set.gpos.valid, staging.set.posg.valid, staging.set.valid = true, true, true, true, true
	return projection_set_matches(&staging.set, staging.generation, staging.dataset_digest) ? .None : .Corruption
}

@(private) projection_row_staging_consumer :: proc(staging: ^Projection_Row_Staging) -> store_format.Projection_Row_Consumer {
	return {
		User_Data = rawptr(staging),
		Begin = projection_staging_begin,
		Row = projection_staging_row,
		Finish = projection_staging_finish,
	}
}

// load_persisted_projection_set turns independently verified projection
// extents into their Snapshot scan representation. The caller must invoke the
// format closure verifier first; this routine still checks its own bindings so
// it cannot be used accidentally with unrelated inputs.
@(private) load_persisted_projection_set :: proc(set: ^Projection_Set, descriptors: []store_format.Projection_Descriptor, inputs: []store_format.Extent_Input, generation: u64, dataset_digest: [32]byte) -> Error {
	if set == nil || len(descriptors) != 4 || len(inputs) != 4 || generation == 0 do return .Corruption
	set^ = {
		gspo = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]GSPO_Entry)},
		gosp = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]GOSP_Entry)},
		gpos = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]GPOS_Entry)},
		posg = {generation = generation, dataset_digest = dataset_digest, entries = make([dynamic]POSG_Entry)},
	}
	seen := u8(0)
	for input, position in inputs {
		descriptor := descriptors[position]
		decoder, parse_error := store_format.init_projection_row_decoder(input.bytes)
		if parse_error != .None { destroy_projection_set(set); return format_error(parse_error) }
		if decoder.Kind != descriptor.Kind || decoder.Source_Generation != generation || !digest_equal(decoder.Dataset_Digest, dataset_digest) ||
			descriptor.Source_Generation != generation || !digest_equal(descriptor.Dataset_Digest, dataset_digest) {
			destroy_projection_set(set)
			return .Corruption
		}
		bit := u8(1) << u8(u16(decoder.Kind) - 1)
		if seen & bit != 0 {
			destroy_projection_set(set)
			return .Corruption
		}
		seen |= bit
		for {
			row, row_present, row_parse_error := store_format.next_projection_row(&decoder)
			if row_parse_error != .None {
				destroy_projection_set(set)
				return format_error(row_parse_error)
			}
			if !row_present do break
			if row_error := append_loaded_projection_row(set, decoder.Kind, row, generation, dataset_digest); row_error != .None {
				destroy_projection_set(set)
				return row_error
			}
		}
	}
	if seen != 0x0f { destroy_projection_set(set); return .Corruption }
	set.gspo.valid, set.gosp.valid, set.gpos.valid, set.posg.valid, set.valid = true, true, true, true, true
	return .None
}
