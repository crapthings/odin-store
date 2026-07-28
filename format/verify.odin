// Read-only manifest-closure verification. It intentionally has no file I/O:
// callers provide bytes selected by an inspector, backup tool, or future Store.
package format

Extent_Input :: struct { bytes: []byte }

@(private) Record_View :: struct {
	type: u8,
	body: []byte,
}

@(private) next_record :: proc(payload: []byte, position: ^int) -> (Record_View, bool, Error) {
	if position^ == len(payload) do return {}, false, .None
	if position^ < 0 || len(payload) - position^ < 8 do return {}, false, .Record
	type := payload[position^]
	version := payload[position^ + 1]
	flags, flags_ok := read_u16_le(payload, position^ + 2)
	body_bytes, body_ok := read_u32_le(payload, position^ + 4)
	if !flags_ok || !body_ok || type == 0 || version != 1 || flags != 0 || body_bytes > MAX_RECORD_PAYLOAD do return {}, false, .Record
	body_start := position^ + 8
	if u64(body_bytes) > u64(len(payload) - body_start) do return {}, false, .Record
	body_end := body_start + int(body_bytes)
	padded_end := (body_end + 7) & ~int(7)
	if padded_end < body_end || padded_end > len(payload) || !all_zero(payload[body_end:padded_end]) do return {}, false, .Record
	position^ = padded_end
	return {type = type, body = payload[body_start:body_end]}, true, .None
}

@(private) id_equal :: proc(left, right: [16]byte) -> bool {
	for index in 0..<len(left) do if left[index] != right[index] do return false
	return true
}

@(private) digest_equal :: proc(left, right: [32]byte) -> bool {
	for index in 0..<len(left) do if left[index] != right[index] do return false
	return true
}

@(private) Manifest_Root :: struct {
	generation:      u64,
	parent_id:       [16]byte,
	parent_digest:   [32]byte,
	base_id:         [16]byte,
	base_generation: u64,
	next_scope:      u64,
	next_term:       u64,
	next_triple:     u64,
	next_membership: u64,
	next_evidence:   u64,
	dataset_digest:  [32]byte,
	ledger_digest:   [32]byte,
}

@(private) parse_manifest_root :: proc(body: []byte) -> (Manifest_Root, Error) {
	if len(body) != 184 do return {}, .Record
	generation, generation_ok := read_u64_le(body, 0)
	parent_id, parent_id_ok := copy_16(body, 8)
	parent_digest, parent_digest_ok := copy_32(body, 24)
	base_id, base_id_ok := copy_16(body, 56)
	base_generation, base_generation_ok := read_u64_le(body, 72)
	next_scope, scope_ok := read_u64_le(body, 80)
	next_term, term_ok := read_u64_le(body, 88)
	next_triple, triple_ok := read_u64_le(body, 96)
	next_membership, membership_ok := read_u64_le(body, 104)
	next_evidence, evidence_ok := read_u64_le(body, 112)
	dataset_digest, dataset_ok := copy_32(body, 120)
	ledger_digest, ledger_ok := copy_32(body, 152)
	if !generation_ok || !parent_id_ok || !parent_digest_ok || !base_id_ok || !base_generation_ok || !scope_ok || !term_ok || !triple_ok || !membership_ok || !evidence_ok || !dataset_ok || !ledger_ok do return {}, .Record
	if next_scope == 0 || next_term == 0 || next_triple == 0 || next_membership == 0 || next_evidence == 0 do return {}, .Record
	if generation == 0 {
		if !all_zero(parent_id[:]) || !all_zero(parent_digest[:]) || !all_zero(base_id[:]) || base_generation != 0 do return {}, .Record
	} else if all_zero(parent_id[:]) || all_zero(parent_digest[:]) || all_zero(base_id[:]) || base_generation > generation {
		return {}, .Record
	}
	return {
		generation = generation,
		parent_id = parent_id,
		parent_digest = parent_digest,
		base_id = base_id,
		base_generation = base_generation,
		next_scope = next_scope,
		next_term = next_term,
		next_triple = next_triple,
		next_membership = next_membership,
		next_evidence = next_evidence,
		dataset_digest = dataset_digest,
		ledger_digest = ledger_digest,
	}, .None
}

// Manifest_Info is the reader-facing subset of MANIFEST_ROOT. It lets the
// S4 kernel discover immutable extent filenames without granting it access to
// the verifier's mutable replay state.
Manifest_Info :: struct {
	Generation:       u64,
	Parent_ID:        [16]byte,
	Parent_Digest:    [32]byte,
	Base_ID:          [16]byte,
	Base_Generation:  u64,
	Next_Scope:       u64,
	Next_Term:        u64,
	Next_Triple:      u64,
	Next_Membership:  u64,
	Next_Evidence:    u64,
	Dataset_Digest:   [32]byte,
	Ledger_Digest:    [32]byte,
}

// Operational_Manifest_Info is present only in an S6 feature container. The
// semantic MANIFEST_ROOT remains byte-for-byte unchanged so old S5 manifests
// retain their reader compatibility.
Operational_Manifest_Info :: struct {
	Generation:         u64,
	Next_Document:      u64,
	Next_Locator:       u64,
	Next_Chunk:         u64,
	Next_Attempt:       u64,
	Next_Evidence_Link: u64,
	Next_Review:        u64,
	Operational_Digest: [32]byte,
}

// Operational_Index_Kind identifies rebuildable S6 lookup structures. They
// are never semantic authority: their exact rows must be reproducible from
// OPERATIONAL_ROOT's immutable extent closure.
Operational_Index_Kind :: enum u16 {
	Q6_Document = 1,
	Q7_Attempt  = 2,
	Q8_Label    = 3,
	Q9_Candidate_Provenance = 4,
}

Operational_Index_Descriptor :: struct {
	Extent:             Extent_Descriptor,
	Kind:               Operational_Index_Kind,
	Format_Version:     u16,
	Source_Generation:  u64,
	Operational_Digest: [32]byte,
}

@(private) Operational_Root :: struct {
	generation:         u64,
	next_document:      u64,
	next_locator:       u64,
	next_chunk:         u64,
	next_attempt:       u64,
	next_evidence_link: u64,
	next_review:        u64,
	operational_digest: [32]byte,
}

@(private) parse_operational_root :: proc(body: []byte) -> (Operational_Root, Error) {
	if len(body) != 96 do return {}, .Record
	generation, generation_ok := read_u64_le(body, 0)
	next_document, document_ok := read_u64_le(body, 8)
	next_locator, locator_ok := read_u64_le(body, 16)
	next_chunk, chunk_ok := read_u64_le(body, 24)
	next_attempt, attempt_ok := read_u64_le(body, 32)
	next_evidence_link, evidence_ok := read_u64_le(body, 40)
	next_review, review_ok := read_u64_le(body, 48)
	operational_digest, digest_ok := copy_32(body, 56)
	if !generation_ok || !document_ok || !locator_ok || !chunk_ok || !attempt_ok || !evidence_ok || !review_ok || !digest_ok ||
		next_document == 0 || next_locator == 0 || next_chunk == 0 || next_attempt == 0 || next_evidence_link == 0 || next_review == 0 || all_zero(operational_digest[:]) || !all_zero(body[88:96]) {
		return {}, .Record
	}
	return {
		generation = generation,
		next_document = next_document,
		next_locator = next_locator,
		next_chunk = next_chunk,
		next_attempt = next_attempt,
		next_evidence_link = next_evidence_link,
		next_review = next_review,
		operational_digest = operational_digest,
	}, .None
}

@(private) operational_manifest_info :: proc(root: Operational_Root) -> Operational_Manifest_Info {
	return {
		Generation = root.generation,
		Next_Document = root.next_document,
		Next_Locator = root.next_locator,
		Next_Chunk = root.next_chunk,
		Next_Attempt = root.next_attempt,
		Next_Evidence_Link = root.next_evidence_link,
		Next_Review = root.next_review,
		Operational_Digest = root.operational_digest,
	}
}

@(private) manifest_info :: proc(root: Manifest_Root) -> Manifest_Info {
	return {
		Generation = root.generation,
		Parent_ID = root.parent_id,
		Parent_Digest = root.parent_digest,
		Base_ID = root.base_id,
		Base_Generation = root.base_generation,
		Next_Scope = root.next_scope,
		Next_Term = root.next_term,
		Next_Triple = root.next_triple,
		Next_Membership = root.next_membership,
		Next_Evidence = root.next_evidence,
		Dataset_Digest = root.dataset_digest,
		Ledger_Digest = root.ledger_digest,
	}
}

@(private) Extent_Ref :: struct {
	id:               [16]byte,
	kind:             Object_Kind,
	generation:       u64,
	first_sequence:   u64,
	last_sequence:    u64,
	record_count:     u32,
	payload_digest:   [32]byte,
}

// Extent_Descriptor is one manifest-ordered immutable semantic extent. Its
// fields are copied from the checked EXTENT_REF record; the caller must still
// load the named file and call verify_semantic_container for full closure
// validation.
Extent_Descriptor :: struct {
	ID:               [16]byte,
	Kind:             Object_Kind,
	Generation:       u64,
	First_Sequence:   u64,
	Last_Sequence:    u64,
	Record_Count:     u32,
	Payload_Digest:   [32]byte,
}

// Projection_Kind identifies one fixed physical ordering of the same live
// Membership relation. It is deliberately separate from Object_Kind: all four
// files are `.Projection` objects, while this value says how their entries are
// sorted.
Projection_Kind :: enum u16 {
	GSPO = 1,
	GOSP = 2,
	GPOS = 3,
	POSG = 4,
}

// Projection_Descriptor is the immutable filename/address information carried
// by a PROJECTION_REF. Source_Generation and Dataset_Digest bind the derived
// layout to the semantic closure it was built from.
Projection_Descriptor :: struct {
	Extent:            Extent_Descriptor,
	Kind:              Projection_Kind,
	Format_Version:    u16,
	Source_Generation: u64,
	Dataset_Digest:    [32]byte,
}

@(private) extent_descriptor :: proc(reference: Extent_Ref) -> Extent_Descriptor {
	return {
		ID = reference.id,
		Kind = reference.kind,
		Generation = reference.generation,
		First_Sequence = reference.first_sequence,
		Last_Sequence = reference.last_sequence,
		Record_Count = reference.record_count,
		Payload_Digest = reference.payload_digest,
	}
}

// Manifest_Index is an allocation-owned logical index of one manifest. It is
// deliberately just enough to locate its extent closure; truth remains in the
// immutable files and must be verified again by the caller.
Manifest_Index :: struct {
	Info:            Manifest_Info,
	Has_Operational: bool,
	Operational:     Operational_Manifest_Info,
	Extents:         [dynamic]Extent_Descriptor,
	Projections:     [dynamic]Projection_Descriptor,
	Operational_Extents: [dynamic]Extent_Descriptor,
	Operational_Indexes: [dynamic]Operational_Index_Descriptor,
}

destroy_manifest_index :: proc(index: ^Manifest_Index) {
	if index == nil do return
	delete(index.Operational_Indexes)
	delete(index.Operational_Extents)
	delete(index.Projections)
	delete(index.Extents)
	index^ = {}
}

// parse_manifest_index validates manifest framing and manifest record order,
// but does not read referenced files. It is the read-only filename discovery
// half of a full container verification.
parse_manifest_index :: proc(manifest_bytes: []byte) -> (Manifest_Index, Error) {
	manifest, manifest_error := parse_manifest(manifest_bytes)
	if manifest_error != .None do return {}, manifest_error
	payload := object_payload(manifest_bytes, manifest)
	position := 0
	first, exists, first_error := next_record(payload, &position)
	if first_error != .None || !exists || first.type != 0x40 do return {}, .Record
	root, root_error := parse_manifest_root(first.body)
	if root_error != .None || root.generation != manifest.generation do return {}, root_error == .None ? .Record : root_error
	result := Manifest_Index{
		Info = manifest_info(root),
		Extents = make([dynamic]Extent_Descriptor),
		Projections = make([dynamic]Projection_Descriptor),
		Operational_Extents = make([dynamic]Extent_Descriptor),
		Operational_Indexes = make([dynamic]Operational_Index_Descriptor),
	}
	defer if root_error != .None { destroy_manifest_index(&result) }
	base_seen := root.generation == 0
	next_sequence := u64(1)
	projection_phase := false
	operational_root_seen := false
	operational_extent_phase := false
	operational_index_phase := false
	projection_mask := u8(0)
	operational_next_sequence := u64(1)
	for {
		record, present, record_error := next_record(payload, &position)
		if record_error != .None { destroy_manifest_index(&result); return {}, record_error }
		if !present do break
		switch record.type {
		case 0x43:
			if operational_root_seen || len(result.Extents) != 0 || len(result.Projections) != 0 || projection_phase {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			operational_root, operational_error := parse_operational_root(record.body)
			if operational_error != .None || operational_root.generation != root.generation {
				destroy_manifest_index(&result)
				return {}, operational_error == .None ? .Record : operational_error
			}
			result.Has_Operational = true
			result.Operational = operational_manifest_info(operational_root)
			operational_root_seen = true
		case 0x41:
			if projection_phase || operational_extent_phase { destroy_manifest_index(&result); return {}, .Record }
			reference, reference_error := parse_extent_ref(record.body)
			if reference_error != .None { destroy_manifest_index(&result); return {}, reference_error }
			if reference.kind != .Semantic_Checkpoint && reference.kind != .Semantic_Delta { destroy_manifest_index(&result); return {}, .Record }
			if root.generation == 0 || reference.generation > root.generation ||
				reference.first_sequence != next_sequence || reference.last_sequence - reference.first_sequence + 1 != u64(reference.record_count) ||
				reference.last_sequence == max(u64) {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			next_sequence = reference.last_sequence + 1
			if !base_seen && id_equal(reference.id, root.base_id) {
				if reference.kind != .Semantic_Checkpoint || reference.generation != root.base_generation {
					destroy_manifest_index(&result)
					return {}, .Record
				}
				base_seen = true
			}
			for prior in result.Extents {
				if id_equal(prior.ID, reference.id) { destroy_manifest_index(&result); return {}, .Record }
			}
			for prior in result.Projections {
				if id_equal(prior.Extent.ID, reference.id) { destroy_manifest_index(&result); return {}, .Record }
			}
			if _, append_error := append(&result.Extents, extent_descriptor(reference)); append_error != nil {
				destroy_manifest_index(&result)
				return {}, .Out_Of_Memory
			}
		case 0x42:
			if operational_extent_phase { destroy_manifest_index(&result); return {}, .Record }
			projection_phase = true
			reference, reference_error := parse_projection_ref(record.body)
			if reference_error != .None { destroy_manifest_index(&result); return {}, reference_error }
			if root.generation == 0 || reference.Extent.Generation != root.generation ||
				reference.Extent.First_Sequence != 1 || reference.Extent.Last_Sequence != u64(reference.Extent.Record_Count) ||
				reference.Source_Generation != root.generation || !digest_equal(reference.Dataset_Digest, root.dataset_digest) {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			layout_bit := u8(1) << u8(u16(reference.Kind) - 1)
			if projection_mask & layout_bit != 0 { destroy_manifest_index(&result); return {}, .Record }
			projection_mask |= layout_bit
			for prior in result.Extents {
				if id_equal(prior.ID, reference.Extent.ID) { destroy_manifest_index(&result); return {}, .Record }
			}
			for prior in result.Projections {
				if id_equal(prior.Extent.ID, reference.Extent.ID) { destroy_manifest_index(&result); return {}, .Record }
			}
			if _, append_error := append(&result.Projections, reference); append_error != nil {
				destroy_manifest_index(&result)
				return {}, .Out_Of_Memory
			}
		case 0x44:
			if !operational_root_seen || operational_index_phase { destroy_manifest_index(&result); return {}, .Record }
			operational_extent_phase = true
			reference, reference_error := parse_operational_extent_ref(record.body)
			if reference_error != .None { destroy_manifest_index(&result); return {}, reference_error }
			if reference.Generation > root.generation || reference.First_Sequence != operational_next_sequence ||
				reference.Last_Sequence - reference.First_Sequence + 1 != u64(reference.Record_Count) || reference.Last_Sequence == max(u64) {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			operational_next_sequence = reference.Last_Sequence + 1
			if len(result.Operational_Extents) == 0 && reference.Kind != .Operational_Checkpoint {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			if len(result.Operational_Extents) != 0 && reference.Kind != .Operational_Delta {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			for prior in result.Extents do if id_equal(prior.ID, reference.ID) { destroy_manifest_index(&result); return {}, .Record }
			for prior in result.Projections do if id_equal(prior.Extent.ID, reference.ID) { destroy_manifest_index(&result); return {}, .Record }
			for prior in result.Operational_Extents do if id_equal(prior.ID, reference.ID) { destroy_manifest_index(&result); return {}, .Record }
			if _, append_error := append(&result.Operational_Extents, reference); append_error != nil {
				destroy_manifest_index(&result)
				return {}, .Out_Of_Memory
			}
		case 0x45:
			if !operational_root_seen || len(result.Operational_Extents) == 0 { destroy_manifest_index(&result); return {}, .Record }
			operational_index_phase = true
			reference, reference_error := parse_operational_index_ref(record.body)
			if reference_error != .None { destroy_manifest_index(&result); return {}, reference_error }
			if reference.Source_Generation != root.generation || !digest_equal(reference.Operational_Digest, result.Operational.Operational_Digest) ||
				reference.Extent.Generation != root.generation || reference.Extent.First_Sequence != 1 || reference.Extent.Last_Sequence != u64(reference.Extent.Record_Count) {
				destroy_manifest_index(&result)
				return {}, .Record
			}
			if reference.Kind == .Q8_Label { destroy_manifest_index(&result); return {}, .Record }
			expected_kind: Operational_Index_Kind
			switch len(result.Operational_Indexes) {
			case 0: expected_kind = .Q6_Document
			case 1: expected_kind = .Q7_Attempt
			case 2: expected_kind = .Q9_Candidate_Provenance
			case: destroy_manifest_index(&result); return {}, .Record
			}
			if reference.Kind != expected_kind { destroy_manifest_index(&result); return {}, .Record }
			for prior in result.Extents do if id_equal(prior.ID, reference.Extent.ID) { destroy_manifest_index(&result); return {}, .Record }
			for prior in result.Projections do if id_equal(prior.Extent.ID, reference.Extent.ID) { destroy_manifest_index(&result); return {}, .Record }
			for prior in result.Operational_Extents do if id_equal(prior.ID, reference.Extent.ID) { destroy_manifest_index(&result); return {}, .Record }
			for prior in result.Operational_Indexes do if id_equal(prior.Extent.ID, reference.Extent.ID) { destroy_manifest_index(&result); return {}, .Record }
			if _, append_error := append(&result.Operational_Indexes, reference); append_error != nil {
				destroy_manifest_index(&result)
				return {}, .Out_Of_Memory
			}
		case:
			destroy_manifest_index(&result)
			return {}, .Record
		}
	}
	if position != len(payload) || (root.generation == 0 && (!result.Has_Operational && (len(result.Extents) != 0 || len(result.Projections) != 0))) ||
		!base_seen || (len(result.Projections) != 0 && len(result.Projections) != 4) ||
		(result.Has_Operational && len(result.Operational_Extents) == 0) ||
		(!result.Has_Operational && len(result.Operational_Extents) != 0) {
		destroy_manifest_index(&result)
		return {}, .Record
	}
	return result, .None
}

@(private) parse_operational_index_kind :: proc(value: u16) -> (Operational_Index_Kind, bool) {
	switch value {
	case u16(Operational_Index_Kind.Q6_Document), u16(Operational_Index_Kind.Q7_Attempt), u16(Operational_Index_Kind.Q8_Label), u16(Operational_Index_Kind.Q9_Candidate_Provenance): return Operational_Index_Kind(value), true
	case: return {}, false
	}
}

@(private) parse_operational_index_ref :: proc(body: []byte) -> (Operational_Index_Descriptor, Error) {
	if len(body) != 136 do return {}, .Record
	extent, extent_error := parse_extent_ref(body[:88])
	if extent_error != .None do return {}, extent_error
	kind_raw, kind_ok := read_u16_le(body, 88)
	version, version_ok := read_u16_le(body, 90)
	source_generation, source_ok := read_u64_le(body, 96)
	operational_digest, digest_ok := copy_32(body, 104)
	kind, parsed_kind := parse_operational_index_kind(kind_raw)
	if !kind_ok || !version_ok || !source_ok || !digest_ok || !parsed_kind || extent.kind != .Operational_Index || version != 1 || all_zero(operational_digest[:]) || !all_zero(body[92:96]) do return {}, .Record
	return {
		Extent = extent_descriptor(extent),
		Kind = kind,
		Format_Version = version,
		Source_Generation = source_generation,
		Operational_Digest = operational_digest,
	}, .None
}

@(private) parse_projection_kind :: proc(value: u16) -> (Projection_Kind, bool) {
	switch value {
	case u16(Projection_Kind.GSPO), u16(Projection_Kind.GOSP), u16(Projection_Kind.GPOS), u16(Projection_Kind.POSG): return Projection_Kind(value), true
	case: return {}, false
	}
}

@(private) parse_projection_ref :: proc(body: []byte) -> (Projection_Descriptor, Error) {
	if len(body) != 136 do return {}, .Record
	id, id_ok := copy_16(body, 0)
	kind_raw, kind_raw_ok := read_u16_le(body, 16)
	generation, generation_ok := read_u64_le(body, 24)
	first_sequence, first_ok := read_u64_le(body, 32)
	last_sequence, last_ok := read_u64_le(body, 40)
	record_count, count_ok := read_u32_le(body, 48)
	digest, digest_ok := copy_32(body, 56)
	projection_raw, projection_raw_ok := read_u16_le(body, 88)
	format_version, version_ok := read_u16_le(body, 90)
	source_generation, source_ok := read_u64_le(body, 96)
	dataset_digest, dataset_ok := copy_32(body, 104)
	kind, kind_ok := parse_kind(kind_raw)
	projection, projection_ok := parse_projection_kind(projection_raw)
	if !id_ok || !kind_raw_ok || !generation_ok || !first_ok || !last_ok || !count_ok || !digest_ok || !projection_raw_ok || !version_ok || !source_ok || !dataset_ok || !kind_ok || !projection_ok do return {}, .Record
	if !all_zero(body[18:24]) || !all_zero(body[52:56]) || !all_zero(body[92:96]) || all_zero(id[:]) ||
		kind != .Projection || format_version != 1 || record_count == 0 || first_sequence > last_sequence {
		return {}, .Record
	}
	return {
		Extent = {ID = id, Kind = kind, Generation = generation, First_Sequence = first_sequence, Last_Sequence = last_sequence, Record_Count = record_count, Payload_Digest = digest},
		Kind = projection,
		Format_Version = format_version,
		Source_Generation = source_generation,
		Dataset_Digest = dataset_digest,
	}, .None
}

@(private) parse_extent_ref :: proc(body: []byte) -> (Extent_Ref, Error) {
	if len(body) != 88 do return {}, .Record
	id, id_ok := copy_16(body, 0)
	kind_raw, kind_raw_ok := read_u16_le(body, 16)
	generation, generation_ok := read_u64_le(body, 24)
	first_sequence, first_ok := read_u64_le(body, 32)
	last_sequence, last_ok := read_u64_le(body, 40)
	record_count, count_ok := read_u32_le(body, 48)
	digest, digest_ok := copy_32(body, 56)
	kind, kind_ok := parse_kind(kind_raw)
	if !id_ok || !kind_raw_ok || !generation_ok || !first_ok || !last_ok || !count_ok || !digest_ok || !kind_ok do return {}, .Record
	if !all_zero(body[18:24]) || !all_zero(body[52:56]) || all_zero(id[:]) || kind == .Manifest || kind == .Projection do return {}, .Record
	if record_count == 0 || first_sequence > last_sequence do return {}, .Record
	return {id = id, kind = kind, generation = generation, first_sequence = first_sequence, last_sequence = last_sequence, record_count = record_count, payload_digest = digest}, .None
}

@(private) parse_operational_extent_ref :: proc(body: []byte) -> (Extent_Descriptor, Error) {
	reference, reference_error := parse_extent_ref(body)
	if reference_error != .None do return {}, reference_error
	if reference.kind != .Operational_Checkpoint && reference.kind != .Operational_Delta do return {}, .Record
	return extent_descriptor(reference), .None
}

@(private) object_payload :: proc(data: []byte, object: Object) -> []byte {
	return data[OBJECT_HEADER_BYTES:OBJECT_HEADER_BYTES + int(object.payload_bytes)]
}

@(private) find_and_verify_extent :: proc(reference: Extent_Ref, inputs: []Extent_Input) -> Error {
	found := false
	for input in inputs {
		object, object_error := parse_extent(input.bytes)
		if object_error != .None do return object_error
		if !id_equal(object.object_id, reference.id) do continue
		if found do return .Header
		found = true
		if object.kind != reference.kind ||
			object.generation != reference.generation ||
			object.first_sequence != reference.first_sequence ||
			object.last_sequence != reference.last_sequence ||
			object.record_count != reference.record_count ||
			!digest_equal(object.payload_digest, reference.payload_digest) {
			return .Header
		}
	}
	return found ? .None : .Header
}

@(private) verify_manifest_records :: proc(manifest_bytes: []byte, manifest: Object, inputs: []Extent_Input) -> (Manifest_Root, Error) {
	payload := object_payload(manifest_bytes, manifest)
	position := 0
	first, exists, first_error := next_record(payload, &position)
	if first_error != .None || !exists || first.type != 0x40 do return {}, .Record
	root, root_error := parse_manifest_root(first.body)
	if root_error != .None || root.generation != manifest.generation do return {}, root_error == .None ? .Record : root_error
	references := 0
	base_seen := root.generation == 0
	next_sequence := u64(1)
	for {
		record, present, record_error := next_record(payload, &position)
		if record_error != .None do return {}, record_error
		if !present do break
		if record.type != 0x41 do return {}, .Record
		reference, reference_error := parse_extent_ref(record.body)
		if reference_error != .None do return {}, reference_error
		if root.generation == 0 do return {}, .Record
		if reference.generation > root.generation do return {}, .Record
		if reference.first_sequence != next_sequence || reference.last_sequence - reference.first_sequence + 1 != u64(reference.record_count) do return {}, .Record
		if reference.last_sequence == max(u64) do return {}, .Record
		next_sequence = reference.last_sequence + 1
		if !base_seen && id_equal(reference.id, root.base_id) {
			if reference.kind != .Semantic_Checkpoint || reference.generation != root.base_generation do return {}, .Record
			base_seen = true
		}
		// Re-parse prior refs from the start. Manifests are bounded, and this
		// keeps the inspector allocation-free and free of hidden hash identity.
		prior_position := 0
		_, _, _ = next_record(payload, &prior_position)
		for _ in 0..<references {
			prior_record, prior_present, prior_error := next_record(payload, &prior_position)
			if prior_error != .None || !prior_present || prior_record.type != 0x41 do return {}, .Record
			prior_reference, prior_reference_error := parse_extent_ref(prior_record.body)
			if prior_reference_error != .None do return {}, prior_reference_error
			if id_equal(prior_reference.id, reference.id) do return {}, .Record
		}
		if extent_error := find_and_verify_extent(reference, inputs); extent_error != .None do return {}, extent_error
		references += 1
	}
	if position != len(payload) || (root.generation == 0 && references != 0) || !base_seen || references != len(inputs) do return {}, .Record
	return root, .None
}

@(private) head_equal :: proc(left, right: Head) -> bool {
	return left.epoch == right.epoch && left.generation == right.generation &&
		id_equal(left.container_id, right.container_id) && id_equal(left.manifest_id, right.manifest_id) &&
	digest_equal(left.manifest_digest, right.manifest_digest) && digest_equal(left.dataset_digest, right.dataset_digest) && digest_equal(left.ledger_digest, right.ledger_digest) && digest_equal(left.operational_digest, right.operational_digest)
}

// select_published_head applies the S3 alternating-Head recovery rule without
// performing any file I/O. Native open paths and backup tools use it before
// resolving the immutable manifest named by the selected Head.
select_published_head :: proc(a, b: []byte) -> (Head, Error) {
	first, first_error := parse_head(a)
	second, second_error := parse_head(b)
	first_valid, second_valid := first_error == .None, second_error == .None
	if !first_valid && first_error != .Empty do return {}, first_error
	if !second_valid && second_error != .Empty do return {}, second_error
	if !first_valid && !second_valid do return {}, .Header
	if first_valid && !second_valid do return first, .None
	if !first_valid && second_valid do return second, .None
	if first.epoch > second.epoch do return first, .None
	if second.epoch > first.epoch do return second, .None
	return head_equal(first, second) ? first : Head{}, head_equal(first, second) ? .None : .Header
}

// verify_container validates the selected Head, its immutable manifest, and
// every supplied referenced extent. It is intentionally writer-free and is the
// recovery/backup inspector's semantic closure boundary before S4.
verify_container :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, extents: []Extent_Input) -> Error {
	format_header, format_error := parse_format(format_bytes)
	if format_error != .None do return format_error
	// S6.2b has not yet added OPERATIONAL_ROOT/extent replay to this generic
	// semantic verifier. Recognize the feature at the framing boundary, but do
	// not let a semantic-only closure certify an operational container.
	if format_header.operational_ledger do return .Feature
	head, head_error := select_published_head(head_a, head_b)
	if head_error != .None do return head_error
	if !id_equal(head.container_id, format_header.container_id) do return .Header
	if !format_header.operational_ledger && !all_zero(head.operational_digest[:]) do return .Header
	if !sha256_matches(manifest_bytes, head.manifest_digest) do return .Digest
	manifest, manifest_error := parse_manifest(manifest_bytes)
	if manifest_error != .None do return manifest_error
	if !id_equal(manifest.object_id, head.manifest_id) || manifest.generation != head.generation do return .Header
	root, root_error := verify_manifest_records(manifest_bytes, manifest, extents)
	if root_error != .None do return root_error
	if !digest_equal(root.dataset_digest, head.dataset_digest) || !digest_equal(root.ledger_digest, head.ledger_digest) do return .Digest
	return .None
}

// verify_semantic_container adds atom-level validation to verify_container.
// `extents` must be supplied in the manifest's EXTENT_REF order; this makes
// Membership lifetime replay explicit and keeps the verifier allocation-free
// with respect to storage ordering.
verify_semantic_container :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, extents: []Extent_Input) -> Error {
	if error := verify_container(format_bytes, head_a, head_b, manifest_bytes, extents); error != .None do return error
	head, head_error := select_published_head(head_a, head_b)
	if head_error != .None do return head_error
	manifest, manifest_error := parse_manifest(manifest_bytes)
	if manifest_error != .None do return manifest_error
	root, root_error := verify_manifest_records(manifest_bytes, manifest, extents)
	if root_error != .None do return root_error
	if semantic_error := verify_semantic_extent_sequence(extents, head.generation, root); semantic_error != .None do return semantic_error
	dataset_digest, ledger_digest, digest_error := semantic_raw_digests(extents, head.generation, root)
	if digest_error != .None do return digest_error
	if !digest_equal(dataset_digest, root.dataset_digest) || !digest_equal(ledger_digest, root.ledger_digest) do return .Digest
	return .None
}
