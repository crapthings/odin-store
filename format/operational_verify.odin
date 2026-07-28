// Read-only replay and structural verification for S6 operational extents.
// It deliberately shares only the verified semantic state with the RDF
// verifier; operational records remain a separate authoritative plane.
package format

import "core:crypto/hash"
import "core:sort"
import "core:strings"
import "core:thread"
import "core:time"

@(private) Operational_Document :: struct {
	id:         u64,
	digest:     [32]byte,
	byte_count: u64,
	from:       u64,
}

@(private) Operational_Locator :: struct {
	id:       u64,
	document: u64,
	locator:  []byte,
	from:     u64,
}

@(private) Operational_Chunk :: struct {
	id:       u64,
	document: u64,
	ordinal:  u32,
	digest:   [32]byte,
	start:    u64,
	end:      u64,
	from:     u64,
}

@(private) Operational_Attempt :: struct {
	id:            u64,
	chunk:         u64,
	candidate_graph: u64,
	from:          u64,
	config_digest: [32]byte,
	profile:       []byte,
}

@(private) Operational_Evidence_Link :: struct {
	id:         u64,
	evidence:   u64,
	membership: u64,
	document:   u64,
	locator:    u64,
	chunk:      u64,
	attempt:    u64,
	from:       u64,
}

@(private) Operational_Review :: struct {
	id:              u64,
	candidate_graph: u64,
	canonical_graph: u64,
	action:          u8,
	from:            u64,
	reviewed_at:     []byte,
	key:             []byte,
}

@(private) Operational_Review_Membership :: struct { review, membership: u64 }
@(private) Operational_Review_Evidence :: struct { review, evidence_link: u64 }
@(private) Operational_Review_Canonical :: struct { review, membership: u64 }

@(private) Operational_Locator_Key :: struct { document: u64, locator: string }
@(private) Operational_Chunk_Key :: struct { document: u64, ordinal: u32 }
@(private) Operational_Attempt_Key :: struct { chunk: u64, profile: string, config_digest: [32]byte }
@(private) Operational_Evidence_Link_Key :: struct { membership, document, locator, chunk, attempt: u64 }
@(private) Operational_Review_Link_Key :: struct { review, target: u64 }

// Operational_High_Waters is the writer-facing counterpart to the private
// OPERATIONAL_ROOT. All IDs are append-only and start at one.
Operational_High_Waters :: struct {
	Next_Document:      u64,
	Next_Locator:       u64,
	Next_Chunk:         u64,
	Next_Attempt:       u64,
	Next_Evidence_Link: u64,
	Next_Review:        u64,
}

// Operational_Verification_Profile is diagnostic-only timing from one
// successful full closure verification. Every phase still executes; it cannot
// authorize a reduced verification path.
Operational_Verification_Profile :: struct {
	Header_Manifest_Millis:              f64,
	Extent_Integrity_Millis:             f64,
	Extent_Integrity_Objects:            u64,
	Extent_Integrity_Payload_Bytes:      u64,
	Extent_Integrity_CRC_Millis:         f64,
	Extent_Integrity_SHA256_Millis:      f64,
	Extent_Integrity_Framing_Millis:     f64,
	Extent_Integrity_Structural_Millis:  f64,
	Extent_Integrity_Descriptor_Millis:  f64,
	Semantic_Digest_Millis:              f64,
	Dataset_Digest_Millis:               f64,
	Dataset_Term_Text_Millis:            f64,
	Dataset_Active_Membership_Millis:    f64,
	Dataset_Sort_Millis:                 f64,
	Dataset_Canonical_Fragment_Millis:   f64,
	Dataset_Hash_Update_Millis:          f64,
	Dataset_Hash_Final_Millis:           f64,
	Ledger_Digest_Millis:                f64,
	Ledger_Term_Text_Millis:             f64,
	Ledger_Evidence_Key_Millis:          f64,
	Ledger_Entry_Preparation_Millis:     f64,
	Ledger_Sort_Millis:                  f64,
	Ledger_Canonical_Fragment_Millis:    f64,
	Ledger_Hash_Update_Millis:           f64,
	Ledger_Hash_Update_Calls:            u64,
	Ledger_Hash_Update_Bytes:            u64,
	Ledger_Hash_Final_Millis:            f64,
	Semantic_Replay_Millis:              f64,
	Projection_Validation_Millis:        f64,
	Operational_Replay_Millis:           f64,
	Operational_Digest_Millis:           f64,
	Operational_Index_Validation_Millis: f64,
	Total_Millis:                        f64,
}

// Immutable extent bytes have no cross-extent data dependency during the
// descriptor integrity pass. Keep this cap fixed: manifest input may be
// untrusted, so it must never choose the number of OS threads to create.
MAX_INTEGRITY_VALIDATION_WORKERS :: 4

@(private) Integrity_Verification_Task :: struct {
	descriptor: Extent_Descriptor,
	input:      Extent_Input,
	error:      Error,
	profile:    Extent_Integrity_Profile,
}

@(private) Integrity_Verification_Worker :: struct {
	tasks:           []Integrity_Verification_Task,
	task_indices:    [dynamic]int,
	collect_profile: bool,
}

@(private) accumulate_object_parse_profile :: proc(destination, source: ^Object_Parse_Profile) {
	if destination == nil || source == nil do return
	destination.Objects += source.Objects
	destination.Payload_Bytes += source.Payload_Bytes
	destination.CRC_Millis += source.CRC_Millis
	destination.SHA256_Millis += source.SHA256_Millis
	destination.Framing_Millis += source.Framing_Millis
	destination.Structural_Millis += source.Structural_Millis
}

@(private) accumulate_extent_integrity_profile :: proc(destination, source: ^Extent_Integrity_Profile) {
	if destination == nil || source == nil do return
	accumulate_object_parse_profile(&destination.Object, &source.Object)
	destination.Descriptor_Millis += source.Descriptor_Millis
}

@(private) integrity_validation_worker :: proc(data: rawptr) {
	worker := cast(^Integrity_Verification_Worker)data
	for task_index in worker.task_indices {
		task := &worker.tasks[task_index]
		observer := worker.collect_profile ? &task.profile : nil
		task.error = verify_descriptor_input_with_profile(task.descriptor, task.input, observer)
	}
}

@(private) verify_descriptor_inputs_sequential :: proc(tasks: []Integrity_Verification_Task, profile: ^Extent_Integrity_Profile) -> Error {
	for &task in tasks {
		observer := profile == nil ? nil : &task.profile
		task.error = verify_descriptor_input_with_profile(task.descriptor, task.input, observer)
		if task.error != .None do return task.error
		if profile != nil do accumulate_extent_integrity_profile(profile, &task.profile)
	}
	return .None
}

// verify_descriptor_inputs_bounded validates every selected immutable extent
// byte-for-byte. Workers can run independent checks concurrently, but results
// are joined and examined in manifest order, preserving the serial verifier's
// externally visible error precedence.
@(private) verify_descriptor_inputs_bounded :: proc(tasks: []Integrity_Verification_Task, profile: ^Extent_Integrity_Profile) -> Error {
	if len(tasks) < 2 do return verify_descriptor_inputs_sequential(tasks, profile)
	when !thread.IS_SUPPORTED {
		return verify_descriptor_inputs_sequential(tasks, profile)
	} else {
		worker_count := min(len(tasks), MAX_INTEGRITY_VALIDATION_WORKERS)
		order := make([dynamic]int)
		defer delete(order)
		for index in 0..<len(tasks) do if _, append_error := append(&order, index); append_error != nil do return .Out_Of_Memory
		// Stable descending size order is a bounded LPT schedule: it keeps a
		// large semantic checkpoint from being needlessly queued behind small
		// derived indexes while retaining deterministic assignment.
		for index in 1..<len(order) {
			current := order[index]
			position := index
			for position > 0 && len(tasks[order[position - 1]].input.bytes) < len(tasks[current].input.bytes) {
				order[position] = order[position - 1]
				position -= 1
			}
			order[position] = current
		}
		workers: [MAX_INTEGRITY_VALIDATION_WORKERS]Integrity_Verification_Worker
		defer {
			for &worker in workers do delete(worker.task_indices)
		}
		workloads: [MAX_INTEGRITY_VALIDATION_WORKERS]u64
		for task_index in order {
			selected := 0
			for worker in 1..<worker_count do if workloads[worker] < workloads[selected] do selected = worker
			if _, append_error := append(&workers[selected].task_indices, task_index); append_error != nil do return .Out_Of_Memory
			workloads[selected] += u64(len(tasks[task_index].input.bytes))
		}
		threads: [MAX_INTEGRITY_VALIDATION_WORKERS]^thread.Thread
		started := 0
		for index in 0..<worker_count {
			workers[index].tasks = tasks
			workers[index].collect_profile = profile != nil
			threads[index] = thread.create_and_start_with_data(rawptr(&workers[index]), integrity_validation_worker)
			if threads[index] == nil do break
			started += 1
		}
		for index in 0..<started do thread.destroy(threads[index])
		if started != worker_count do return .Out_Of_Memory
		for &task in tasks {
			if task.error != .None do return task.error
			if profile != nil do accumulate_extent_integrity_profile(profile, &task.profile)
		}
		return .None
	}
}

@(private) Operational_State :: struct {
	documents:        [dynamic]Operational_Document,
	locators:         [dynamic]Operational_Locator,
	chunks:           [dynamic]Operational_Chunk,
	attempts:         [dynamic]Operational_Attempt,
	evidence_links:   [dynamic]Operational_Evidence_Link,
	reviews:          [dynamic]Operational_Review,
	review_members:   [dynamic]Operational_Review_Membership,
	review_evidence:  [dynamic]Operational_Review_Evidence,
	review_canonical: [dynamic]Operational_Review_Canonical,
	document_index:   map[[32]byte]bool,
	locator_index:    map[Operational_Locator_Key]bool,
	chunk_index:      map[Operational_Chunk_Key]bool,
	attempt_index:    map[Operational_Attempt_Key]bool,
	evidence_link_index: map[Operational_Evidence_Link_Key]bool,
	review_index:     map[string]bool,
	review_member_index: map[Operational_Review_Link_Key]bool,
	review_evidence_index: map[Operational_Review_Link_Key]bool,
	review_canonical_index: map[Operational_Review_Link_Key]bool,
}

// Verified_Operational_Closure is an opaque, single-owner handoff created
// only by the complete operational closure verifier. Its private states are
// never exposed directly; consumers can read checked value views until they
// destroy the handoff.
Verified_Operational_Closure :: struct {
	semantic:           Semantic_State,
	operational:        Operational_State,
	generation:         u64,
	dataset_digest:     [32]byte,
	ledger_digest:      [32]byte,
	operational_digest: [32]byte,
	valid:              bool,
}

Verified_Semantic_Counts :: struct {
	Scopes, Terms, Triples, Memberships, Evidence: u64,
}

Verified_Scope :: struct { ID: u64, Key: []byte }
Verified_Term :: struct { ID: u64, Kind: u8, Scope: u64, Value, Language, Datatype: []byte }
Verified_Triple :: struct { ID, Subject, Predicate, Object: u64 }
Verified_Membership :: struct { ID, Graph, Triple, From, Until: u64 }
Verified_Evidence :: struct { ID, Membership, From: u64, Source, Locator: []byte }

destroy_verified_operational_closure :: proc(closure: ^Verified_Operational_Closure) {
	if closure == nil do return
	destroy_semantic_state(&closure.semantic)
	destroy_operational_state(&closure.operational)
	closure^ = {}
}

verified_operational_closure_info :: proc(closure: ^Verified_Operational_Closure) -> (generation: u64, dataset, ledger, operational: [32]byte, error: Error) {
	if closure == nil || !closure.valid do return 0, {}, {}, {}, .Record
	return closure.generation, closure.dataset_digest, closure.ledger_digest, closure.operational_digest, .None
}

verified_semantic_counts :: proc(closure: ^Verified_Operational_Closure) -> (Verified_Semantic_Counts, Error) {
	if closure == nil || !closure.valid do return {}, .Record
	return {Scopes = u64(len(closure.semantic.scopes)), Terms = u64(len(closure.semantic.terms)), Triples = u64(len(closure.semantic.triples)), Memberships = u64(len(closure.semantic.memberships)), Evidence = u64(len(closure.semantic.evidence))}, .None
}

verified_semantic_scope :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Scope, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.semantic.scopes)) do return {}, .Record
	value := closure.semantic.scopes[int(id - 1)]
	return {ID = value.id, Key = value.key}, .None
}

verified_semantic_term :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Term, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.semantic.terms)) do return {}, .Record
	value := closure.semantic.terms[int(id - 1)]
	return {ID = value.id, Kind = value.kind, Scope = value.scope, Value = value.value, Language = value.language, Datatype = value.datatype}, .None
}

verified_semantic_triple :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Triple, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.semantic.triples)) do return {}, .Record
	value := closure.semantic.triples[int(id - 1)]
	return {ID = value.id, Subject = value.subject, Predicate = value.predicate, Object = value.object}, .None
}

verified_semantic_membership :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Membership, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.semantic.memberships)) do return {}, .Record
	value := closure.semantic.memberships[int(id - 1)]
	return {ID = value.id, Graph = value.graph, Triple = value.triple, From = value.from, Until = value.until}, .None
}

verified_semantic_evidence :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Evidence, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.semantic.evidence)) do return {}, .Record
	value := closure.semantic.evidence[int(id - 1)]
	return {ID = value.id, Membership = value.membership, From = value.from, Source = value.source, Locator = value.locator}, .None
}

Verified_Operational_Counts :: struct {
	Documents, Locators, Chunks, Attempts, Evidence_Links, Reviews, Review_Members, Review_Evidence, Review_Canonical: u64,
}

Verified_Document :: struct { ID: u64, Digest: [32]byte, Byte_Count, From: u64 }
Verified_Locator :: struct { ID, Document, From: u64, Locator: []byte }
Verified_Chunk :: struct { ID, Document: u64, Ordinal: u32, Digest: [32]byte, Start, End, From: u64 }
Verified_Attempt :: struct { ID, Chunk, Candidate_Graph, From: u64, Config_Digest: [32]byte, Profile: []byte }
Verified_Evidence_Link :: struct { ID, Evidence, Membership, Document, Locator, Chunk, Attempt, From: u64 }
Verified_Review :: struct { ID, Candidate_Graph, Canonical_Graph: u64, Action: u8, From: u64, Reviewed_At, Key: []byte }
Verified_Review_Membership :: struct { Review, Membership: u64 }
Verified_Review_Evidence :: struct { Review, Evidence_Link: u64 }
Verified_Review_Canonical :: struct { Review, Membership: u64 }

verified_operational_counts :: proc(closure: ^Verified_Operational_Closure) -> (Verified_Operational_Counts, Error) {
	if closure == nil || !closure.valid do return {}, .Record
	return {
		Documents = u64(len(closure.operational.documents)), Locators = u64(len(closure.operational.locators)), Chunks = u64(len(closure.operational.chunks)),
		Attempts = u64(len(closure.operational.attempts)), Evidence_Links = u64(len(closure.operational.evidence_links)), Reviews = u64(len(closure.operational.reviews)),
		Review_Members = u64(len(closure.operational.review_members)), Review_Evidence = u64(len(closure.operational.review_evidence)), Review_Canonical = u64(len(closure.operational.review_canonical)),
	}, .None
}

verified_operational_document :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Document, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.documents)) do return {}, .Record
	value := closure.operational.documents[int(id - 1)]
	return {ID = value.id, Digest = value.digest, Byte_Count = value.byte_count, From = value.from}, .None
}

verified_operational_locator :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Locator, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.locators)) do return {}, .Record
	value := closure.operational.locators[int(id - 1)]
	return {ID = value.id, Document = value.document, From = value.from, Locator = value.locator}, .None
}

verified_operational_chunk :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Chunk, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.chunks)) do return {}, .Record
	value := closure.operational.chunks[int(id - 1)]
	return {ID = value.id, Document = value.document, Ordinal = value.ordinal, Digest = value.digest, Start = value.start, End = value.end, From = value.from}, .None
}

verified_operational_attempt :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Attempt, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.attempts)) do return {}, .Record
	value := closure.operational.attempts[int(id - 1)]
	return {ID = value.id, Chunk = value.chunk, Candidate_Graph = value.candidate_graph, From = value.from, Config_Digest = value.config_digest, Profile = value.profile}, .None
}

verified_operational_evidence_link :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Evidence_Link, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.evidence_links)) do return {}, .Record
	value := closure.operational.evidence_links[int(id - 1)]
	return {ID = value.id, Evidence = value.evidence, Membership = value.membership, Document = value.document, Locator = value.locator, Chunk = value.chunk, Attempt = value.attempt, From = value.from}, .None
}

verified_operational_review :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Review, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.reviews)) do return {}, .Record
	value := closure.operational.reviews[int(id - 1)]
	return {ID = value.id, Candidate_Graph = value.candidate_graph, Canonical_Graph = value.canonical_graph, Action = value.action, From = value.from, Reviewed_At = value.reviewed_at, Key = value.key}, .None
}

verified_operational_review_membership :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Review_Membership, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.review_members)) do return {}, .Record
	value := closure.operational.review_members[int(id - 1)]
	return {Review = value.review, Membership = value.membership}, .None
}

verified_operational_review_evidence :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Review_Evidence, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.review_evidence)) do return {}, .Record
	value := closure.operational.review_evidence[int(id - 1)]
	return {Review = value.review, Evidence_Link = value.evidence_link}, .None
}

verified_operational_review_canonical :: proc(closure: ^Verified_Operational_Closure, id: u64) -> (Verified_Review_Canonical, Error) {
	if closure == nil || !closure.valid || id == 0 || id > u64(len(closure.operational.review_canonical)) do return {}, .Record
	value := closure.operational.review_canonical[int(id - 1)]
	return {Review = value.review, Membership = value.membership}, .None
}

@(private) init_operational_state :: proc(state: ^Operational_State) -> Error {
	state^ = {
		documents = make([dynamic]Operational_Document),
		locators = make([dynamic]Operational_Locator),
		chunks = make([dynamic]Operational_Chunk),
		attempts = make([dynamic]Operational_Attempt),
		evidence_links = make([dynamic]Operational_Evidence_Link),
		reviews = make([dynamic]Operational_Review),
		review_members = make([dynamic]Operational_Review_Membership),
		review_evidence = make([dynamic]Operational_Review_Evidence),
		review_canonical = make([dynamic]Operational_Review_Canonical),
		document_index = make(map[[32]byte]bool),
		locator_index = make(map[Operational_Locator_Key]bool),
		chunk_index = make(map[Operational_Chunk_Key]bool),
		attempt_index = make(map[Operational_Attempt_Key]bool),
		evidence_link_index = make(map[Operational_Evidence_Link_Key]bool),
		review_index = make(map[string]bool),
		review_member_index = make(map[Operational_Review_Link_Key]bool),
		review_evidence_index = make(map[Operational_Review_Link_Key]bool),
		review_canonical_index = make(map[Operational_Review_Link_Key]bool),
	}
	return .None
}

@(private) destroy_operational_state :: proc(state: ^Operational_State) {
	if state == nil do return
	delete(state.review_canonical_index)
	delete(state.review_evidence_index)
	delete(state.review_member_index)
	delete(state.review_index)
	delete(state.evidence_link_index)
	delete(state.attempt_index)
	delete(state.chunk_index)
	delete(state.locator_index)
	delete(state.document_index)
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

@(private) operational_document_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Document, bool) {
	if id == 0 || id > u64(len(state.documents)) do return nil, false
	return &state.documents[int(id - 1)], true
}

@(private) operational_locator_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Locator, bool) {
	if id == 0 || id > u64(len(state.locators)) do return nil, false
	return &state.locators[int(id - 1)], true
}

@(private) operational_chunk_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Chunk, bool) {
	if id == 0 || id > u64(len(state.chunks)) do return nil, false
	return &state.chunks[int(id - 1)], true
}

@(private) operational_attempt_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Attempt, bool) {
	if id == 0 || id > u64(len(state.attempts)) do return nil, false
	return &state.attempts[int(id - 1)], true
}

@(private) operational_link_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Evidence_Link, bool) {
	if id == 0 || id > u64(len(state.evidence_links)) do return nil, false
	return &state.evidence_links[int(id - 1)], true
}

@(private) operational_review_for :: proc(state: ^Operational_State, id: u64) -> (^Operational_Review, bool) {
	if id == 0 || id > u64(len(state.reviews)) do return nil, false
	return &state.reviews[int(id - 1)], true
}

@(private) semantic_named_graph :: proc(semantic: ^Semantic_State, id: u64) -> bool {
	term, found := term_for(semantic, id)
	return found && (term.kind == 0 || term.kind == 1)
}

@(private) semantic_evidence_for :: proc(semantic: ^Semantic_State, id: u64) -> (^Evidence_Value, bool) {
	if id == 0 || id > u64(len(semantic.evidence)) do return nil, false
	return &semantic.evidence[int(id - 1)], true
}

@(private) valid_operational_from :: proc(value, generation: u64) -> bool {
	return value != 0 && value <= generation
}

@(private) parse_operational_document :: proc(state: ^Operational_State, body: []byte, generation: u64) -> Error {
	if len(body) != 56 do return .Record
	id, id_ok := read_u64_le(body, 0)
	digest, digest_ok := copy_32(body, 8)
	byte_count, byte_count_ok := read_u64_le(body, 40)
	from, from_ok := read_u64_le(body, 48)
	if !id_ok || !digest_ok || !byte_count_ok || !from_ok || id != u64(len(state.documents) + 1) || all_zero(digest[:]) || !valid_operational_from(from, generation) || state.document_index[digest] do return .Record
	if _, append_error := append(&state.documents, Operational_Document{id = id, digest = digest, byte_count = byte_count, from = from}); append_error != nil do return .Out_Of_Memory
	state.document_index[digest] = true
	return .None
}

@(private) parse_operational_locator :: proc(state: ^Operational_State, body: []byte, generation: u64) -> Error {
	if len(body) < 28 do return .Record
	id, id_ok := read_u64_le(body, 0)
	document, document_ok := read_u64_le(body, 8)
	from, from_ok := read_u64_le(body, 16)
	position := 24
	locator, locator_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !id_ok || !document_ok || !from_ok || !locator_ok || position != len(body) || id != u64(len(state.locators) + 1) || len(locator) == 0 || !valid_operational_from(from, generation) do return .Record
	if _, found := operational_document_for(state, document); !found do return .Record
	key := Operational_Locator_Key{document = document, locator = string(locator)}
	if state.locator_index[key] do return .Record
	if _, append_error := append(&state.locators, Operational_Locator{id = id, document = document, locator = locator, from = from}); append_error != nil do return .Out_Of_Memory
	state.locator_index[key] = true
	return .None
}

@(private) parse_operational_chunk :: proc(state: ^Operational_State, body: []byte, generation: u64) -> Error {
	if len(body) != 80 do return .Record
	id, id_ok := read_u64_le(body, 0)
	document, document_ok := read_u64_le(body, 8)
	ordinal, ordinal_ok := read_u32_le(body, 16)
	digest, digest_ok := copy_32(body, 24)
	start, start_ok := read_u64_le(body, 56)
	end, end_ok := read_u64_le(body, 64)
	from, from_ok := read_u64_le(body, 72)
	if !id_ok || !document_ok || !ordinal_ok || !digest_ok || !start_ok || !end_ok || !from_ok || !all_zero(body[20:24]) || id != u64(len(state.chunks) + 1) || all_zero(digest[:]) || end < start || !valid_operational_from(from, generation) do return .Record
	document_value, document_found := operational_document_for(state, document)
	if !document_found || end > document_value.byte_count || from != document_value.from do return .Record
	key := Operational_Chunk_Key{document = document, ordinal = ordinal}
	if state.chunk_index[key] do return .Record
	if _, append_error := append(&state.chunks, Operational_Chunk{id = id, document = document, ordinal = ordinal, digest = digest, start = start, end = end, from = from}); append_error != nil do return .Out_Of_Memory
	state.chunk_index[key] = true
	return .None
}

@(private) parse_operational_attempt :: proc(state: ^Operational_State, semantic: ^Semantic_State, body: []byte, generation: u64) -> Error {
	if len(body) < 68 do return .Record
	id, id_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	candidate_graph, graph_ok := read_u64_le(body, 16)
	from, from_ok := read_u64_le(body, 24)
	config_digest, config_ok := copy_32(body, 32)
	position := 64
	profile, profile_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !id_ok || !chunk_ok || !graph_ok || !from_ok || !config_ok || !profile_ok || position != len(body) || id != u64(len(state.attempts) + 1) || len(profile) == 0 || all_zero(config_digest[:]) || !valid_operational_from(from, generation) || !semantic_named_graph(semantic, candidate_graph) do return .Record
	chunk_value, chunk_found := operational_chunk_for(state, chunk)
	if !chunk_found || from < chunk_value.from do return .Record
	key := Operational_Attempt_Key{chunk = chunk, profile = string(profile), config_digest = config_digest}
	if state.attempt_index[key] do return .Record
	if _, append_error := append(&state.attempts, Operational_Attempt{id = id, chunk = chunk, candidate_graph = candidate_graph, from = from, config_digest = config_digest, profile = profile}); append_error != nil do return .Out_Of_Memory
	state.attempt_index[key] = true
	return .None
}

@(private) parse_operational_evidence_link :: proc(state: ^Operational_State, semantic: ^Semantic_State, body: []byte, generation: u64) -> Error {
	if len(body) != 64 do return .Record
	id, id_ok := read_u64_le(body, 0)
	evidence, evidence_ok := read_u64_le(body, 8)
	membership, membership_ok := read_u64_le(body, 16)
	document, document_ok := read_u64_le(body, 24)
	locator, locator_ok := read_u64_le(body, 32)
	chunk, chunk_ok := read_u64_le(body, 40)
	attempt, attempt_ok := read_u64_le(body, 48)
	from, from_ok := read_u64_le(body, 56)
	if !id_ok || !evidence_ok || !membership_ok || !document_ok || !locator_ok || !chunk_ok || !attempt_ok || !from_ok || id != u64(len(state.evidence_links) + 1) || !valid_operational_from(from, generation) do return .Record
	evidence_value, evidence_found := semantic_evidence_for(semantic, evidence)
	membership_value, membership_found := membership_for(semantic, membership)
	locator_value, locator_found := operational_locator_for(state, locator)
	chunk_value, chunk_found := operational_chunk_for(state, chunk)
	attempt_value, attempt_found := operational_attempt_for(state, attempt)
	document_value, document_found := operational_document_for(state, document)
	if !evidence_found || !membership_found || !locator_found || !chunk_found || !attempt_found || !document_found || evidence_value.membership != membership || locator_value.document != document || chunk_value.document != document || attempt_value.chunk != chunk || evidence_value.from > from || membership_value.from > from || (membership_value.until != 0 && membership_value.until <= from) || document_value.from > from || locator_value.from > from || chunk_value.from > from || attempt_value.from > from do return .Record
	key := Operational_Evidence_Link_Key{membership = membership, document = document, locator = locator, chunk = chunk, attempt = attempt}
	if state.evidence_link_index[key] do return .Record
	if _, append_error := append(&state.evidence_links, Operational_Evidence_Link{id = id, evidence = evidence, membership = membership, document = document, locator = locator, chunk = chunk, attempt = attempt, from = from}); append_error != nil do return .Out_Of_Memory
	state.evidence_link_index[key] = true
	return .None
}

@(private) parse_operational_review :: proc(state: ^Operational_State, semantic: ^Semantic_State, body: []byte, generation: u64) -> Error {
	if len(body) < 48 do return .Record
	id, id_ok := read_u64_le(body, 0)
	candidate_graph, candidate_ok := read_u64_le(body, 8)
	canonical_graph, canonical_ok := read_u64_le(body, 16)
	action := body[24]
	from, from_ok := read_u64_le(body, 32)
	position := 40
	reviewed_at, reviewed_at_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	key, key_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !id_ok || !candidate_ok || !canonical_ok || !from_ok || !reviewed_at_ok || !key_ok || position != len(body) || !all_zero(body[25:32]) || id != u64(len(state.reviews) + 1) || action > 2 || candidate_graph == canonical_graph || len(reviewed_at) == 0 || len(key) == 0 || !valid_operational_from(from, generation) || !semantic_named_graph(semantic, candidate_graph) || !semantic_named_graph(semantic, canonical_graph) do return .Record
	if state.review_index[string(key)] do return .Record
	if _, append_error := append(&state.reviews, Operational_Review{id = id, candidate_graph = candidate_graph, canonical_graph = canonical_graph, action = action, from = from, reviewed_at = reviewed_at, key = key}); append_error != nil do return .Out_Of_Memory
	state.review_index[string(key)] = true
	return .None
}

@(private) parse_review_membership :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 16 do return .Record
	review, review_ok := read_u64_le(body, 0)
	membership, membership_ok := read_u64_le(body, 8)
	if !review_ok || !membership_ok do return .Record
	if _, found := operational_review_for(state, review); !found do return .Record
	key := Operational_Review_Link_Key{review = review, target = membership}
	if state.review_member_index[key] do return .Record
	if _, append_error := append(&state.review_members, Operational_Review_Membership{review = review, membership = membership}); append_error != nil do return .Out_Of_Memory
	state.review_member_index[key] = true
	return .None
}

@(private) parse_review_evidence :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 16 do return .Record
	review, review_ok := read_u64_le(body, 0)
	evidence_link, link_ok := read_u64_le(body, 8)
	if !review_ok || !link_ok do return .Record
	if _, found := operational_review_for(state, review); !found do return .Record
	if _, found := operational_link_for(state, evidence_link); !found do return .Record
	key := Operational_Review_Link_Key{review = review, target = evidence_link}
	if state.review_evidence_index[key] do return .Record
	if _, append_error := append(&state.review_evidence, Operational_Review_Evidence{review = review, evidence_link = evidence_link}); append_error != nil do return .Out_Of_Memory
	state.review_evidence_index[key] = true
	return .None
}

@(private) parse_review_canonical :: proc(state: ^Operational_State, body: []byte) -> Error {
	if len(body) != 16 do return .Record
	review, review_ok := read_u64_le(body, 0)
	membership, membership_ok := read_u64_le(body, 8)
	if !review_ok || !membership_ok do return .Record
	if _, found := operational_review_for(state, review); !found do return .Record
	key := Operational_Review_Link_Key{review = review, target = membership}
	if state.review_canonical_index[key] do return .Record
	if _, append_error := append(&state.review_canonical, Operational_Review_Canonical{review = review, membership = membership}); append_error != nil do return .Out_Of_Memory
	state.review_canonical_index[key] = true
	return .None
}

@(private) operational_phase :: proc(record_type: u8) -> int {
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

@(private) apply_operational_extent :: proc(state: ^Operational_State, semantic: ^Semantic_State, object: Object, bytes: []byte, generation: u64, require_anchor: bool) -> Error {
	if object.kind != .Operational_Checkpoint && object.kind != .Operational_Delta do return .Object_Kind
	payload := object_payload(bytes, object)
	position, count, phase := 0, u32(0), -1
	first := true
	for {
		record, present, record_error := next_record(payload, &position)
		if record_error != .None do return record_error
		if !present do break
		current_phase := operational_phase(record.type)
		if current_phase < 0 || current_phase < phase || (first && require_anchor && record.type != 0x29) || (!first && record.type == 0x29) || (!require_anchor && record.type == 0x29) do return .Record
		phase = current_phase
		var_error: Error
		switch record.type {
		case 0x29:
			if len(record.body) != 8 do return .Record
			anchor_generation, anchor_ok := read_u64_le(record.body, 0)
			if !anchor_ok || anchor_generation != object.generation do return .Record
		case 0x20: var_error = parse_operational_document(state, record.body, generation)
		case 0x21: var_error = parse_operational_locator(state, record.body, generation)
		case 0x22: var_error = parse_operational_chunk(state, record.body, generation)
		case 0x23: var_error = parse_operational_attempt(state, semantic, record.body, generation)
		case 0x24: var_error = parse_operational_evidence_link(state, semantic, record.body, generation)
		case 0x25: var_error = parse_operational_review(state, semantic, record.body, generation)
		case 0x26: var_error = parse_review_membership(state, record.body)
		case 0x27: var_error = parse_review_evidence(state, record.body)
		case 0x28: var_error = parse_review_canonical(state, record.body)
		}
		if var_error != .None do return var_error
		if count == max(u32) do return .Record
		count += 1
		first = false
	}
	if count != object.record_count || first || position != len(payload) do return .Record
	return .None
}

@(private) final_operational_invariants :: proc(state: ^Operational_State, semantic: ^Semantic_State, generation: u64, highs: Operational_High_Waters) -> Error {
	if highs.Next_Document != u64(len(state.documents) + 1) || highs.Next_Locator != u64(len(state.locators) + 1) || highs.Next_Chunk != u64(len(state.chunks) + 1) || highs.Next_Attempt != u64(len(state.attempts) + 1) || highs.Next_Evidence_Link != u64(len(state.evidence_links) + 1) || highs.Next_Review != u64(len(state.reviews) + 1) do return .Record
	locator_counts := make([]u64, len(state.documents))
	defer delete(locator_counts)
	chunk_counts := make([]u64, len(state.documents))
	defer delete(chunk_counts)
	for locator in state.locators {
		document, document_found := operational_document_for(state, locator.document)
		if !document_found || locator.from < document.from do return .Record
		locator_counts[int(locator.document - 1)] += 1
	}
	for count in locator_counts do if count == 0 do return .Record
	for chunk in state.chunks {
		document, document_found := operational_document_for(state, chunk.document)
		if !document_found || chunk.from != document.from do return .Record
		chunk_counts[int(chunk.document - 1)] += 1
	}
	for count, document_index in chunk_counts {
		for ordinal in 0..<count {
			if !state.chunk_index[{document = u64(document_index + 1), ordinal = u32(ordinal)}] do return .Record
		}
	}
	for attempt in state.attempts {
		chunk, chunk_found := operational_chunk_for(state, attempt.chunk)
		if !chunk_found || attempt.from < chunk.from do return .Record
	}
	for record in state.review_members {
		review, review_found := operational_review_for(state, record.review)
		membership, membership_found := membership_for(semantic, record.membership)
		if !review_found || !membership_found || membership.graph != review.candidate_graph || membership.from > review.from || (membership.until != 0 && membership.until <= review.from) || review.from > generation do return .Record
	}
	for record in state.review_evidence {
		review, review_found := operational_review_for(state, record.review)
		link, link_found := operational_link_for(state, record.evidence_link)
		membership, membership_found := membership_for(semantic, link.membership)
		if !review_found || !link_found || !membership_found || membership.graph != review.candidate_graph || link.from > review.from || membership.from > review.from || (membership.until != 0 && membership.until <= review.from) do return .Record
		if !state.review_member_index[{review = record.review, target = link.membership}] do return .Record
	}
	for record in state.review_canonical {
		review, review_found := operational_review_for(state, record.review)
		membership, membership_found := membership_for(semantic, record.membership)
		if !review_found || !membership_found || membership.graph != review.canonical_graph || membership.from > review.from || (membership.until != 0 && membership.until <= review.from) || review.from > generation do return .Record
		if review.action == 1 do return .Record
	}
	return .None
}

// load_operational_state is the common replay boundary used by the inspector
// and by writer-side proposed-closure validation. It intentionally accepts no
// native index or on-disk lookup table as input.
@(private) load_operational_state :: proc(state: ^Operational_State, semantic: ^Semantic_State, extents: []Extent_Input, generation: u64, highs: Operational_High_Waters) -> Error {
	if semantic == nil || len(extents) == 0 do return .Record
	if init_error := init_operational_state(state); init_error != .None do return init_error
	for input, index in extents {
		object, object_error := parse_extent(input.bytes)
		if object_error != .None do return object_error
		if object.generation > generation || (index == 0 && object.kind != .Operational_Checkpoint) || (index != 0 && object.kind != .Operational_Delta) do return .Record
		if apply_error := apply_operational_extent(state, semantic, object, input.bytes, generation, index == 0); apply_error != .None do return apply_error
	}
	return final_operational_invariants(state, semantic, generation, highs)
}

// verify_operational_extent_sequence replays one manifest-ordered operational
// closure against an already verified semantic closure. It intentionally has
// no file I/O and does not trust native maps or projection files.
@(private) verify_operational_extent_sequence :: proc(semantic: ^Semantic_State, extents: []Extent_Input, generation: u64, highs: Operational_High_Waters) -> Error {
	state: Operational_State
	if load_error := load_operational_state(&state, semantic, extents, generation, highs); load_error != .None {
		destroy_operational_state(&state)
		return load_error
	}
	defer destroy_operational_state(&state)
	return .None
}

@(private) operational_write_digest_key :: proc(builder: ^strings.Builder, value: [32]byte) -> bool {
	hex := "0123456789abcdef"
	for part in value {
		if !ledger_write_byte(builder, hex[part >> 4]) || !ledger_write_byte(builder, hex[part & 0xf]) do return false
	}
	return true
}

@(private) operational_write_document_key :: proc(builder: ^strings.Builder, value: Operational_Document) -> bool {
	return operational_write_digest_key(builder, value.digest) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.byte_count)
}

@(private) operational_write_chunk_key :: proc(builder: ^strings.Builder, state: ^Operational_State, value: Operational_Chunk) -> bool {
	document, document_found := operational_document_for(state, value.document)
	return document_found && operational_write_document_key(builder, document^) && ledger_write_byte(builder, '|') &&
		ledger_write_u64(builder, u64(value.ordinal)) && ledger_write_byte(builder, '|') && operational_write_digest_key(builder, value.digest) &&
		ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.start) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.end)
}

@(private) operational_write_graph_key :: proc(builder: ^strings.Builder, semantic: ^Semantic_State, graph: u64) -> bool {
	if graph == 0 do return ledger_write_text(builder, "D")
	term, term_found := term_for(semantic, graph)
	return term_found && ledger_write_term(builder, term)
}

@(private) operational_write_attempt_key :: proc(builder: ^strings.Builder, state: ^Operational_State, semantic: ^Semantic_State, value: Operational_Attempt) -> bool {
	chunk, chunk_found := operational_chunk_for(state, value.chunk)
	return chunk_found && operational_write_chunk_key(builder, state, chunk^) && ledger_write_byte(builder, '|') &&
		ledger_write_field(builder, value.profile) && ledger_write_byte(builder, '|') && operational_write_digest_key(builder, value.config_digest) &&
		ledger_write_byte(builder, '|') && operational_write_graph_key(builder, semantic, value.candidate_graph)
}

@(private) operational_write_evidence_link_key :: proc(builder: ^strings.Builder, state: ^Operational_State, semantic: ^Semantic_State, value: Operational_Evidence_Link) -> bool {
	membership, membership_found := membership_for(semantic, value.membership)
	document, document_found := operational_document_for(state, value.document)
	locator, locator_found := operational_locator_for(state, value.locator)
	chunk, chunk_found := operational_chunk_for(state, value.chunk)
	attempt, attempt_found := operational_attempt_for(state, value.attempt)
	evidence, evidence_found := semantic_evidence_for(semantic, value.evidence)
	return membership_found && document_found && locator_found && chunk_found && attempt_found && evidence_found &&
		locator.document == document.id && chunk.document == document.id && attempt.chunk == chunk.id && evidence.membership == membership.id &&
		ledger_write_membership(builder, semantic, membership^) && ledger_write_byte(builder, '|') &&
		operational_write_document_key(builder, document^) && ledger_write_byte(builder, '|') && ledger_write_field(builder, locator.locator) && ledger_write_byte(builder, '|') &&
		operational_write_chunk_key(builder, state, chunk^) && ledger_write_byte(builder, '|') &&
		operational_write_attempt_key(builder, state, semantic, attempt^) && ledger_write_byte(builder, '|') &&
		ledger_write_field(builder, evidence.source) && ledger_write_byte(builder, '|') && ledger_write_field(builder, evidence.locator)
}

// This writer-digest path is intentionally separate from the verified-open
// semantic ledger path. It constructs a proposed operational digest while a
// transaction is being committed, where the authoritative state is already
// materialized. Keep ownership explicit because every stored line is cloned.
@(private) ledger_append_line :: proc(lines: ^[dynamic]string, builder: ^strings.Builder) -> Error {
	owned, clone_error := strings.clone(strings.to_string(builder^))
	if clone_error != nil do return .Out_Of_Memory
	if _, append_error := append(lines, owned); append_error != nil {
		delete(owned)
		return .Out_Of_Memory
	}
	return .None
}

@(private) ledger_destroy_lines :: proc(lines: ^[dynamic]string) {
	if lines == nil do return
	for line in lines^ do delete(line)
	delete(lines^)
}

@(private) ledger_sort_lines :: proc(lines: ^[dynamic]string) {
	if lines == nil do return
	sort.sort({
		collection = rawptr(lines),
		len = proc(it: sort.Interface) -> int { return len((cast(^[dynamic]string)it.collection)^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			values := cast(^[dynamic]string)it.collection
			return values^[left] < values^[right]
		},
		swap = proc(it: sort.Interface, left, right: int) {
			values := cast(^[dynamic]string)it.collection
			values^[left], values^[right] = values^[right], values^[left]
		},
	})
}

@(private) operational_append_digest_line :: proc(lines: ^[dynamic]string, builder: ^strings.Builder) -> Error {
	if !ledger_write_byte(builder, '\n') do return .Out_Of_Memory
	return ledger_append_line(lines, builder)
}

// operational_raw_digest_reference is retained only as a small-corpus test
// oracle for the typed implementation below. It deliberately follows
// reference.operational_state_digest byte-for-byte, but allocates one complete
// canonical string per record before sorting.
@(private) operational_raw_digest_reference :: proc(state: ^Operational_State, semantic: ^Semantic_State, generation: u64) -> ([32]byte, Error) {
	lines := make([dynamic]string)
	defer ledger_destroy_lines(&lines)
	for value in state.documents {
		builder := strings.builder_make()
		if !ledger_write_text(&builder, "D|") || !operational_write_document_key(&builder, value) || !ledger_write_byte(&builder, '|') || !ledger_write_u64(&builder, value.from) {
			strings.builder_destroy(&builder)
			return {}, .Out_Of_Memory
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.locators {
		document, document_found := operational_document_for(state, value.document)
		builder := strings.builder_make()
		if !document_found || !ledger_write_text(&builder, "L|") || !operational_write_document_key(&builder, document^) || !ledger_write_byte(&builder, '|') || !ledger_write_field(&builder, value.locator) || !ledger_write_byte(&builder, '|') || !ledger_write_u64(&builder, value.from) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.chunks {
		builder := strings.builder_make()
		if !ledger_write_text(&builder, "C|") || !operational_write_chunk_key(&builder, state, value) || !ledger_write_byte(&builder, '|') || !ledger_write_u64(&builder, value.from) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.attempts {
		builder := strings.builder_make()
		if !ledger_write_text(&builder, "A|") || !operational_write_attempt_key(&builder, state, semantic, value) || !ledger_write_byte(&builder, '|') || !ledger_write_u64(&builder, value.from) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.evidence_links {
		builder := strings.builder_make()
		if !ledger_write_text(&builder, "X|") || !operational_write_evidence_link_key(&builder, state, semantic, value) || !ledger_write_byte(&builder, '|') || !ledger_write_u64(&builder, value.from) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.reviews {
		builder := strings.builder_make()
		if !ledger_write_text(&builder, "R|") || !ledger_write_field(&builder, value.key) || !ledger_write_byte(&builder, '|') ||
			!operational_write_graph_key(&builder, semantic, value.candidate_graph) || !ledger_write_byte(&builder, '|') ||
			!operational_write_graph_key(&builder, semantic, value.canonical_graph) || !ledger_write_byte(&builder, '|') ||
			!ledger_write_u64(&builder, u64(value.action)) || !ledger_write_byte(&builder, '|') || !ledger_write_field(&builder, value.reviewed_at) || !ledger_write_byte(&builder, '|') || !ledger_write_u64(&builder, value.from) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.review_members {
		review, review_found := operational_review_for(state, value.review)
		membership, membership_found := membership_for(semantic, value.membership)
		builder := strings.builder_make()
		if !review_found || !membership_found || !ledger_write_text(&builder, "RM|") || !ledger_write_field(&builder, review.key) || !ledger_write_byte(&builder, '|') || !ledger_write_membership(&builder, semantic, membership^) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.review_evidence {
		review, review_found := operational_review_for(state, value.review)
		link, link_found := operational_link_for(state, value.evidence_link)
		builder := strings.builder_make()
		if !review_found || !link_found || !ledger_write_text(&builder, "RX|") || !ledger_write_field(&builder, review.key) || !ledger_write_byte(&builder, '|') || !operational_write_evidence_link_key(&builder, state, semantic, link^) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	for value in state.review_canonical {
		review, review_found := operational_review_for(state, value.review)
		membership, membership_found := membership_for(semantic, value.membership)
		builder := strings.builder_make()
		if !review_found || !membership_found || !ledger_write_text(&builder, "RC|") || !ledger_write_field(&builder, review.key) || !ledger_write_byte(&builder, '|') || !ledger_write_membership(&builder, semantic, membership^) {
			strings.builder_destroy(&builder)
			return {}, .Record
		}
		error := operational_append_digest_line(&lines, &builder)
		strings.builder_destroy(&builder)
		if error != .None do return {}, error
	}
	ledger_sort_lines(&lines)
	canonical := strings.builder_make()
	defer strings.builder_destroy(&canonical)
	if !ledger_write_text(&canonical, "odin-store-operational-v1|") || !ledger_write_u64(&canonical, generation) || !ledger_write_byte(&canonical, '\n') do return {}, .Out_Of_Memory
	for line in lines do if !ledger_write_text(&canonical, line) do return {}, .Out_Of_Memory
	result: [32]byte
	hash.hash_string_to_buffer(hash.Algorithm.SHA256, strings.to_string(canonical), result[:])
	return result, .None
}

// The normal operational digest path sorts compact typed references. It keeps
// only the canonical fragments needed by comparisons, then emits the same
// bytes directly into the final digest builder. No local IDs participate in
// the emitted identity.
@(private) Operational_Digest_Entry_Kind :: enum u8 {
	Attempt = 1,
	Chunk,
	Document,
	Locator,
	Review_Canonical,
	Review_Member,
	Review_Evidence,
	Review,
	Evidence_Link,
}

@(private) Operational_Digest_Entry_Ref :: struct { kind: Operational_Digest_Entry_Kind, id: u64 }

@(private) Operational_Digest_Field_Cache :: struct {
	locators:         [dynamic]string,
	attempt_profiles: [dynamic]string,
	review_keys:      [dynamic]string,
	reviewed_at:      [dynamic]string,
}

@(private) Operational_Digest_Sort_Context :: struct {
	entries:       ^[dynamic]Operational_Digest_Entry_Ref,
	state:         ^Operational_State,
	semantic:      ^Semantic_State,
	term_texts:    ^[dynamic]string,
	evidence_keys: ^[dynamic]Ledger_Evidence_Key,
	fields:        ^Operational_Digest_Field_Cache,
}

@(private) destroy_operational_digest_field_values :: proc(values: ^[dynamic]string) {
	if values == nil do return
	for value, index in values^ do if index != 0 do delete(value)
	delete(values^)
}

@(private) destroy_operational_digest_field_cache :: proc(cache: ^Operational_Digest_Field_Cache) {
	if cache == nil do return
	destroy_operational_digest_field_values(&cache.locators)
	destroy_operational_digest_field_values(&cache.attempt_profiles)
	destroy_operational_digest_field_values(&cache.review_keys)
	destroy_operational_digest_field_values(&cache.reviewed_at)
	cache^ = {}
}

@(private) append_operational_digest_field :: proc(values: ^[dynamic]string, value: []byte) -> Error {
	encoded, encoded_error := ledger_field_text(value)
	if encoded_error != .None do return encoded_error
	if _, append_error := append(values, encoded); append_error != nil {
		delete(encoded)
		return .Out_Of_Memory
	}
	return .None
}

@(private) make_operational_digest_field_cache :: proc(state: ^Operational_State) -> (Operational_Digest_Field_Cache, Error) {
	if state == nil do return {}, .Record
	cache := Operational_Digest_Field_Cache{
		locators = make([dynamic]string),
		attempt_profiles = make([dynamic]string),
		review_keys = make([dynamic]string),
		reviewed_at = make([dynamic]string),
	}
	if _, append_error := append(&cache.locators, ""); append_error != nil { destroy_operational_digest_field_cache(&cache); return {}, .Out_Of_Memory }
	if _, append_error := append(&cache.attempt_profiles, ""); append_error != nil { destroy_operational_digest_field_cache(&cache); return {}, .Out_Of_Memory }
	if _, append_error := append(&cache.review_keys, ""); append_error != nil { destroy_operational_digest_field_cache(&cache); return {}, .Out_Of_Memory }
	if _, append_error := append(&cache.reviewed_at, ""); append_error != nil { destroy_operational_digest_field_cache(&cache); return {}, .Out_Of_Memory }
	for value in state.locators {
		if field_error := append_operational_digest_field(&cache.locators, value.locator); field_error != .None { destroy_operational_digest_field_cache(&cache); return {}, field_error }
	}
	for value in state.attempts {
		if field_error := append_operational_digest_field(&cache.attempt_profiles, value.profile); field_error != .None { destroy_operational_digest_field_cache(&cache); return {}, field_error }
	}
	for value in state.reviews {
		if field_error := append_operational_digest_field(&cache.review_keys, value.key); field_error != .None { destroy_operational_digest_field_cache(&cache); return {}, field_error }
		if field_error := append_operational_digest_field(&cache.reviewed_at, value.reviewed_at); field_error != .None { destroy_operational_digest_field_cache(&cache); return {}, field_error }
	}
	return cache, .None
}

@(private) operational_digest_field :: proc(values: ^[dynamic]string, id: u64) -> string {
	if values == nil || id == 0 || id >= u64(len(values^)) do return ""
	return values^[int(id)]
}

@(private) operational_digest_graph_text :: proc(texts: ^[dynamic]string, graph: u64) -> string {
	return graph == 0 ? "D" : ledger_term_text(texts, graph)
}

@(private) compare_operational_digest_document_key :: proc(state: ^Operational_State, left, right: u64) -> int {
	left_value, left_found := operational_document_for(state, left)
	right_value, right_found := operational_document_for(state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_operational_digests(left_value.digest, right_value.digest); compared != 0 do return compared
	return compare_ledger_u64(left_value.byte_count, right_value.byte_count)
}

@(private) compare_operational_digest_document :: proc(state: ^Operational_State, left, right: u64) -> int {
	if compared := compare_operational_digest_document_key(state, left, right); compared != 0 do return compared
	left_value, left_found := operational_document_for(state, left)
	right_value, right_found := operational_document_for(state, right)
	if !left_found || !right_found do return 0
	return compare_ledger_u64(left_value.from, right_value.from)
}

@(private) compare_operational_digest_locator_key :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	left_value, left_found := operational_locator_for(ctx.state, left)
	right_value, right_found := operational_locator_for(ctx.state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_operational_digest_document_key(ctx.state, left_value.document, right_value.document); compared != 0 do return compared
	return compare_ledger_text(operational_digest_field(&ctx.fields.locators, left), operational_digest_field(&ctx.fields.locators, right))
}

@(private) compare_operational_digest_locator :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	if compared := compare_operational_digest_locator_key(ctx, left, right); compared != 0 do return compared
	left_value, left_found := operational_locator_for(ctx.state, left)
	right_value, right_found := operational_locator_for(ctx.state, right)
	if !left_found || !right_found do return 0
	return compare_ledger_u64(left_value.from, right_value.from)
}

@(private) compare_operational_digest_chunk_key :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	left_value, left_found := operational_chunk_for(ctx.state, left)
	right_value, right_found := operational_chunk_for(ctx.state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_operational_digest_document_key(ctx.state, left_value.document, right_value.document); compared != 0 do return compared
	if compared := compare_ledger_u64(u64(left_value.ordinal), u64(right_value.ordinal)); compared != 0 do return compared
	if compared := compare_operational_digests(left_value.digest, right_value.digest); compared != 0 do return compared
	if compared := compare_ledger_u64(left_value.start, right_value.start); compared != 0 do return compared
	return compare_ledger_u64(left_value.end, right_value.end)
}

@(private) compare_operational_digest_chunk :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	if compared := compare_operational_digest_chunk_key(ctx, left, right); compared != 0 do return compared
	left_value, left_found := operational_chunk_for(ctx.state, left)
	right_value, right_found := operational_chunk_for(ctx.state, right)
	if !left_found || !right_found do return 0
	return compare_ledger_u64(left_value.from, right_value.from)
}

@(private) compare_operational_digest_attempt_key :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	left_value, left_found := operational_attempt_for(ctx.state, left)
	right_value, right_found := operational_attempt_for(ctx.state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_operational_digest_chunk_key(ctx, left_value.chunk, right_value.chunk); compared != 0 do return compared
	if compared := compare_ledger_text(operational_digest_field(&ctx.fields.attempt_profiles, left), operational_digest_field(&ctx.fields.attempt_profiles, right)); compared != 0 do return compared
	if compared := compare_operational_digests(left_value.config_digest, right_value.config_digest); compared != 0 do return compared
	return compare_ledger_text(operational_digest_graph_text(ctx.term_texts, left_value.candidate_graph), operational_digest_graph_text(ctx.term_texts, right_value.candidate_graph))
}

@(private) compare_operational_digest_attempt :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	if compared := compare_operational_digest_attempt_key(ctx, left, right); compared != 0 do return compared
	left_value, left_found := operational_attempt_for(ctx.state, left)
	right_value, right_found := operational_attempt_for(ctx.state, right)
	if !left_found || !right_found do return 0
	return compare_ledger_u64(left_value.from, right_value.from)
}

@(private) compare_operational_digest_evidence_link_key :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	left_value, left_found := operational_link_for(ctx.state, left)
	right_value, right_found := operational_link_for(ctx.state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_ledger_membership(ctx.semantic, ctx.term_texts, left_value.membership, right_value.membership); compared != 0 do return compared
	if compared := compare_operational_digest_document_key(ctx.state, left_value.document, right_value.document); compared != 0 do return compared
	if compared := compare_operational_digest_locator_key(ctx, left_value.locator, right_value.locator); compared != 0 do return compared
	if compared := compare_operational_digest_chunk_key(ctx, left_value.chunk, right_value.chunk); compared != 0 do return compared
	if compared := compare_operational_digest_attempt_key(ctx, left_value.attempt, right_value.attempt); compared != 0 do return compared
	if compared := compare_ledger_evidence(ctx.semantic, ctx.term_texts, ctx.evidence_keys, left_value.evidence, right_value.evidence); compared != 0 do return compared
	return 0
}

@(private) compare_operational_digest_evidence_link :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	if compared := compare_operational_digest_evidence_link_key(ctx, left, right); compared != 0 do return compared
	left_value, left_found := operational_link_for(ctx.state, left)
	right_value, right_found := operational_link_for(ctx.state, right)
	if !left_found || !right_found do return 0
	return compare_ledger_u64(left_value.from, right_value.from)
}

@(private) compare_operational_digest_review :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	left_value, left_found := operational_review_for(ctx.state, left)
	right_value, right_found := operational_review_for(ctx.state, right)
	if !left_found || !right_found do return !left_found && right_found ? -1 : left_found && !right_found ? 1 : 0
	if compared := compare_ledger_text(operational_digest_field(&ctx.fields.review_keys, left), operational_digest_field(&ctx.fields.review_keys, right)); compared != 0 do return compared
	if compared := compare_ledger_text(operational_digest_graph_text(ctx.term_texts, left_value.candidate_graph), operational_digest_graph_text(ctx.term_texts, right_value.candidate_graph)); compared != 0 do return compared
	if compared := compare_ledger_text(operational_digest_graph_text(ctx.term_texts, left_value.canonical_graph), operational_digest_graph_text(ctx.term_texts, right_value.canonical_graph)); compared != 0 do return compared
	if compared := compare_ledger_u64(u64(left_value.action), u64(right_value.action)); compared != 0 do return compared
	if compared := compare_ledger_text(operational_digest_field(&ctx.fields.reviewed_at, left), operational_digest_field(&ctx.fields.reviewed_at, right)); compared != 0 do return compared
	return compare_ledger_u64(left_value.from, right_value.from)
}

@(private) compare_operational_digest_review_membership :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64, canonical: bool) -> int {
	if left == 0 || right == 0 do return left == right ? 0 : left == 0 ? -1 : 1
	if canonical {
		if left > u64(len(ctx.state.review_canonical)) || right > u64(len(ctx.state.review_canonical)) do return left > u64(len(ctx.state.review_canonical)) ? -1 : 1
		left_value := ctx.state.review_canonical[int(left - 1)]
		right_value := ctx.state.review_canonical[int(right - 1)]
		if compared := compare_ledger_text(operational_digest_field(&ctx.fields.review_keys, left_value.review), operational_digest_field(&ctx.fields.review_keys, right_value.review)); compared != 0 do return compared
		return compare_ledger_membership(ctx.semantic, ctx.term_texts, left_value.membership, right_value.membership)
	}
	if left > u64(len(ctx.state.review_members)) || right > u64(len(ctx.state.review_members)) do return left > u64(len(ctx.state.review_members)) ? -1 : 1
	left_value := ctx.state.review_members[int(left - 1)]
	right_value := ctx.state.review_members[int(right - 1)]
	if compared := compare_ledger_text(operational_digest_field(&ctx.fields.review_keys, left_value.review), operational_digest_field(&ctx.fields.review_keys, right_value.review)); compared != 0 do return compared
	return compare_ledger_membership(ctx.semantic, ctx.term_texts, left_value.membership, right_value.membership)
}

@(private) compare_operational_digest_review_evidence :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: u64) -> int {
	if left == 0 || right == 0 do return left == right ? 0 : left == 0 ? -1 : 1
	if left > u64(len(ctx.state.review_evidence)) || right > u64(len(ctx.state.review_evidence)) do return left > u64(len(ctx.state.review_evidence)) ? -1 : 1
	left_value := ctx.state.review_evidence[int(left - 1)]
	right_value := ctx.state.review_evidence[int(right - 1)]
	if compared := compare_ledger_text(operational_digest_field(&ctx.fields.review_keys, left_value.review), operational_digest_field(&ctx.fields.review_keys, right_value.review)); compared != 0 do return compared
	return compare_operational_digest_evidence_link_key(ctx, left_value.evidence_link, right_value.evidence_link)
}

@(private) compare_operational_digest_entry :: proc(ctx: ^Operational_Digest_Sort_Context, left, right: Operational_Digest_Entry_Ref) -> int {
	if left.kind != right.kind do return int(left.kind) - int(right.kind)
	switch left.kind {
	case .Attempt:          return compare_operational_digest_attempt(ctx, left.id, right.id)
	case .Chunk:            return compare_operational_digest_chunk(ctx, left.id, right.id)
	case .Document:         return compare_operational_digest_document(ctx.state, left.id, right.id)
	case .Locator:          return compare_operational_digest_locator(ctx, left.id, right.id)
	case .Review_Canonical: return compare_operational_digest_review_membership(ctx, left.id, right.id, true)
	case .Review_Member:    return compare_operational_digest_review_membership(ctx, left.id, right.id, false)
	case .Review_Evidence:  return compare_operational_digest_review_evidence(ctx, left.id, right.id)
	case .Review:           return compare_operational_digest_review(ctx, left.id, right.id)
	case .Evidence_Link:    return compare_operational_digest_evidence_link(ctx, left.id, right.id)
	}
	return 0
}

@(private) operational_digest_entry_sort_interface :: proc(ctx: ^Operational_Digest_Sort_Context) -> sort.Interface {
	return {
		collection = rawptr(ctx),
		len = proc(it: sort.Interface) -> int { return len((cast(^Operational_Digest_Sort_Context)it.collection).entries^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			value := cast(^Operational_Digest_Sort_Context)it.collection
			return compare_operational_digest_entry(value, value.entries^[left], value.entries^[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			value := cast(^Operational_Digest_Sort_Context)it.collection
			value.entries^[left], value.entries^[right] = value.entries^[right], value.entries^[left]
		},
	}
}

@(private) write_operational_digest_entry :: proc(builder: ^strings.Builder, ctx: ^Operational_Digest_Sort_Context, entry: Operational_Digest_Entry_Ref) -> Error {
	switch entry.kind {
	case .Attempt:
		value, found := operational_attempt_for(ctx.state, entry.id)
		return found && ledger_write_text(builder, "A|") && operational_write_attempt_key(builder, ctx.state, ctx.semantic, value^) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.from) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Chunk:
		value, found := operational_chunk_for(ctx.state, entry.id)
		return found && ledger_write_text(builder, "C|") && operational_write_chunk_key(builder, ctx.state, value^) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.from) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Document:
		value, found := operational_document_for(ctx.state, entry.id)
		return found && ledger_write_text(builder, "D|") && operational_write_document_key(builder, value^) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.from) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Locator:
		value, found := operational_locator_for(ctx.state, entry.id)
		document, document_found := operational_document_for(ctx.state, found ? value.document : 0)
		return found && document_found && ledger_write_text(builder, "L|") && operational_write_document_key(builder, document^) && ledger_write_byte(builder, '|') && ledger_write_field(builder, value.locator) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.from) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Review_Canonical:
		if entry.id == 0 || entry.id > u64(len(ctx.state.review_canonical)) do return .Record
		value := ctx.state.review_canonical[int(entry.id - 1)]
		review, review_found := operational_review_for(ctx.state, value.review)
		membership, membership_found := membership_for(ctx.semantic, value.membership)
		return review_found && membership_found && ledger_write_text(builder, "RC|") && ledger_write_field(builder, review.key) && ledger_write_byte(builder, '|') && ledger_write_membership(builder, ctx.semantic, membership^) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Review_Member:
		if entry.id == 0 || entry.id > u64(len(ctx.state.review_members)) do return .Record
		value := ctx.state.review_members[int(entry.id - 1)]
		review, review_found := operational_review_for(ctx.state, value.review)
		membership, membership_found := membership_for(ctx.semantic, value.membership)
		return review_found && membership_found && ledger_write_text(builder, "RM|") && ledger_write_field(builder, review.key) && ledger_write_byte(builder, '|') && ledger_write_membership(builder, ctx.semantic, membership^) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Review_Evidence:
		if entry.id == 0 || entry.id > u64(len(ctx.state.review_evidence)) do return .Record
		value := ctx.state.review_evidence[int(entry.id - 1)]
		review, review_found := operational_review_for(ctx.state, value.review)
		link, link_found := operational_link_for(ctx.state, value.evidence_link)
		return review_found && link_found && ledger_write_text(builder, "RX|") && ledger_write_field(builder, review.key) && ledger_write_byte(builder, '|') && operational_write_evidence_link_key(builder, ctx.state, ctx.semantic, link^) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Review:
		value, found := operational_review_for(ctx.state, entry.id)
		return found && ledger_write_text(builder, "R|") && ledger_write_field(builder, value.key) && ledger_write_byte(builder, '|') &&
			operational_write_graph_key(builder, ctx.semantic, value.candidate_graph) && ledger_write_byte(builder, '|') &&
			operational_write_graph_key(builder, ctx.semantic, value.canonical_graph) && ledger_write_byte(builder, '|') &&
			ledger_write_u64(builder, u64(value.action)) && ledger_write_byte(builder, '|') && ledger_write_field(builder, value.reviewed_at) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.from) && ledger_write_byte(builder, '\n') ? .None : .Record
	case .Evidence_Link:
		value, found := operational_link_for(ctx.state, entry.id)
		return found && ledger_write_text(builder, "X|") && operational_write_evidence_link_key(builder, ctx.state, ctx.semantic, value^) && ledger_write_byte(builder, '|') && ledger_write_u64(builder, value.from) && ledger_write_byte(builder, '\n') ? .None : .Record
	}
	return .Record
}

// operational_raw_digest is the normal exact operational identity path. It
// preserves the reference byte stream while avoiding a complete temporary
// line for each D/L/C/A/X/R/RM/RX/RC record.
@(private) operational_raw_digest :: proc(state: ^Operational_State, semantic: ^Semantic_State, generation: u64) -> ([32]byte, Error) {
	if state == nil || semantic == nil do return {}, .Record
	term_texts, term_text_error := make_ledger_term_texts(semantic)
	if term_text_error != .None do return {}, term_text_error
	defer destroy_ledger_term_texts(&term_texts)
	evidence_keys, evidence_key_error := make_ledger_evidence_keys(semantic)
	if evidence_key_error != .None do return {}, evidence_key_error
	defer destroy_ledger_evidence_keys(&evidence_keys)
	fields, fields_error := make_operational_digest_field_cache(state)
	if fields_error != .None do return {}, fields_error
	defer destroy_operational_digest_field_cache(&fields)
	entries := make([dynamic]Operational_Digest_Entry_Ref)
	defer delete(entries)
	for _, index in state.attempts do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Attempt, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.chunks do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Chunk, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.documents do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Document, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.locators do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Locator, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.review_canonical do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Review_Canonical, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.review_members do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Review_Member, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.review_evidence do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Review_Evidence, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.reviews do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Review, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	for _, index in state.evidence_links do if _, append_error := append(&entries, Operational_Digest_Entry_Ref{kind = .Evidence_Link, id = u64(index + 1)}); append_error != nil do return {}, .Out_Of_Memory
	ctx := Operational_Digest_Sort_Context{entries = &entries, state = state, semantic = semantic, term_texts = &term_texts, evidence_keys = &evidence_keys, fields = &fields}
	sort.sort(operational_digest_entry_sort_interface(&ctx))
	digest_context: hash.Context
	hash.init(&digest_context, .SHA256)
	fragment := strings.builder_make()
	defer strings.builder_destroy(&fragment)
	if !ledger_write_text(&fragment, "odin-store-operational-v1|") || !ledger_write_u64(&fragment, generation) || !ledger_write_byte(&fragment, '\n') do return {}, .Out_Of_Memory
	canonical_hash_commit(&digest_context, &fragment)
	for entry in entries {
		if entry_error := write_operational_digest_entry(&fragment, &ctx, entry); entry_error != .None do return {}, entry_error
		canonical_hash_commit(&digest_context, &fragment)
	}
	canonical_hash_flush(&digest_context, &fragment)
	result: [32]byte
	hash.final(&digest_context, result[:])
	return result, .None
}

// operational_digests_from_extents independently rebuilds the S6 digest from
// two immutable planes. It is intentionally shaped like semantic_digests_from_extents
// so the future native writer can validate a proposed commit before publication.
operational_digests_from_extents :: proc(semantic_extents, operational_extents: []Extent_Input, generation: u64, semantic_highs: Semantic_High_Waters, operational_highs: Operational_High_Waters) -> (digest: [32]byte, error: Error) {
	semantic_root := Manifest_Root{
		generation = generation,
		next_scope = semantic_highs.Next_Scope,
		next_term = semantic_highs.Next_Term,
		next_triple = semantic_highs.Next_Triple,
		next_membership = semantic_highs.Next_Membership,
		next_evidence = semantic_highs.Next_Evidence,
	}
	semantic: Semantic_State
	if semantic_error := load_semantic_state(&semantic, semantic_extents, generation, semantic_root); semantic_error != .None {
		destroy_semantic_state(&semantic)
		return {}, semantic_error
	}
	defer destroy_semantic_state(&semantic)
	operational: Operational_State
	if operational_error := load_operational_state(&operational, &semantic, operational_extents, generation, operational_highs); operational_error != .None {
		destroy_operational_state(&operational)
		return {}, operational_error
	}
	defer destroy_operational_state(&operational)
	return operational_raw_digest(&operational, &semantic, generation)
}

@(private) Operational_Index_Header :: struct {
	kind:               Operational_Index_Kind,
	source_generation:  u64,
	operational_digest: [32]byte,
}

@(private) Q6_Document_Row :: struct { document: u64, digest: [32]byte }
@(private) Q6_Chunk_Row :: struct { document, chunk: u64, ordinal: u32 }
@(private) Q6_Attempt_Row :: struct { document, chunk, attempt: u64 }
@(private) Q7_Attempt_Row :: struct { attempt, chunk: u64, config_digest: [32]byte, profile: []byte }
@(private) Q9_Candidate_Row :: struct { graph, subject, membership: u64 }
@(private) Q9_Evidence_Link_Row :: struct { membership, evidence_link: u64 }
@(private) Q9_Review_Membership_Row :: struct { membership, review: u64 }
@(private) Q9_Review_Evidence_Row :: struct { evidence_link, review: u64 }

@(private) parse_operational_index_header :: proc(body: []byte) -> (Operational_Index_Header, Error) {
	if len(body) != 48 do return {}, .Record
	kind_raw, kind_ok := read_u16_le(body, 0)
	version, version_ok := read_u16_le(body, 2)
	source_generation, generation_ok := read_u64_le(body, 8)
	operational_digest, digest_ok := copy_32(body, 16)
	kind, parsed_kind := parse_operational_index_kind(kind_raw)
	if !kind_ok || !version_ok || !generation_ok || !digest_ok || !parsed_kind || version != 1 || all_zero(operational_digest[:]) || !all_zero(body[4:8]) do return {}, .Record
	return {kind = kind, source_generation = source_generation, operational_digest = operational_digest}, .None
}

@(private) parse_q6_document_row :: proc(body: []byte) -> (Q6_Document_Row, Error) {
	if len(body) != 40 do return {}, .Record
	document, document_ok := read_u64_le(body, 0)
	digest, digest_ok := copy_32(body, 8)
	if !document_ok || !digest_ok || all_zero(digest[:]) do return {}, .Record
	return {document = document, digest = digest}, .None
}

@(private) parse_q6_chunk_row :: proc(body: []byte) -> (Q6_Chunk_Row, Error) {
	if len(body) != 24 do return {}, .Record
	document, document_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	ordinal, ordinal_ok := read_u32_le(body, 16)
	if !document_ok || !chunk_ok || !ordinal_ok || !all_zero(body[20:24]) do return {}, .Record
	return {document = document, chunk = chunk, ordinal = ordinal}, .None
}

@(private) parse_q6_attempt_row :: proc(body: []byte) -> (Q6_Attempt_Row, Error) {
	if len(body) != 24 do return {}, .Record
	document, document_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	attempt, attempt_ok := read_u64_le(body, 16)
	if !document_ok || !chunk_ok || !attempt_ok do return {}, .Record
	return {document = document, chunk = chunk, attempt = attempt}, .None
}

@(private) parse_q7_attempt_row :: proc(body: []byte) -> (Q7_Attempt_Row, Error) {
	if len(body) < 52 do return {}, .Record
	attempt, attempt_ok := read_u64_le(body, 0)
	chunk, chunk_ok := read_u64_le(body, 8)
	config_digest, digest_ok := copy_32(body, 16)
	position := 48
	profile, profile_ok := field_bytes(body, &position, 8 * 1024 * 1024)
	if !attempt_ok || !chunk_ok || !digest_ok || !profile_ok || position != len(body) || all_zero(config_digest[:]) || len(profile) == 0 do return {}, .Record
	return {attempt = attempt, chunk = chunk, config_digest = config_digest, profile = profile}, .None
}

@(private) parse_q9_candidate_row :: proc(body: []byte) -> (Q9_Candidate_Row, Error) {
	if len(body) != 24 do return {}, .Record
	graph, graph_ok := read_u64_le(body, 0)
	subject, subject_ok := read_u64_le(body, 8)
	membership, membership_ok := read_u64_le(body, 16)
	if !graph_ok || !subject_ok || !membership_ok do return {}, .Record
	return {graph = graph, subject = subject, membership = membership}, .None
}

@(private) parse_q9_evidence_link_row :: proc(body: []byte) -> (Q9_Evidence_Link_Row, Error) {
	if len(body) != 16 do return {}, .Record
	membership, membership_ok := read_u64_le(body, 0)
	evidence_link, link_ok := read_u64_le(body, 8)
	if !membership_ok || !link_ok do return {}, .Record
	return {membership = membership, evidence_link = evidence_link}, .None
}

@(private) parse_q9_review_membership_row :: proc(body: []byte) -> (Q9_Review_Membership_Row, Error) {
	if len(body) != 16 do return {}, .Record
	membership, membership_ok := read_u64_le(body, 0)
	review, review_ok := read_u64_le(body, 8)
	if !membership_ok || !review_ok do return {}, .Record
	return {membership = membership, review = review}, .None
}

@(private) parse_q9_review_evidence_row :: proc(body: []byte) -> (Q9_Review_Evidence_Row, Error) {
	if len(body) != 16 do return {}, .Record
	evidence_link, link_ok := read_u64_le(body, 0)
	review, review_ok := read_u64_le(body, 8)
	if !link_ok || !review_ok do return {}, .Record
	return {evidence_link = evidence_link, review = review}, .None
}

@(private) compare_operational_bytes :: proc(left, right: []byte) -> int {
	shared := min(len(left), len(right))
	for index in 0..<shared {
		if left[index] < right[index] do return -1
		if left[index] > right[index] do return 1
	}
	if len(left) < len(right) do return -1
	if len(left) > len(right) do return 1
	return 0
}

@(private) compare_operational_digests :: proc(left, right: [32]byte) -> int {
	for index in 0..<len(left) {
		if left[index] < right[index] do return -1
		if left[index] > right[index] do return 1
	}
	return 0
}

@(private) q6_document_row_before :: proc(state: ^Operational_State, left, right: Q6_Document_Row) -> bool {
	left_document, left_found := operational_document_for(state, left.document)
	right_document, right_found := operational_document_for(state, right.document)
	return left_found && right_found && compare_operational_digests(left_document.digest, right_document.digest) < 0
}

@(private) q6_chunk_row_before :: proc(state: ^Operational_State, left, right: Q6_Chunk_Row) -> bool {
	left_document, left_document_found := operational_document_for(state, left.document)
	right_document, right_document_found := operational_document_for(state, right.document)
	if !left_document_found || !right_document_found do return false
	compared := compare_operational_digests(left_document.digest, right_document.digest)
	if compared != 0 do return compared < 0
	return left.ordinal < right.ordinal
}

@(private) q6_attempt_row_before :: proc(state: ^Operational_State, left, right: Q6_Attempt_Row) -> bool {
	left_chunk, left_chunk_found := operational_chunk_for(state, left.chunk)
	right_chunk, right_chunk_found := operational_chunk_for(state, right.chunk)
	if !left_chunk_found || !right_chunk_found do return false
	left_document, left_document_found := operational_document_for(state, left_chunk.document)
	right_document, right_document_found := operational_document_for(state, right_chunk.document)
	if !left_document_found || !right_document_found do return false
	compared := compare_operational_digests(left_document.digest, right_document.digest)
	if compared != 0 do return compared < 0
	if left_chunk.ordinal != right_chunk.ordinal do return left_chunk.ordinal < right_chunk.ordinal
	return left.attempt < right.attempt
}

@(private) q7_attempt_row_before :: proc(left, right: Q7_Attempt_Row) -> bool {
	if left.chunk != right.chunk do return left.chunk < right.chunk
	profile_order := compare_operational_bytes(left.profile, right.profile)
	if profile_order != 0 do return profile_order < 0
	return compare_operational_digests(left.config_digest, right.config_digest) < 0
}

@(private) q9_candidate_row_before :: proc(left, right: Q9_Candidate_Row) -> bool {
	if left.graph != right.graph do return left.graph < right.graph
	if left.subject != right.subject do return left.subject < right.subject
	return left.membership < right.membership
}

@(private) q9_evidence_link_row_before :: proc(left, right: Q9_Evidence_Link_Row) -> bool {
	if left.membership != right.membership do return left.membership < right.membership
	return left.evidence_link < right.evidence_link
}

@(private) q9_review_membership_row_before :: proc(left, right: Q9_Review_Membership_Row) -> bool {
	if left.membership != right.membership do return left.membership < right.membership
	return left.review < right.review
}

@(private) q9_review_evidence_row_before :: proc(left, right: Q9_Review_Evidence_Row) -> bool {
	if left.evidence_link != right.evidence_link do return left.evidence_link < right.evidence_link
	return left.review < right.review
}

@(private) verify_q6_index_rows :: proc(state: ^Operational_State, documents: []Q6_Document_Row, chunks: []Q6_Chunk_Row, attempts: []Q6_Attempt_Row) -> Error {
	if len(documents) != len(state.documents) || len(chunks) != len(state.chunks) || len(attempts) != len(state.attempts) do return .Record
	document_seen := make([]bool, len(state.documents))
	defer delete(document_seen)
	for row, index in documents {
		value, value_found := operational_document_for(state, row.document)
		if !value_found || !digest_equal(value.digest, row.digest) || document_seen[int(row.document - 1)] || (index > 0 && !q6_document_row_before(state, documents[index - 1], row)) do return .Record
		document_seen[int(row.document - 1)] = true
	}
	chunk_seen := make([]bool, len(state.chunks))
	defer delete(chunk_seen)
	for row, index in chunks {
		value, value_found := operational_chunk_for(state, row.chunk)
		if !value_found || value.document != row.document || value.ordinal != row.ordinal || chunk_seen[int(row.chunk - 1)] || (index > 0 && !q6_chunk_row_before(state, chunks[index - 1], row)) do return .Record
		chunk_seen[int(row.chunk - 1)] = true
	}
	attempt_seen := make([]bool, len(state.attempts))
	defer delete(attempt_seen)
	for row, index in attempts {
		value, value_found := operational_attempt_for(state, row.attempt)
		chunk, chunk_found := operational_chunk_for(state, row.chunk)
		if !value_found || !chunk_found || value.chunk != row.chunk || chunk.document != row.document || attempt_seen[int(row.attempt - 1)] || (index > 0 && !q6_attempt_row_before(state, attempts[index - 1], row)) do return .Record
		attempt_seen[int(row.attempt - 1)] = true
	}
	return .None
}

@(private) verify_q7_index_rows :: proc(state: ^Operational_State, rows: []Q7_Attempt_Row) -> Error {
	if len(rows) != len(state.attempts) do return .Record
	seen := make([]bool, len(state.attempts))
	defer delete(seen)
	for row, index in rows {
		attempt, attempt_found := operational_attempt_for(state, row.attempt)
		if !attempt_found || attempt.chunk != row.chunk || !digest_equal(attempt.config_digest, row.config_digest) || !bytes_equal(attempt.profile, row.profile) || seen[int(row.attempt - 1)] || (index > 0 && !q7_attempt_row_before(rows[index - 1], row)) do return .Record
		seen[int(row.attempt - 1)] = true
	}
	return .None
}

// verify_q9_index_rows proves the candidate reader's four narrow reverse
// relations. Q9 is rebuilt only from the semantic Membership/Triple state and
// the operational lineage/review ledger already accepted by this verifier.
// It does not decide identity, synthesize review status, or retain source text.
@(private) verify_q9_index_rows :: proc(semantic: ^Semantic_State, state: ^Operational_State, candidates: []Q9_Candidate_Row, evidence_links: []Q9_Evidence_Link_Row, review_members: []Q9_Review_Membership_Row, review_evidence: []Q9_Review_Evidence_Row) -> Error {
	if semantic == nil || state == nil do return .Record
	candidate_seen := make([]bool, len(semantic.memberships))
	defer delete(candidate_seen)
	active_candidates := 0
	for value in semantic.memberships do if value.until == 0 do active_candidates += 1
	if len(candidates) != active_candidates do return .Record
	for row, index in candidates {
		membership, membership_found := membership_for(semantic, row.membership)
		triple: Triple_Value
		triple_found := false
		if membership_found do triple, triple_found = triple_for(semantic, membership.triple)
		if !membership_found || !triple_found || membership.until != 0 || membership.graph != row.graph || triple.subject != row.subject ||
			candidate_seen[int(row.membership - 1)] || (index > 0 && !q9_candidate_row_before(candidates[index - 1], row)) {
			return .Record
		}
		candidate_seen[int(row.membership - 1)] = true
	}

	link_seen := make([]bool, len(state.evidence_links))
	defer delete(link_seen)
	if len(evidence_links) != len(state.evidence_links) do return .Record
	for row, index in evidence_links {
		link, link_found := operational_link_for(state, row.evidence_link)
		if !link_found || link.membership != row.membership || link_seen[int(row.evidence_link - 1)] ||
			(index > 0 && !q9_evidence_link_row_before(evidence_links[index - 1], row)) {
			return .Record
		}
		link_seen[int(row.evidence_link - 1)] = true
	}

	review_member_seen := make(map[Operational_Review_Link_Key]bool)
	defer delete(review_member_seen)
	if len(review_members) != len(state.review_members) do return .Record
	for row, index in review_members {
		if _, membership_found := membership_for(semantic, row.membership); !membership_found do return .Record
		if _, review_found := operational_review_for(state, row.review); !review_found do return .Record
		key := Operational_Review_Link_Key{review = row.review, target = row.membership}
		if !state.review_member_index[key] || review_member_seen[key] || (index > 0 && !q9_review_membership_row_before(review_members[index - 1], row)) do return .Record
		review_member_seen[key] = true
	}

	review_evidence_seen := make(map[Operational_Review_Link_Key]bool)
	defer delete(review_evidence_seen)
	if len(review_evidence) != len(state.review_evidence) do return .Record
	for row, index in review_evidence {
		if _, link_found := operational_link_for(state, row.evidence_link); !link_found do return .Record
		if _, review_found := operational_review_for(state, row.review); !review_found do return .Record
		key := Operational_Review_Link_Key{review = row.review, target = row.evidence_link}
		if !state.review_evidence_index[key] || review_evidence_seen[key] || (index > 0 && !q9_review_evidence_row_before(review_evidence[index - 1], row)) do return .Record
		review_evidence_seen[key] = true
	}
	return .None
}

// verify_operational_index_extent proves an immutable Q6/Q7/Q9 file is an exact,
// ordered derivative of the separately replayed operational authority. It
// never uses the index to discover records or resolve semantic identity.
@(private) verify_operational_index_extent :: proc(semantic: ^Semantic_State, state: ^Operational_State, descriptor: Operational_Index_Descriptor, input: Extent_Input) -> Error {
	if semantic == nil || state == nil || (descriptor.Kind != .Q6_Document && descriptor.Kind != .Q7_Attempt && descriptor.Kind != .Q9_Candidate_Provenance) do return .Record
	if descriptor_error := verify_descriptor_input(descriptor.Extent, input); descriptor_error != .None do return descriptor_error
	object, object_error := parse_extent(input.bytes)
	if object_error != .None do return object_error
	if object.kind != .Operational_Index do return .Object_Kind
	payload := object_payload(input.bytes, object)
	position, count := 0, u32(0)
	first, present, first_error := next_record(payload, &position)
	if first_error != .None || !present || first.type != 0x80 do return .Record
	header, header_error := parse_operational_index_header(first.body)
	if header_error != .None || header.kind != descriptor.Kind || header.source_generation != descriptor.Source_Generation || !digest_equal(header.operational_digest, descriptor.Operational_Digest) do return header_error == .None ? .Record : header_error
	count = 1
	if descriptor.Kind == .Q6_Document {
		// These rows are a derived, manifest-selected view of the already
		// replayed authority. Validate each one as it is decoded rather than
		// materializing a second copy solely to run the checks below.
		document_seen := make([]bool, len(state.documents))
		defer delete(document_seen)
		chunk_seen := make([]bool, len(state.chunks))
		defer delete(chunk_seen)
		attempt_seen := make([]bool, len(state.attempts))
		defer delete(attempt_seen)
		document_count, chunk_count, attempt_count := 0, 0, 0
		previous_document: Q6_Document_Row
		previous_chunk: Q6_Chunk_Row
		previous_attempt: Q6_Attempt_Row
		has_previous_document, has_previous_chunk, has_previous_attempt := false, false, false
		phase := 0
		for {
			record, exists, record_error := next_record(payload, &position)
			if record_error != .None do return record_error
			if !exists do break
			current_phase: int
			switch record.type {
			case 0x81: current_phase = 1
			case 0x82: current_phase = 2
			case 0x83: current_phase = 3
			case: return .Record
			}
			if current_phase < phase do return .Record
			phase = current_phase
			switch record.type {
			case 0x81:
				row, row_error := parse_q6_document_row(record.body)
				if row_error != .None do return row_error
				value, value_found := operational_document_for(state, row.document)
				if !value_found || !digest_equal(value.digest, row.digest) || document_seen[int(row.document - 1)] ||
					(has_previous_document && !q6_document_row_before(state, previous_document, row)) {
					return .Record
				}
				document_seen[int(row.document - 1)] = true
				previous_document = row
				has_previous_document = true
				document_count += 1
			case 0x82:
				row, row_error := parse_q6_chunk_row(record.body)
				if row_error != .None do return row_error
				value, value_found := operational_chunk_for(state, row.chunk)
				if !value_found || value.document != row.document || value.ordinal != row.ordinal || chunk_seen[int(row.chunk - 1)] ||
					(has_previous_chunk && !q6_chunk_row_before(state, previous_chunk, row)) {
					return .Record
				}
				chunk_seen[int(row.chunk - 1)] = true
				previous_chunk = row
				has_previous_chunk = true
				chunk_count += 1
			case 0x83:
				row, row_error := parse_q6_attempt_row(record.body)
				if row_error != .None do return row_error
				value, value_found := operational_attempt_for(state, row.attempt)
				chunk, chunk_found := operational_chunk_for(state, row.chunk)
				if !value_found || !chunk_found || value.chunk != row.chunk || chunk.document != row.document || attempt_seen[int(row.attempt - 1)] ||
					(has_previous_attempt && !q6_attempt_row_before(state, previous_attempt, row)) {
					return .Record
				}
				attempt_seen[int(row.attempt - 1)] = true
				previous_attempt = row
				has_previous_attempt = true
				attempt_count += 1
			}
			if count == max(u32) do return .Record
			count += 1
		}
		if count != object.record_count || position != len(payload) do return .Record
		if document_count != len(state.documents) || chunk_count != len(state.chunks) || attempt_count != len(state.attempts) do return .Record
		return .None
	}
	if descriptor.Kind == .Q9_Candidate_Provenance {
		candidate_seen := make([]bool, len(semantic.memberships))
		defer delete(candidate_seen)
		link_seen := make([]bool, len(state.evidence_links))
		defer delete(link_seen)
		review_member_seen := make(map[Operational_Review_Link_Key]bool)
		defer delete(review_member_seen)
		review_evidence_seen := make(map[Operational_Review_Link_Key]bool)
		defer delete(review_evidence_seen)
		candidate_count, link_count, review_member_count, review_evidence_count := 0, 0, 0, 0
		previous_candidate: Q9_Candidate_Row
		previous_link: Q9_Evidence_Link_Row
		previous_review_member: Q9_Review_Membership_Row
		previous_review_evidence: Q9_Review_Evidence_Row
		has_previous_candidate, has_previous_link, has_previous_review_member, has_previous_review_evidence := false, false, false, false
		phase := 0
		for {
			record, exists, record_error := next_record(payload, &position)
			if record_error != .None do return record_error
			if !exists do break
			current_phase: int
			switch record.type {
			case 0x85: current_phase = 1
			case 0x86: current_phase = 2
			case 0x87: current_phase = 3
			case 0x88: current_phase = 4
			case: return .Record
			}
			if current_phase < phase do return .Record
			phase = current_phase
			switch record.type {
			case 0x85:
				row, row_error := parse_q9_candidate_row(record.body)
				if row_error != .None do return row_error
				membership, membership_found := membership_for(semantic, row.membership)
				triple: Triple_Value
				triple_found := false
				if membership_found do triple, triple_found = triple_for(semantic, membership.triple)
				if !membership_found || !triple_found || membership.until != 0 || membership.graph != row.graph || triple.subject != row.subject ||
					candidate_seen[int(row.membership - 1)] || (has_previous_candidate && !q9_candidate_row_before(previous_candidate, row)) {
					return .Record
				}
				candidate_seen[int(row.membership - 1)] = true
				previous_candidate, has_previous_candidate = row, true
				candidate_count += 1
			case 0x86:
				row, row_error := parse_q9_evidence_link_row(record.body)
				if row_error != .None do return row_error
				link, link_found := operational_link_for(state, row.evidence_link)
				if !link_found || link.membership != row.membership || link_seen[int(row.evidence_link - 1)] ||
					(has_previous_link && !q9_evidence_link_row_before(previous_link, row)) {
					return .Record
				}
				link_seen[int(row.evidence_link - 1)] = true
				previous_link, has_previous_link = row, true
				link_count += 1
			case 0x87:
				row, row_error := parse_q9_review_membership_row(record.body)
				if row_error != .None do return row_error
				if _, membership_found := membership_for(semantic, row.membership); !membership_found do return .Record
				if _, review_found := operational_review_for(state, row.review); !review_found do return .Record
				key := Operational_Review_Link_Key{review = row.review, target = row.membership}
				if !state.review_member_index[key] || review_member_seen[key] ||
					(has_previous_review_member && !q9_review_membership_row_before(previous_review_member, row)) {
					return .Record
				}
				review_member_seen[key] = true
				previous_review_member, has_previous_review_member = row, true
				review_member_count += 1
			case 0x88:
				row, row_error := parse_q9_review_evidence_row(record.body)
				if row_error != .None do return row_error
				if _, link_found := operational_link_for(state, row.evidence_link); !link_found do return .Record
				if _, review_found := operational_review_for(state, row.review); !review_found do return .Record
				key := Operational_Review_Link_Key{review = row.review, target = row.evidence_link}
				if !state.review_evidence_index[key] || review_evidence_seen[key] ||
					(has_previous_review_evidence && !q9_review_evidence_row_before(previous_review_evidence, row)) {
					return .Record
				}
				review_evidence_seen[key] = true
				previous_review_evidence, has_previous_review_evidence = row, true
				review_evidence_count += 1
			}
			if count == max(u32) do return .Record
			count += 1
		}
		active_candidates := 0
		for membership in semantic.memberships do if membership.until == 0 do active_candidates += 1
		if count != object.record_count || position != len(payload) || candidate_count != active_candidates || link_count != len(state.evidence_links) ||
			review_member_count != len(state.review_members) || review_evidence_count != len(state.review_evidence) {
			return .Record
		}
		return .None
	}
	seen := make([]bool, len(state.attempts))
	defer delete(seen)
	row_count := 0
	previous: Q7_Attempt_Row
	has_previous := false
	for {
		record, exists, record_error := next_record(payload, &position)
		if record_error != .None do return record_error
		if !exists do break
		if record.type != 0x84 do return .Record
		row, row_error := parse_q7_attempt_row(record.body)
		if row_error != .None do return row_error
		attempt, attempt_found := operational_attempt_for(state, row.attempt)
		if !attempt_found || attempt.chunk != row.chunk || !digest_equal(attempt.config_digest, row.config_digest) || !bytes_equal(attempt.profile, row.profile) ||
			seen[int(row.attempt - 1)] || (has_previous && !q7_attempt_row_before(previous, row)) {
			return .Record
		}
		seen[int(row.attempt - 1)] = true
		previous = row
		has_previous = true
		row_count += 1
		if count == max(u32) do return .Record
		count += 1
	}
	if count != object.record_count || position != len(payload) do return .Record
	return row_count == len(state.attempts) ? .None : .Record
}

// verify_operational_container_with_profile is the complete read-only S6
// closure gate. Inputs are grouped in immutable-manifest order. The optional
// profile observes work that already occurs; it never changes the decision.
@(private) verify_operational_container_with_profile :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, semantic_inputs, projection_inputs, operational_inputs, index_inputs: []Extent_Input, profile: ^Operational_Verification_Profile, closure: ^Verified_Operational_Closure, projection_consumer: ^Projection_Row_Consumer) -> Error {
	if closure != nil do destroy_verified_operational_closure(closure)
	if projection_consumer != nil do projection_consumer.Error = .None
	verification_started := time.tick_now()
	stage_started := verification_started
	format_header, format_error := parse_format(format_bytes)
	if format_error != .None do return format_error
	if !format_header.operational_ledger do return .Feature
	head, head_error := select_published_head(head_a, head_b)
	if head_error != .None do return head_error
	if !id_equal(head.container_id, format_header.container_id) do return .Header
	if all_zero(head.operational_digest[:]) do return .Header
	if !sha256_matches(manifest_bytes, head.manifest_digest) do return .Digest
	manifest, manifest_error := parse_manifest(manifest_bytes)
	if manifest_error != .None do return manifest_error
	if !id_equal(manifest.object_id, head.manifest_id) || manifest.generation != head.generation do return .Header
	index, index_error := parse_manifest_index(manifest_bytes)
	if index_error != .None do return index_error
	defer destroy_manifest_index(&index)
	expected_projection_count := head.generation == 0 ? 0 : 4
	if !index.Has_Operational || index.Info.Generation != head.generation || index.Operational.Generation != head.generation ||
		!digest_equal(index.Info.Dataset_Digest, head.dataset_digest) || !digest_equal(index.Info.Ledger_Digest, head.ledger_digest) ||
		!digest_equal(index.Operational.Operational_Digest, head.operational_digest) || len(index.Projections) != expected_projection_count || (len(index.Operational_Indexes) != 2 && len(index.Operational_Indexes) != 3) ||
		len(semantic_inputs) != len(index.Extents) || len(projection_inputs) != len(index.Projections) || len(operational_inputs) != len(index.Operational_Extents) || len(index_inputs) != len(index.Operational_Indexes) {
		return .Record
	}
	if profile != nil do profile.Header_Manifest_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	integrity_profile: Extent_Integrity_Profile
	integrity_observer: ^Extent_Integrity_Profile
	if profile != nil do integrity_observer = &integrity_profile
	integrity_tasks := make([dynamic]Integrity_Verification_Task)
	defer delete(integrity_tasks)
	for input, position in semantic_inputs {
		if _, append_error := append(&integrity_tasks, Integrity_Verification_Task{descriptor = index.Extents[position], input = input}); append_error != nil do return .Out_Of_Memory
	}
	for input, position in projection_inputs {
		if _, append_error := append(&integrity_tasks, Integrity_Verification_Task{descriptor = index.Projections[position].Extent, input = input}); append_error != nil do return .Out_Of_Memory
	}
	for input, position in operational_inputs {
		if _, append_error := append(&integrity_tasks, Integrity_Verification_Task{descriptor = index.Operational_Extents[position], input = input}); append_error != nil do return .Out_Of_Memory
	}
	for input, position in index_inputs {
		if _, append_error := append(&integrity_tasks, Integrity_Verification_Task{descriptor = index.Operational_Indexes[position].Extent, input = input}); append_error != nil do return .Out_Of_Memory
	}
	if integrity_error := verify_descriptor_inputs_bounded(integrity_tasks[:], integrity_observer); integrity_error != .None do return integrity_error
	if profile != nil {
		profile.Extent_Integrity_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
		profile.Extent_Integrity_Objects = integrity_profile.Object.Objects
		profile.Extent_Integrity_Payload_Bytes = integrity_profile.Object.Payload_Bytes
		profile.Extent_Integrity_CRC_Millis = integrity_profile.Object.CRC_Millis
		profile.Extent_Integrity_SHA256_Millis = integrity_profile.Object.SHA256_Millis
		profile.Extent_Integrity_Framing_Millis = integrity_profile.Object.Framing_Millis
		profile.Extent_Integrity_Structural_Millis = integrity_profile.Object.Structural_Millis
		profile.Extent_Integrity_Descriptor_Millis = integrity_profile.Descriptor_Millis
	}
	stage_started = time.tick_now()
	root, root_error := manifest_root_from_bytes(manifest_bytes, manifest)
	if root_error != .None do return root_error
	semantic: Semantic_State
	if semantic_state_error := load_semantic_state(&semantic, semantic_inputs, head.generation, root); semantic_state_error != .None {
		destroy_semantic_state(&semantic)
		return semantic_state_error
	}
	defer destroy_semantic_state(&semantic)
	if profile != nil do profile.Semantic_Replay_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	digest_profile: Semantic_Digest_Profile
	dataset_digest, ledger_digest, semantic_digest_error := semantic_state_raw_digests_with_profile(&semantic, head.generation, &digest_profile)
	if semantic_digest_error != .None do return semantic_digest_error
	if !digest_equal(dataset_digest, root.dataset_digest) || !digest_equal(ledger_digest, root.ledger_digest) do return .Digest
	if profile != nil {
		profile.Semantic_Digest_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
		profile.Dataset_Digest_Millis = digest_profile.Dataset_Millis
		profile.Dataset_Term_Text_Millis = digest_profile.Dataset_Term_Text_Millis
		profile.Dataset_Active_Membership_Millis = digest_profile.Dataset_Active_Membership_Millis
		profile.Dataset_Sort_Millis = digest_profile.Dataset_Sort_Millis
		profile.Dataset_Canonical_Fragment_Millis = digest_profile.Dataset_Canonical_Fragment_Millis
		profile.Dataset_Hash_Update_Millis = digest_profile.Dataset_Hash_Update_Millis
		profile.Dataset_Hash_Final_Millis = digest_profile.Dataset_Hash_Final_Millis
		profile.Ledger_Digest_Millis = digest_profile.Ledger_Millis
		profile.Ledger_Term_Text_Millis = digest_profile.Ledger_Term_Text_Millis
		profile.Ledger_Evidence_Key_Millis = digest_profile.Ledger_Evidence_Key_Millis
		profile.Ledger_Entry_Preparation_Millis = digest_profile.Ledger_Entry_Preparation_Millis
		profile.Ledger_Sort_Millis = digest_profile.Ledger_Sort_Millis
		profile.Ledger_Canonical_Fragment_Millis = digest_profile.Ledger_Canonical_Fragment_Millis
		profile.Ledger_Hash_Update_Millis = digest_profile.Ledger_Hash_Update_Millis
		profile.Ledger_Hash_Update_Calls = digest_profile.Ledger_Hash_Update_Calls
		profile.Ledger_Hash_Update_Bytes = digest_profile.Ledger_Hash_Update_Bytes
		profile.Ledger_Hash_Final_Millis = digest_profile.Ledger_Hash_Final_Millis
	}
	stage_started = time.tick_now()
	for input, position in projection_inputs {
		if projection_error := verify_projection_extent(&semantic, index.Projections[position], input, projection_consumer); projection_error != .None do return projection_error
	}
	if profile != nil do profile.Projection_Validation_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	operational_highs := Operational_High_Waters{
		Next_Document = index.Operational.Next_Document,
		Next_Locator = index.Operational.Next_Locator,
		Next_Chunk = index.Operational.Next_Chunk,
		Next_Attempt = index.Operational.Next_Attempt,
		Next_Evidence_Link = index.Operational.Next_Evidence_Link,
		Next_Review = index.Operational.Next_Review,
	}
	operational: Operational_State
	if operational_state_error := load_operational_state(&operational, &semantic, operational_inputs, head.generation, operational_highs); operational_state_error != .None {
		destroy_operational_state(&operational)
		return operational_state_error
	}
	defer destroy_operational_state(&operational)
	if profile != nil do profile.Operational_Replay_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	operational_digest, operational_digest_error := operational_raw_digest(&operational, &semantic, head.generation)
	if operational_digest_error != .None do return operational_digest_error
	if !digest_equal(operational_digest, index.Operational.Operational_Digest) || !digest_equal(operational_digest, head.operational_digest) do return .Digest
	if profile != nil do profile.Operational_Digest_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	for input, position in index_inputs {
		if derived_error := verify_operational_index_extent(&semantic, &operational, index.Operational_Indexes[position], input); derived_error != .None do return derived_error
	}
	if profile != nil {
		profile.Operational_Index_Validation_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
		profile.Total_Millis = time.duration_milliseconds(time.tick_diff(verification_started, time.tick_now()))
	}
	if closure != nil {
		closure^ = {
			semantic = semantic,
			operational = operational,
			generation = head.generation,
			dataset_digest = head.dataset_digest,
			ledger_digest = head.ledger_digest,
			operational_digest = head.operational_digest,
			valid = true,
		}
		// The successful handoff now owns both verified states. The existing
		// deferred cleanup remains correct for every failure path and becomes a
		// no-op for this transferred success path.
		semantic = {}
		operational = {}
	}
	return .None
}

// verify_operational_container preserves the original complete verification
// API without a timing allocation or observable contract change.
verify_operational_container :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, semantic_inputs, projection_inputs, operational_inputs, index_inputs: []Extent_Input) -> Error {
	return verify_operational_container_with_profile(format_bytes, head_a, head_b, manifest_bytes, semantic_inputs, projection_inputs, operational_inputs, index_inputs, nil, nil, nil)
}

// profile_operational_container runs the same verifier and reports phases only
// if the full closure succeeds.
profile_operational_container :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, semantic_inputs, projection_inputs, operational_inputs, index_inputs: []Extent_Input) -> (Operational_Verification_Profile, Error) {
	profile: Operational_Verification_Profile
	verification_error := verify_operational_container_with_profile(format_bytes, head_a, head_b, manifest_bytes, semantic_inputs, projection_inputs, operational_inputs, index_inputs, &profile, nil, nil)
	if verification_error != .None do return {}, verification_error
	return profile, .None
}

// profile_verified_operational_closure runs the normal complete verifier and
// transfers its already-replayed authority only after every check succeeds.
// The returned handoff must be destroyed by the caller on every path.
profile_verified_operational_closure :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, semantic_inputs, projection_inputs, operational_inputs, index_inputs: []Extent_Input) -> (closure: Verified_Operational_Closure, profile: Operational_Verification_Profile, error: Error) {
	verification_error := verify_operational_container_with_profile(format_bytes, head_a, head_b, manifest_bytes, semantic_inputs, projection_inputs, operational_inputs, index_inputs, &profile, &closure, nil)
	if verification_error != .None {
		destroy_verified_operational_closure(&closure)
		return {}, {}, verification_error
	}
	return closure, profile, .None
}

@(private) projection_consumer_error_to_format_error :: proc(error: Projection_Row_Consumer_Error) -> Error {
	switch error {
	case .None: return .None
	case .Out_Of_Memory: return .Out_Of_Memory
	case .Record: return .Record
	}
	return .Record
}

// profile_verified_operational_closure_with_projection_consumer keeps full
// format failure precedence while allowing a caller-owned, test-only staging
// consumer to observe rows that have already passed each local verifier check.
// A consumer error is returned only after the entire closure has verified.
profile_verified_operational_closure_with_projection_consumer :: proc(format_bytes, head_a, head_b, manifest_bytes: []byte, semantic_inputs, projection_inputs, operational_inputs, index_inputs: []Extent_Input, consumer: ^Projection_Row_Consumer) -> (closure: Verified_Operational_Closure, profile: Operational_Verification_Profile, error: Error) {
	if consumer == nil do return {}, {}, .Record
	verification_error := verify_operational_container_with_profile(format_bytes, head_a, head_b, manifest_bytes, semantic_inputs, projection_inputs, operational_inputs, index_inputs, &profile, &closure, consumer)
	if verification_error != .None {
		destroy_verified_operational_closure(&closure)
		return {}, {}, verification_error
	}
	if consumer_error := projection_consumer_error_to_format_error(consumer.Error); consumer_error != .None {
		destroy_verified_operational_closure(&closure)
		return {}, {}, consumer_error
	}
	return closure, profile, .None
}
