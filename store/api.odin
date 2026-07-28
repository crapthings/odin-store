// Package odin_store is the deliberately small public façade staged for S6.
// It exposes RDF Dataset mutation, immutable snapshots, exact scans, a
// borrowed SPARQL Dataset View, and the explicit operational ledger admission
// boundary. Directory layout, manifest/extents, semantic IDs, and physical
// projections remain implementation details.
package odin_store

import rdf "odin-rdf:rdf"
import sparql_dataset "odin-sparql:sparql/dataset"
import native "../native"

// Error is the stable outcome vocabulary for every public operation. It is
// intentionally independent of native.Error so the internal kernel can evolve
// without becoming part of this package's contract.
Error :: enum {
	None,
	Invalid_Path,
	Already_Exists,
	Missing,
	Not_Directory,
	Io,
	Durability,
	Corruption,
	Unsupported_Format,
	Unsupported_Generation,
	Invalid_Triple,
	Invalid_Graph,
	Invalid_Evidence,
	Invalid_Document,
	Invalid_Chunk,
	Invalid_Attempt,
	Invalid_Evidence_Link,
	Invalid_Review,
	Unsupported_Blank_Scope,
	Invalid_Transaction,
	Invalid_Pattern,
	Invalid_Sink,
	Invalid_Projection,
	Writer_Busy,
	Readers_Pinned,
	Out_Of_Memory,
}

// Store, Writer, and Snapshot are opaque distinct values. Use their lifecycle
// procedures below instead of depending on the native kernel's representation.
Store    :: distinct native.Store
Writer   :: distinct native.Transaction
Snapshot :: distinct native.Snapshot

Status :: struct {
	Format_Major, Format_Minor: u16,
	Generation:     u64,
	Dataset_Digest: [32]byte,
	Ledger_Digest:  [32]byte,
	Operational_Ledger: bool,
	Operational_Digest: [32]byte,
}

Evidence :: struct {
	Source:  string,
	Locator: string,
}

// The operational input records intentionally contain hashes/ranges and RDF
// terms, never source bodies, prompt bodies, API credentials, or model raw
// output. They are the public application-to-S6 transaction boundary.
Operational_Chunk :: struct {
	Ordinal: u32,
	Digest:  [32]byte,
	Start:   u64,
	End:     u64,
}

Document_Admission :: struct {
	Digest:         [32]byte,
	Byte_Count:     u64,
	Source_Locator: string,
	Chunks:         []Operational_Chunk,
}

Extraction_Attempt :: struct {
	Chunk:                   u64,
	Profile_Version:         string,
	Extractor_Config_Digest: [32]byte,
	Candidate_Graph:         rdf.Term,
}

Evidence_Link :: struct {
	Membership: u64,
	Document:   u64,
	Locator:    u64,
	Chunk:      u64,
	Attempt:    u64,
}

Review_Action :: enum u8 { Approve, Reject, Relate }

Review :: struct {
	Key:                   string,
	Candidate_Graph:       rdf.Term,
	Canonical_Graph:       rdf.Term,
	Action:                Review_Action,
	Reviewed_At:           string,
	Candidate_Memberships: []u64,
	Evidence_Links:        []u64,
	Canonical_Facts:       []rdf.Triple,
}

Graph_Mode :: enum { Default, Named, Any_Named, Any }

Pattern :: struct {
	Graph_Mode:    Graph_Mode,
	Graph:         rdf.Term,
	Has_Subject:   bool,
	Subject:       rdf.Term,
	Has_Predicate: bool,
	Predicate:     rdf.Term,
	Has_Object:    bool,
	Object:        rdf.Term,
}

Scan_Sink :: #type proc(quad: rdf.Quad, user_data: rawptr) -> bool

Scan_Result :: struct {
	Candidates: u64,
	Emitted:    u64,
	Stopped:    bool,
}

// Candidate_Evidence_Row and Review_Event are read-only Snapshot records for
// the private P7.6 review surface. They expose existing Store lineage and
// review events only; they never carry source bytes, source quotes, prompts,
// model output, or an inferred aggregate review status.
Candidate_Evidence_Row :: struct {
	Membership, Evidence_Link: u64,
	Document, Locator, Chunk, Attempt: u64,
	Triple: rdf.Triple,
}

Candidate_Evidence_Sink :: #type proc(value: Candidate_Evidence_Row, user_data: rawptr) -> bool

Review_Event :: struct {
	Review:          u64,
	Action:          Review_Action,
	Reviewed_At:     string,
	Candidate_Graph: rdf.Term,
	Canonical_Graph: rdf.Term,
}

Review_Event_Sink :: #type proc(value: Review_Event, user_data: rawptr) -> bool

// Used_Q9 reports the persisted indexed path. False means the Snapshot is a
// legacy Q6/Q7 closure and the same authority-preserving direct scan ran.
Operational_Read_Statistics :: struct { Candidates, Emitted: u64, Stopped, Used_Q9: bool }

// Query_View owns the adapter that backs its borrowed Dataset View. Destroy it
// before destroying the Snapshot from which it was created.
Query_View :: struct {
	adapter: native.Sparql_Adapter,
	view:    sparql_dataset.View,
	valid:   bool,
}

@(private) native_store :: proc(store: ^Store) -> ^native.Store { return cast(^native.Store)store }
@(private) native_writer :: proc(writer: ^Writer) -> ^native.Transaction { return cast(^native.Transaction)writer }
@(private) native_snapshot :: proc(snapshot: ^Snapshot) -> ^native.Snapshot { return cast(^native.Snapshot)snapshot }

@(private) native_pattern :: proc(pattern: Pattern) -> native.Scan_Pattern {
	result := native.Scan_Pattern{
		Graph = pattern.Graph,
		Has_Subject = pattern.Has_Subject,
		Subject = pattern.Subject,
		Has_Predicate = pattern.Has_Predicate,
		Predicate = pattern.Predicate,
		Has_Object = pattern.Has_Object,
		Object = pattern.Object,
	}
	switch pattern.Graph_Mode {
	case .Default: result.Graph_Mode = .Default
	case .Named: result.Graph_Mode = .Named
	case .Any_Named: result.Graph_Mode = .Any_Named
	case .Any: result.Graph_Mode = .Any
	}
	return result
}

@(private) public_status :: proc(value: native.Store_Status) -> Status {
	return {Format_Major = value.Format_Major, Format_Minor = value.Format_Minor, Generation = value.Generation, Dataset_Digest = value.Dataset_Digest, Ledger_Digest = value.Ledger_Digest, Operational_Ledger = value.Operational_Ledger, Operational_Digest = value.Operational_Digest}
}

@(private) public_error :: proc(value: native.Error) -> Error {
	switch value {
	case .None:                   return .None
	case .Invalid_Path:           return .Invalid_Path
	case .Already_Exists:         return .Already_Exists
	case .Missing:                return .Missing
	case .Not_Directory:          return .Not_Directory
	case .Io:                     return .Io
	case .Durability:             return .Durability
	case .Corruption:             return .Corruption
	case .Unsupported_Format:     return .Unsupported_Format
	case .Unsupported_Generation: return .Unsupported_Generation
	case .Invalid_Triple:         return .Invalid_Triple
	case .Invalid_Graph:          return .Invalid_Graph
	case .Invalid_Evidence:       return .Invalid_Evidence
	case .Invalid_Document:       return .Invalid_Document
	case .Invalid_Chunk:          return .Invalid_Chunk
	case .Invalid_Attempt:        return .Invalid_Attempt
	case .Invalid_Evidence_Link:  return .Invalid_Evidence_Link
	case .Invalid_Review:         return .Invalid_Review
	case .Unsupported_Blank_Scope:return .Unsupported_Blank_Scope
	case .Invalid_Transaction:    return .Invalid_Transaction
	case .Invalid_Pattern:        return .Invalid_Pattern
	case .Invalid_Sink:           return .Invalid_Sink
	case .Invalid_Projection:     return .Invalid_Projection
	case .Writer_Busy:            return .Writer_Busy
	case .Readers_Pinned:         return .Readers_Pinned
	case .Out_Of_Memory:          return .Out_Of_Memory
	}
	return .Corruption
}

@(private) native_review_action :: proc(value: Review_Action) -> native.Review_Action {
	switch value {
	case .Approve: return .Approve
	case .Reject:  return .Reject
	case .Relate:  return .Relate
	}
	return .Reject
}

@(private) bridge_scan_sink :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^struct { sink: Scan_Sink, data: rawptr })data
	return state.sink(quad, state.data)
}

@(private) public_read_statistics :: proc(value: native.Operational_Read_Statistics) -> Operational_Read_Statistics {
	return {Candidates = value.Candidates, Emitted = value.Emitted, Stopped = value.Stopped, Used_Q9 = value.Used_Q9}
}

@(private) public_review_action :: proc(value: native.Review_Action) -> Review_Action {
	switch value {
	case .Approve: return .Approve
	case .Reject:  return .Reject
	case .Relate:  return .Relate
	}
	return .Reject
}

@(private) bridge_candidate_evidence_sink :: proc(value: native.Candidate_Evidence_Row, data: rawptr) -> bool {
	bridge := cast(^struct { sink: Candidate_Evidence_Sink, data: rawptr })data
	return bridge.sink({Membership = value.Membership, Evidence_Link = value.Evidence_Link, Document = value.Document, Locator = value.Locator, Chunk = value.Chunk, Attempt = value.Attempt, Triple = value.Triple}, bridge.data)
}

@(private) bridge_review_event_sink :: proc(value: native.Review_Event, data: rawptr) -> bool {
	bridge := cast(^struct { sink: Review_Event_Sink, data: rawptr })data
	return bridge.sink({Review = value.Review, Action = public_review_action(value.Action), Reviewed_At = value.Reviewed_At, Candidate_Graph = value.Candidate_Graph, Canonical_Graph = value.Canonical_Graph}, bridge.data)
}

Create :: proc(path: string) -> (Store, Error) {
	inner, error := native.create(path)
	return Store(inner), public_error(error)
}

// Create_Operational is explicit because an S6 operational Store has a
// stronger immutable ledger contract than a semantic-only Store.
Create_Operational :: proc(path: string) -> (Store, Error) {
	inner, error := native.create_operational(path)
	return Store(inner), public_error(error)
}

Open :: proc(path: string) -> (Store, Error) {
	inner, error := native.open(path)
	return Store(inner), public_error(error)
}

Close :: proc(store: ^Store) -> Error {
	if store == nil do return .Invalid_Transaction
	return public_error(native.try_close(native_store(store)))
}

Get_Status :: proc(store: ^Store) -> (Status, Error) {
	status, error := native.status(native_store(store))
	if error != .None do return {}, public_error(error)
	return public_status(status), .None
}

Begin :: proc(store: ^Store) -> (Writer, Error) {
	inner, error := native.begin(native_store(store))
	return Writer(inner), public_error(error)
}

Begin_Operational :: proc(store: ^Store) -> (Writer, Error) {
	inner, error := native.begin_operational(native_store(store))
	return Writer(inner), public_error(error)
}

Abort :: proc(writer: ^Writer) {
	if writer == nil do return
	native.abort(native_writer(writer))
}

Declare_Import_Scope :: proc(writer: ^Writer, key: string) -> (rdf.Blank_Node_Scope, Error) {
	scope, error := native.declare_import_scope(native_writer(writer), key)
	return scope, public_error(error)
}

Assert :: proc(writer: ^Writer, named: bool, graph: rdf.Term, triple: rdf.Triple, evidence: []Evidence = nil) -> (u64, Error) {
	inputs := make([dynamic]native.Evidence_Input)
	defer delete(inputs)
	for item in evidence {
		if _, append_error := append(&inputs, native.Evidence_Input{source = item.Source, locator = item.Locator}); append_error != nil do return 0, .Out_Of_Memory
	}
	membership, error := native.assert(native_writer(writer), named, graph, triple, inputs[:])
	return membership, public_error(error)
}

Admit_Document_Version :: proc(writer: ^Writer, input: Document_Admission) -> (document, locator: u64, created: bool, error: Error) {
	chunks := make([dynamic]native.Operational_Chunk_Input)
	defer delete(chunks)
	for chunk in input.Chunks {
		if _, append_error := append(&chunks, native.Operational_Chunk_Input{ordinal = chunk.Ordinal, digest = chunk.Digest, start = chunk.Start, end = chunk.End}); append_error != nil do return 0, 0, false, .Out_Of_Memory
	}
	native_error: native.Error
	document, locator, created, native_error = native.admit_document_version(native_writer(writer), {
		digest = input.Digest, byte_count = input.Byte_Count, source_locator = input.Source_Locator, chunks = chunks[:],
	})
	return document, locator, created, public_error(native_error)
}

Admitted_Chunk_ID :: proc(writer: ^Writer, document: u64, ordinal: u32) -> (u64, Error) {
	chunk, error := native.admitted_chunk_id(native_writer(writer), document, ordinal)
	return chunk, public_error(error)
}

Admit_Extraction_Attempt :: proc(writer: ^Writer, input: Extraction_Attempt) -> (attempt: u64, created: bool, error: Error) {
	native_error: native.Error
	attempt, created, native_error = native.admit_extraction_attempt(native_writer(writer), {
		chunk = input.Chunk, profile_version = input.Profile_Version,
		extractor_config_digest = input.Extractor_Config_Digest, candidate_graph = input.Candidate_Graph,
	})
	return attempt, created, public_error(native_error)
}

Attach_Evidence_Link :: proc(writer: ^Writer, input: Evidence_Link) -> (link: u64, created: bool, error: Error) {
	native_error: native.Error
	link, created, native_error = native.attach_evidence_link(native_writer(writer), {
		membership = input.Membership, document = input.Document, locator = input.Locator,
		chunk = input.Chunk, attempt = input.Attempt,
	})
	return link, created, public_error(native_error)
}

Apply_Review :: proc(writer: ^Writer, input: Review) -> (review: u64, created: bool, error: Error) {
	native_error: native.Error
	review, created, native_error = native.apply_review(native_writer(writer), {
		key = input.Key, candidate_graph = input.Candidate_Graph, canonical_graph = input.Canonical_Graph,
		action = native_review_action(input.Action), reviewed_at = input.Reviewed_At,
		candidate_memberships = input.Candidate_Memberships, evidence_links = input.Evidence_Links,
		canonical_facts = input.Canonical_Facts,
	})
	return review, created, public_error(native_error)
}

Retract :: proc(writer: ^Writer, named: bool, graph: rdf.Term, triple: rdf.Triple) -> Error {
	return public_error(native.retract(native_writer(writer), named, graph, triple))
}

Commit :: proc(writer: ^Writer) -> (u64, Error) {
	generation, error := native.commit(native_writer(writer))
	return generation, public_error(error)
}

Open_Snapshot :: proc(store: ^Store) -> (Snapshot, Error) {
	inner, error := native.snapshot(native_store(store))
	return Snapshot(inner), public_error(error)
}

Close_Snapshot :: proc(snapshot: ^Snapshot) {
	if snapshot == nil do return
	native.destroy_snapshot(native_snapshot(snapshot))
}

Snapshot_Status :: proc(snapshot: ^Snapshot) -> (Status, Error) {
	status, error := native.snapshot_status(native_snapshot(snapshot))
	if error != .None do return {}, public_error(error)
	return public_status(status), .None
}

Scan :: proc(snapshot: ^Snapshot, pattern: Pattern, sink: Scan_Sink, user_data: rawptr = nil) -> (Scan_Result, Error) {
	if sink == nil do return {}, .Invalid_Sink
	bridge := struct { sink: Scan_Sink, data: rawptr }{sink = sink, data = user_data}
	result, error := native.scan_authoritative(native_snapshot(snapshot), native_pattern(pattern), bridge_scan_sink, &bridge)
	return {Candidates = result.Candidates, Emitted = result.Emitted, Stopped = result.Stopped}, public_error(error)
}

// Scan_Candidate_Subject_Evidence streams exact active RDF facts for one
// candidate graph/subject plus their structured operational lineage. A zero
// Evidence_Link means the Membership has no structured source link.
Scan_Candidate_Subject_Evidence :: proc(snapshot: ^Snapshot, candidate_graph, subject: rdf.Term, sink: Candidate_Evidence_Sink, user_data: rawptr = nil) -> (Operational_Read_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	bridge := struct { sink: Candidate_Evidence_Sink, data: rawptr }{sink = sink, data = user_data}
	result, error := native.candidate_subject_evidence(native_snapshot(snapshot), candidate_graph, subject, bridge_candidate_evidence_sink, &bridge)
	return public_read_statistics(result), public_error(error)
}

// Review_History_For_Membership streams every append-only review event that
// references one candidate Membership. It does not choose a winning status.
Review_History_For_Membership :: proc(snapshot: ^Snapshot, membership: u64, sink: Review_Event_Sink, user_data: rawptr = nil) -> (Operational_Read_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	bridge := struct { sink: Review_Event_Sink, data: rawptr }{sink = sink, data = user_data}
	result, error := native.review_history_for_membership(native_snapshot(snapshot), membership, bridge_review_event_sink, &bridge)
	return public_read_statistics(result), public_error(error)
}

// Review_History_For_Evidence_Link is the evidence-level history query. Its
// rows are immutable review events, not an inferred scalar review state.
Review_History_For_Evidence_Link :: proc(snapshot: ^Snapshot, evidence_link: u64, sink: Review_Event_Sink, user_data: rawptr = nil) -> (Operational_Read_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	bridge := struct { sink: Review_Event_Sink, data: rawptr }{sink = sink, data = user_data}
	result, error := native.review_history_for_evidence_link(native_snapshot(snapshot), evidence_link, bridge_review_event_sink, &bridge)
	return public_read_statistics(result), public_error(error)
}

// Init_Query_View initializes caller-owned storage. The returned Dataset View
// borrows the adapter within view, so a Query_View must never be returned by
// value after its Dataset View has been initialized.
Init_Query_View :: proc(view: ^Query_View, snapshot: ^Snapshot) -> Error {
	if view == nil || snapshot == nil do return .Invalid_Transaction
	view^ = {}
	if error := native.init_sparql_persisted_snapshot(&view.adapter, native_snapshot(snapshot)); error != .None do return public_error(error)
	dataset, view_error := native.as_sparql_view(&view.adapter)
	if view_error != .None {
		native.destroy_sparql_adapter(&view.adapter)
		return public_error(view_error)
	}
	view.view, view.valid = dataset, true
	return .None
}

Close_Query_View :: proc(view: ^Query_View) {
	if view == nil || !view.valid do return
	native.destroy_sparql_adapter(&view.adapter)
	view^ = {}
}

Dataset_View :: proc(view: ^Query_View) -> (sparql_dataset.View, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	return view.view, .None
}
