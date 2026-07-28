// S5 starts with a local scan contract over immutable Snapshots. The semantic
// state remains the authority; GSPO is a rebuildable sorted projection only.
package native

import "core:sort"
import rdf "odin-rdf:rdf"

Scan_Graph_Mode :: enum {
	Default,
	Named,
	Any_Named,
	Any,
}

// Scan_Pattern expresses exact RDF term identity. A false Has_* field is a
// wildcard. The zero graph mode is Default so callers cannot accidentally
// broaden a default-graph scan.
Scan_Pattern :: struct {
	Graph_Mode:    Scan_Graph_Mode,
	Graph:         rdf.Term,
	Has_Subject:   bool,
	Subject:       rdf.Term,
	Has_Predicate: bool,
	Predicate:     rdf.Term,
	Has_Object:    bool,
	Object:        rdf.Term,
}

Quad_Scan_Sink :: #type proc(quad: rdf.Quad, user_data: rawptr) -> bool

Scan_Statistics :: struct {
	Candidates: u64,
	Emitted:    u64,
	Stopped:    bool,
}

@(private) Resolved_Scan :: struct {
	graph_mode: Scan_Graph_Mode,
	graph:      u64,
	subject:    u64,
	predicate:  u64,
	object:     u64,
	has_subject: bool,
	has_predicate: bool,
	has_object: bool,
	empty:       bool,
}

@(private) resolve_scan :: proc(view: ^Snapshot, pattern: Scan_Pattern) -> (Resolved_Scan, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	resolved := Resolved_Scan{
		graph_mode = pattern.Graph_Mode,
		has_subject = pattern.Has_Subject,
		has_predicate = pattern.Has_Predicate,
		has_object = pattern.Has_Object,
	}
	switch pattern.Graph_Mode {
	case .Default, .Any_Named, .Any:
	case .Named:
		if (pattern.Graph.kind != .IRI && pattern.Graph.kind != .Blank_Node) || rdf.validate_term_structure(pattern.Graph) != .None do return {}, .Invalid_Pattern
		resolved.graph = term_id_for(&view.state, pattern.Graph)
		if resolved.graph == 0 do resolved.empty = true
	case:
		return {}, .Invalid_Pattern
	}
	if pattern.Has_Subject {
		if (pattern.Subject.kind != .IRI && pattern.Subject.kind != .Blank_Node) || rdf.validate_term_structure(pattern.Subject) != .None do return {}, .Invalid_Pattern
		resolved.subject = term_id_for(&view.state, pattern.Subject)
		if resolved.subject == 0 do resolved.empty = true
	}
	if pattern.Has_Predicate {
		if pattern.Predicate.kind != .IRI || rdf.validate_term_structure(pattern.Predicate) != .None do return {}, .Invalid_Pattern
		resolved.predicate = term_id_for(&view.state, pattern.Predicate)
		if resolved.predicate == 0 do resolved.empty = true
	}
	if pattern.Has_Object {
		if rdf.validate_term_structure(pattern.Object) != .None do return {}, .Invalid_Pattern
		resolved.object = term_id_for(&view.state, pattern.Object)
		if resolved.object == 0 do resolved.empty = true
	}
	return resolved, .None
}

@(private) matches_resolved_scan :: proc(resolved: Resolved_Scan, graph, subject, predicate, object: u64) -> bool {
	if resolved.empty do return false
	switch resolved.graph_mode {
	case .Default: if graph != 0 do return false
	case .Named: if graph != resolved.graph do return false
	case .Any_Named: if graph == 0 do return false
	case .Any:
	case: return false
	}
	return (!resolved.has_subject || subject == resolved.subject) &&
		(!resolved.has_predicate || predicate == resolved.predicate) &&
		(!resolved.has_object || object == resolved.object)
}

@(private) quad_from_ids :: proc(state: ^Semantic_State, graph, subject, predicate, object: u64) -> (rdf.Quad, Error) {
	subject_term, subject_found := term_at(state, subject)
	predicate_term, predicate_found := term_at(state, predicate)
	object_term, object_found := term_at(state, object)
	if !subject_found || !predicate_found || !object_found || rdf.validate_triple_structure(rdf.Triple{subject = subject_term, predicate = predicate_term, object = object_term}) != .None do return {}, .Corruption
	triple := rdf.Triple{subject = subject_term, predicate = predicate_term, object = object_term}
	if graph == 0 do return rdf.default_graph_quad(triple), .None
	graph_term, graph_found := term_at(state, graph)
	if !graph_found || (graph_term.kind != .IRI && graph_term.kind != .Blank_Node) do return {}, .Corruption
	return rdf.named_graph_quad(triple, graph_term), .None
}

@(private) scan_entry :: proc(view: ^Snapshot, graph, subject, predicate, object: u64, sink: Quad_Scan_Sink, sink_data: rawptr, statistics: ^Scan_Statistics) -> Error {
	quad, quad_error := quad_from_ids(&view.state, graph, subject, predicate, object)
	if quad_error != .None do return quad_error
	statistics.Emitted += 1
	if !sink(quad, sink_data) do statistics.Stopped = true
	return .None
}

// scan_authoritative streams the active Dataset by inspecting live Membership
// records directly. This is the correctness baseline for every projection.
scan_authoritative :: proc(view: ^Snapshot, pattern: Scan_Pattern, sink: Quad_Scan_Sink, sink_data: rawptr = nil) -> (Scan_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	resolved, resolved_error := resolve_scan(view, pattern)
	if resolved_error != .None do return {}, resolved_error
	statistics: Scan_Statistics
	if resolved.empty do return statistics, .None
	for membership in view.state.memberships {
		if membership.until != 0 do continue
		triple, triple_found := triple_at(&view.state, membership.triple)
		if !triple_found do return {}, .Corruption
		statistics.Candidates += 1
		if !matches_resolved_scan(resolved, membership.graph, triple.subject, triple.predicate, triple.object) do continue
		if scan_error := scan_entry(view, membership.graph, triple.subject, triple.predicate, triple.object, sink, sink_data, &statistics); scan_error != .None do return {}, scan_error
		if statistics.Stopped do break
	}
	return statistics, .None
}

GSPO_Entry :: struct {
	membership: u64,
	graph:      u64,
	subject:    u64,
	predicate:  u64,
	object:     u64,
}

GSPO_Projection :: struct {
	generation:     u64,
	dataset_digest: [32]byte,
	entries:        [dynamic]GSPO_Entry,
	valid:          bool,
}

destroy_gspo :: proc(projection: ^GSPO_Projection) {
	if projection == nil do return
	delete(projection.entries)
	projection^ = {}
}

@(private) gspo_compare :: proc(left, right: GSPO_Entry) -> int {
	if left.graph != right.graph do return left.graph < right.graph ? -1 : 1
	if left.subject != right.subject do return left.subject < right.subject ? -1 : 1
	if left.predicate != right.predicate do return left.predicate < right.predicate ? -1 : 1
	if left.object != right.object do return left.object < right.object ? -1 : 1
	if left.membership != right.membership do return left.membership < right.membership ? -1 : 1
	return 0
}

@(private) gspo_sort_interface :: proc(entries: ^[dynamic]GSPO_Entry) -> sort.Interface {
	return {
		collection = rawptr(entries),
		len = proc(it: sort.Interface) -> int { return len((cast(^[dynamic]GSPO_Entry)it.collection)^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			items := cast(^[dynamic]GSPO_Entry)it.collection
			return gspo_compare(items[left], items[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			items := cast(^[dynamic]GSPO_Entry)it.collection
			items[left], items[right] = items[right], items[left]
		},
	}
}

@(private) sort_gspo :: proc(entries: ^[dynamic]GSPO_Entry) {
	sort.sort(gspo_sort_interface(entries))
}

// rebuild_gspo derives a sorted projection from one immutable Snapshot. It
// must never admit historical Memberships or define a competing truth source.
rebuild_gspo :: proc(view: ^Snapshot) -> (GSPO_Projection, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	projection := GSPO_Projection{generation = view.generation, dataset_digest = view.dataset_digest, entries = make([dynamic]GSPO_Entry)}
	for membership in view.state.memberships {
		if membership.until != 0 do continue
		triple, triple_found := triple_at(&view.state, membership.triple)
		if !triple_found { destroy_gspo(&projection); return {}, .Corruption }
		entry := GSPO_Entry{membership = membership.id, graph = membership.graph, subject = triple.subject, predicate = triple.predicate, object = triple.object}
		if _, append_error := append(&projection.entries, entry); append_error != nil { destroy_gspo(&projection); return {}, .Out_Of_Memory }
	}
	sort_gspo(&projection.entries)
	for index in 1..<len(projection.entries) {
		previous, current := projection.entries[index - 1], projection.entries[index]
		if previous.graph == current.graph && previous.subject == current.subject && previous.predicate == current.predicate && previous.object == current.object {
			destroy_gspo(&projection)
			return {}, .Corruption
		}
	}
	projection.valid = true
	return projection, .None
}

@(private) projection_belongs_to :: proc(view: ^Snapshot, projection: ^GSPO_Projection) -> bool {
	if view == nil || !view.valid || projection == nil || !projection.valid || view.generation != projection.generation do return false
	for index in 0..<len(view.dataset_digest) do if view.dataset_digest[index] != projection.dataset_digest[index] do return false
	return true
}

@(private) prefix_compare :: proc(entry: GSPO_Entry, graph, subject, predicate, object: u64, depth: int) -> int {
	if depth >= 1 && entry.graph != graph do return entry.graph < graph ? -1 : 1
	if depth >= 2 && entry.subject != subject do return entry.subject < subject ? -1 : 1
	if depth >= 3 && entry.predicate != predicate do return entry.predicate < predicate ? -1 : 1
	if depth >= 4 && entry.object != object do return entry.object < object ? -1 : 1
	return 0
}

@(private) lower_bound_prefix :: proc(entries: []GSPO_Entry, graph, subject, predicate, object: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if prefix_compare(entries[middle], graph, subject, predicate, object, depth) < 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) upper_bound_prefix :: proc(entries: []GSPO_Entry, graph, subject, predicate, object: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if prefix_compare(entries[middle], graph, subject, predicate, object, depth) <= 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) gspo_range :: proc(entries: []GSPO_Entry, resolved: Resolved_Scan) -> (start, end: int) {
	if resolved.empty do return 0, 0
	if resolved.graph_mode == .Any do return 0, len(entries)
	if resolved.graph_mode == .Any_Named do return lower_bound_prefix(entries, 1, 0, 0, 0, 1), len(entries)
	graph := resolved.graph_mode == .Default ? u64(0) : resolved.graph
	depth := 1
	if resolved.has_subject {
		depth = 2
		if resolved.has_predicate {
			depth = 3
			if resolved.has_object do depth = 4
		}
	}
	return lower_bound_prefix(entries, graph, resolved.subject, resolved.predicate, resolved.object, depth),
		upper_bound_prefix(entries, graph, resolved.subject, resolved.predicate, resolved.object, depth)
}

// scan_gspo uses the Snapshot-bound projection when the graph/subject/predicate
// prefix is known, and still applies the full semantic pattern before output.
scan_gspo :: proc(view: ^Snapshot, projection: ^GSPO_Projection, pattern: Scan_Pattern, sink: Quad_Scan_Sink, sink_data: rawptr = nil) -> (Scan_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	if !projection_belongs_to(view, projection) do return {}, .Invalid_Projection
	resolved, resolved_error := resolve_scan(view, pattern)
	if resolved_error != .None do return {}, resolved_error
	statistics: Scan_Statistics
	start, end := gspo_range(projection.entries[:], resolved)
	for entry in projection.entries[start:end] {
		statistics.Candidates += 1
		if !matches_resolved_scan(resolved, entry.graph, entry.subject, entry.predicate, entry.object) do continue
		if scan_error := scan_entry(view, entry.graph, entry.subject, entry.predicate, entry.object, sink, sink_data, &statistics); scan_error != .None do return {}, scan_error
		if statistics.Stopped do break
	}
	return statistics, .None
}

// GOSP is the complementary incoming path. Its key order is graph, object,
// subject, predicate, so only a graph-qualified object binding forms a narrow
// prefix; cross-graph object access remains deliberately measured work.
GOSP_Entry :: struct {
	membership: u64,
	graph:      u64,
	object:     u64,
	subject:    u64,
	predicate:  u64,
}

GOSP_Projection :: struct {
	generation:     u64,
	dataset_digest: [32]byte,
	entries:        [dynamic]GOSP_Entry,
	valid:          bool,
}

destroy_gosp :: proc(projection: ^GOSP_Projection) {
	if projection == nil do return
	delete(projection.entries)
	projection^ = {}
}

@(private) gosp_compare :: proc(left, right: GOSP_Entry) -> int {
	if left.graph != right.graph do return left.graph < right.graph ? -1 : 1
	if left.object != right.object do return left.object < right.object ? -1 : 1
	if left.subject != right.subject do return left.subject < right.subject ? -1 : 1
	if left.predicate != right.predicate do return left.predicate < right.predicate ? -1 : 1
	if left.membership != right.membership do return left.membership < right.membership ? -1 : 1
	return 0
}

@(private) gosp_sort_interface :: proc(entries: ^[dynamic]GOSP_Entry) -> sort.Interface {
	return {
		collection = rawptr(entries),
		len = proc(it: sort.Interface) -> int { return len((cast(^[dynamic]GOSP_Entry)it.collection)^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			items := cast(^[dynamic]GOSP_Entry)it.collection
			return gosp_compare(items[left], items[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			items := cast(^[dynamic]GOSP_Entry)it.collection
			items[left], items[right] = items[right], items[left]
		},
	}
}

@(private) sort_gosp :: proc(entries: ^[dynamic]GOSP_Entry) {
	sort.sort(gosp_sort_interface(entries))
}

rebuild_gosp :: proc(view: ^Snapshot) -> (GOSP_Projection, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	projection := GOSP_Projection{generation = view.generation, dataset_digest = view.dataset_digest, entries = make([dynamic]GOSP_Entry)}
	for membership in view.state.memberships {
		if membership.until != 0 do continue
		triple, triple_found := triple_at(&view.state, membership.triple)
		if !triple_found { destroy_gosp(&projection); return {}, .Corruption }
		entry := GOSP_Entry{membership = membership.id, graph = membership.graph, object = triple.object, subject = triple.subject, predicate = triple.predicate}
		if _, append_error := append(&projection.entries, entry); append_error != nil { destroy_gosp(&projection); return {}, .Out_Of_Memory }
	}
	sort_gosp(&projection.entries)
	for index in 1..<len(projection.entries) {
		previous, current := projection.entries[index - 1], projection.entries[index]
		if previous.graph == current.graph && previous.object == current.object && previous.subject == current.subject && previous.predicate == current.predicate {
			destroy_gosp(&projection)
			return {}, .Corruption
		}
	}
	projection.valid = true
	return projection, .None
}

@(private) gosp_belongs_to :: proc(view: ^Snapshot, projection: ^GOSP_Projection) -> bool {
	if view == nil || !view.valid || projection == nil || !projection.valid || view.generation != projection.generation do return false
	for index in 0..<len(view.dataset_digest) do if view.dataset_digest[index] != projection.dataset_digest[index] do return false
	return true
}

@(private) gosp_prefix_compare :: proc(entry: GOSP_Entry, graph, object, subject, predicate: u64, depth: int) -> int {
	if depth >= 1 && entry.graph != graph do return entry.graph < graph ? -1 : 1
	if depth >= 2 && entry.object != object do return entry.object < object ? -1 : 1
	if depth >= 3 && entry.subject != subject do return entry.subject < subject ? -1 : 1
	if depth >= 4 && entry.predicate != predicate do return entry.predicate < predicate ? -1 : 1
	return 0
}

@(private) gosp_lower_bound :: proc(entries: []GOSP_Entry, graph, object, subject, predicate: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if gosp_prefix_compare(entries[middle], graph, object, subject, predicate, depth) < 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) gosp_upper_bound :: proc(entries: []GOSP_Entry, graph, object, subject, predicate: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if gosp_prefix_compare(entries[middle], graph, object, subject, predicate, depth) <= 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) gosp_range :: proc(entries: []GOSP_Entry, resolved: Resolved_Scan) -> (start, end: int) {
	if resolved.empty do return 0, 0
	if resolved.graph_mode == .Any do return 0, len(entries)
	if resolved.graph_mode == .Any_Named do return gosp_lower_bound(entries, 1, 0, 0, 0, 1), len(entries)
	graph := resolved.graph_mode == .Default ? u64(0) : resolved.graph
	depth := 1
	if resolved.has_object {
		depth = 2
		if resolved.has_subject {
			depth = 3
			if resolved.has_predicate do depth = 4
		}
	}
	return gosp_lower_bound(entries, graph, resolved.object, resolved.subject, resolved.predicate, depth),
		gosp_upper_bound(entries, graph, resolved.object, resolved.subject, resolved.predicate, depth)
}

scan_gosp :: proc(view: ^Snapshot, projection: ^GOSP_Projection, pattern: Scan_Pattern, sink: Quad_Scan_Sink, sink_data: rawptr = nil) -> (Scan_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	if !gosp_belongs_to(view, projection) do return {}, .Invalid_Projection
	resolved, resolved_error := resolve_scan(view, pattern)
	if resolved_error != .None do return {}, resolved_error
	statistics: Scan_Statistics
	start, end := gosp_range(projection.entries[:], resolved)
	for entry in projection.entries[start:end] {
		statistics.Candidates += 1
		if !matches_resolved_scan(resolved, entry.graph, entry.subject, entry.predicate, entry.object) do continue
		if scan_error := scan_entry(view, entry.graph, entry.subject, entry.predicate, entry.object, sink, sink_data, &statistics); scan_error != .None do return {}, scan_error
		if statistics.Stopped do break
	}
	return statistics, .None
}

// GPOS satisfies the graph-local type/listing path G,?,P,O. It remains an
// ordinary rebuildable projection; the authoritative Membership relation owns
// Dataset truth and lifecycle.
GPOS_Entry :: struct {
	membership: u64,
	graph:      u64,
	predicate:  u64,
	object:     u64,
	subject:    u64,
}

GPOS_Projection :: struct {
	generation:     u64,
	dataset_digest: [32]byte,
	entries:        [dynamic]GPOS_Entry,
	valid:          bool,
}

destroy_gpos :: proc(projection: ^GPOS_Projection) {
	if projection == nil do return
	delete(projection.entries)
	projection^ = {}
}

@(private) gpos_compare :: proc(left, right: GPOS_Entry) -> int {
	if left.graph != right.graph do return left.graph < right.graph ? -1 : 1
	if left.predicate != right.predicate do return left.predicate < right.predicate ? -1 : 1
	if left.object != right.object do return left.object < right.object ? -1 : 1
	if left.subject != right.subject do return left.subject < right.subject ? -1 : 1
	if left.membership != right.membership do return left.membership < right.membership ? -1 : 1
	return 0
}

@(private) gpos_sort_interface :: proc(entries: ^[dynamic]GPOS_Entry) -> sort.Interface {
	return {
		collection = rawptr(entries),
		len = proc(it: sort.Interface) -> int { return len((cast(^[dynamic]GPOS_Entry)it.collection)^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			items := cast(^[dynamic]GPOS_Entry)it.collection
			return gpos_compare(items[left], items[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			items := cast(^[dynamic]GPOS_Entry)it.collection
			items[left], items[right] = items[right], items[left]
		},
	}
}

@(private) sort_gpos :: proc(entries: ^[dynamic]GPOS_Entry) {
	sort.sort(gpos_sort_interface(entries))
}

rebuild_gpos :: proc(view: ^Snapshot) -> (GPOS_Projection, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	projection := GPOS_Projection{generation = view.generation, dataset_digest = view.dataset_digest, entries = make([dynamic]GPOS_Entry)}
	for membership in view.state.memberships {
		if membership.until != 0 do continue
		triple, triple_found := triple_at(&view.state, membership.triple)
		if !triple_found { destroy_gpos(&projection); return {}, .Corruption }
		entry := GPOS_Entry{membership = membership.id, graph = membership.graph, predicate = triple.predicate, object = triple.object, subject = triple.subject}
		if _, append_error := append(&projection.entries, entry); append_error != nil { destroy_gpos(&projection); return {}, .Out_Of_Memory }
	}
	sort_gpos(&projection.entries)
	for index in 1..<len(projection.entries) {
		previous, current := projection.entries[index - 1], projection.entries[index]
		if previous.graph == current.graph && previous.predicate == current.predicate && previous.object == current.object && previous.subject == current.subject {
			destroy_gpos(&projection)
			return {}, .Corruption
		}
	}
	projection.valid = true
	return projection, .None
}

@(private) gpos_belongs_to :: proc(view: ^Snapshot, projection: ^GPOS_Projection) -> bool {
	if view == nil || !view.valid || projection == nil || !projection.valid || view.generation != projection.generation do return false
	for index in 0..<len(view.dataset_digest) do if view.dataset_digest[index] != projection.dataset_digest[index] do return false
	return true
}

@(private) gpos_prefix_compare :: proc(entry: GPOS_Entry, graph, predicate, object, subject: u64, depth: int) -> int {
	if depth >= 1 && entry.graph != graph do return entry.graph < graph ? -1 : 1
	if depth >= 2 && entry.predicate != predicate do return entry.predicate < predicate ? -1 : 1
	if depth >= 3 && entry.object != object do return entry.object < object ? -1 : 1
	if depth >= 4 && entry.subject != subject do return entry.subject < subject ? -1 : 1
	return 0
}

@(private) gpos_lower_bound :: proc(entries: []GPOS_Entry, graph, predicate, object, subject: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if gpos_prefix_compare(entries[middle], graph, predicate, object, subject, depth) < 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) gpos_upper_bound :: proc(entries: []GPOS_Entry, graph, predicate, object, subject: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if gpos_prefix_compare(entries[middle], graph, predicate, object, subject, depth) <= 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) gpos_range :: proc(entries: []GPOS_Entry, resolved: Resolved_Scan) -> (start, end: int) {
	if resolved.empty do return 0, 0
	if resolved.graph_mode == .Any do return 0, len(entries)
	if resolved.graph_mode == .Any_Named do return gpos_lower_bound(entries, 1, 0, 0, 0, 1), len(entries)
	graph := resolved.graph_mode == .Default ? u64(0) : resolved.graph
	depth := 1
	if resolved.has_predicate {
		depth = 2
		if resolved.has_object {
			depth = 3
			if resolved.has_subject do depth = 4
		}
	}
	return gpos_lower_bound(entries, graph, resolved.predicate, resolved.object, resolved.subject, depth),
		gpos_upper_bound(entries, graph, resolved.predicate, resolved.object, resolved.subject, depth)
}

scan_gpos :: proc(view: ^Snapshot, projection: ^GPOS_Projection, pattern: Scan_Pattern, sink: Quad_Scan_Sink, sink_data: rawptr = nil) -> (Scan_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	if !gpos_belongs_to(view, projection) do return {}, .Invalid_Projection
	resolved, resolved_error := resolve_scan(view, pattern)
	if resolved_error != .None do return {}, resolved_error
	statistics: Scan_Statistics
	start, end := gpos_range(projection.entries[:], resolved)
	for entry in projection.entries[start:end] {
		statistics.Candidates += 1
		if !matches_resolved_scan(resolved, entry.graph, entry.subject, entry.predicate, entry.object) do continue
		if scan_error := scan_entry(view, entry.graph, entry.subject, entry.predicate, entry.object, sink, sink_data, &statistics); scan_error != .None do return {}, scan_error
		if statistics.Stopped do break
	}
	return statistics, .None
}

// POSG is intentionally narrow: it exists for the measured graph-unbound
// predicate/object label lookup (Q5), not as a claim of broad six-way indexing.
POSG_Entry :: struct {
	membership: u64,
	predicate:  u64,
	object:     u64,
	subject:    u64,
	graph:      u64,
}

POSG_Projection :: struct {
	generation:     u64,
	dataset_digest: [32]byte,
	entries:        [dynamic]POSG_Entry,
	valid:          bool,
}

destroy_posg :: proc(projection: ^POSG_Projection) {
	if projection == nil do return
	delete(projection.entries)
	projection^ = {}
}

@(private) posg_compare :: proc(left, right: POSG_Entry) -> int {
	if left.predicate != right.predicate do return left.predicate < right.predicate ? -1 : 1
	if left.object != right.object do return left.object < right.object ? -1 : 1
	if left.subject != right.subject do return left.subject < right.subject ? -1 : 1
	if left.graph != right.graph do return left.graph < right.graph ? -1 : 1
	if left.membership != right.membership do return left.membership < right.membership ? -1 : 1
	return 0
}

@(private) posg_sort_interface :: proc(entries: ^[dynamic]POSG_Entry) -> sort.Interface {
	return {
		collection = rawptr(entries),
		len = proc(it: sort.Interface) -> int { return len((cast(^[dynamic]POSG_Entry)it.collection)^) },
		less = proc(it: sort.Interface, left, right: int) -> bool {
			items := cast(^[dynamic]POSG_Entry)it.collection
			return posg_compare(items[left], items[right]) < 0
		},
		swap = proc(it: sort.Interface, left, right: int) {
			items := cast(^[dynamic]POSG_Entry)it.collection
			items[left], items[right] = items[right], items[left]
		},
	}
}

@(private) sort_posg :: proc(entries: ^[dynamic]POSG_Entry) {
	sort.sort(posg_sort_interface(entries))
}

rebuild_posg :: proc(view: ^Snapshot) -> (POSG_Projection, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	projection := POSG_Projection{generation = view.generation, dataset_digest = view.dataset_digest, entries = make([dynamic]POSG_Entry)}
	for membership in view.state.memberships {
		if membership.until != 0 do continue
		triple, triple_found := triple_at(&view.state, membership.triple)
		if !triple_found { destroy_posg(&projection); return {}, .Corruption }
		entry := POSG_Entry{membership = membership.id, predicate = triple.predicate, object = triple.object, subject = triple.subject, graph = membership.graph}
		if _, append_error := append(&projection.entries, entry); append_error != nil { destroy_posg(&projection); return {}, .Out_Of_Memory }
	}
	sort_posg(&projection.entries)
	for index in 1..<len(projection.entries) {
		previous, current := projection.entries[index - 1], projection.entries[index]
		if previous.predicate == current.predicate && previous.object == current.object && previous.subject == current.subject && previous.graph == current.graph {
			destroy_posg(&projection)
			return {}, .Corruption
		}
	}
	projection.valid = true
	return projection, .None
}

@(private) posg_belongs_to :: proc(view: ^Snapshot, projection: ^POSG_Projection) -> bool {
	if view == nil || !view.valid || projection == nil || !projection.valid || view.generation != projection.generation do return false
	for index in 0..<len(view.dataset_digest) do if view.dataset_digest[index] != projection.dataset_digest[index] do return false
	return true
}

@(private) posg_prefix_compare :: proc(entry: POSG_Entry, predicate, object, subject, graph: u64, depth: int) -> int {
	if depth >= 1 && entry.predicate != predicate do return entry.predicate < predicate ? -1 : 1
	if depth >= 2 && entry.object != object do return entry.object < object ? -1 : 1
	if depth >= 3 && entry.subject != subject do return entry.subject < subject ? -1 : 1
	if depth >= 4 && entry.graph != graph do return entry.graph < graph ? -1 : 1
	return 0
}

@(private) posg_lower_bound :: proc(entries: []POSG_Entry, predicate, object, subject, graph: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if posg_prefix_compare(entries[middle], predicate, object, subject, graph, depth) < 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) posg_upper_bound :: proc(entries: []POSG_Entry, predicate, object, subject, graph: u64, depth: int) -> int {
	low, high := 0, len(entries)
	for low < high {
		middle := low + (high - low) / 2
		if posg_prefix_compare(entries[middle], predicate, object, subject, graph, depth) <= 0 {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low
}

@(private) posg_range :: proc(entries: []POSG_Entry, resolved: Resolved_Scan) -> (start, end: int) {
	if resolved.empty do return 0, 0
	depth := 0
	graph := u64(0)
	if resolved.has_predicate {
		depth = 1
		if resolved.has_object {
			depth = 2
			if resolved.has_subject {
				depth = 3
				if resolved.graph_mode == .Default { depth = 4 } else if resolved.graph_mode == .Named { depth = 4; graph = resolved.graph }
			}
		}
	}
	if depth == 0 do return 0, len(entries)
	return posg_lower_bound(entries, resolved.predicate, resolved.object, resolved.subject, graph, depth),
		posg_upper_bound(entries, resolved.predicate, resolved.object, resolved.subject, graph, depth)
}

scan_posg :: proc(view: ^Snapshot, projection: ^POSG_Projection, pattern: Scan_Pattern, sink: Quad_Scan_Sink, sink_data: rawptr = nil) -> (Scan_Statistics, Error) {
	if sink == nil do return {}, .Invalid_Sink
	if !posg_belongs_to(view, projection) do return {}, .Invalid_Projection
	resolved, resolved_error := resolve_scan(view, pattern)
	if resolved_error != .None do return {}, resolved_error
	statistics: Scan_Statistics
	start, end := posg_range(projection.entries[:], resolved)
	for entry in projection.entries[start:end] {
		statistics.Candidates += 1
		if !matches_resolved_scan(resolved, entry.graph, entry.subject, entry.predicate, entry.object) do continue
		if scan_error := scan_entry(view, entry.graph, entry.subject, entry.predicate, entry.object, sink, sink_data, &statistics); scan_error != .None do return {}, scan_error
		if statistics.Stopped do break
	}
	return statistics, .None
}

// Projection_Set keeps the four Layout-C access paths together for one
// Snapshot. Its shape is also the in-memory boundary a future manifest-backed
// projection loader must satisfy, so callers need not change when persistence
// is added.
Projection_Set :: struct {
	gspo:  GSPO_Projection,
	gosp:  GOSP_Projection,
	gpos:  GPOS_Projection,
	posg:  POSG_Projection,
	valid: bool,
}

destroy_projection_set :: proc(set: ^Projection_Set) {
	if set == nil do return
	destroy_posg(&set.posg)
	destroy_gpos(&set.gpos)
	destroy_gosp(&set.gosp)
	destroy_gspo(&set.gspo)
	set^ = {}
}

rebuild_projection_set :: proc(view: ^Snapshot) -> (Projection_Set, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	set: Projection_Set
	var_error: Error
	set.gspo, var_error = rebuild_gspo(view)
	if var_error != .None do return {}, var_error
	set.gosp, var_error = rebuild_gosp(view)
	if var_error != .None { destroy_projection_set(&set); return {}, var_error }
	set.gpos, var_error = rebuild_gpos(view)
	if var_error != .None { destroy_projection_set(&set); return {}, var_error }
	set.posg, var_error = rebuild_posg(view)
	if var_error != .None { destroy_projection_set(&set); return {}, var_error }
	set.valid = true
	return set, .None
}

projection_set_belongs_to :: proc(view: ^Snapshot, set: ^Projection_Set) -> bool {
	return set != nil && set.valid && projection_belongs_to(view, &set.gspo) &&
		gosp_belongs_to(view, &set.gosp) && gpos_belongs_to(view, &set.gpos) && posg_belongs_to(view, &set.posg)
}
