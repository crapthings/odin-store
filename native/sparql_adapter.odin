// The S5 adapter keeps odin-sparql outside the storage authority. It borrows
// one immutable Snapshot and translates the existing custom_view scan contract
// to a chosen, already-validated native access path.
package native

import rdf "odin-rdf:rdf"
import sparql_dataset "odin-sparql:sparql/dataset"

Sparql_Adapter_Path :: enum { Auto, Authoritative, GSPO, GOSP, GPOS, POSG }

Sparql_Adapter :: struct {
	snapshot:      ^Snapshot,
	path:          Sparql_Adapter_Path,
	gspo:          ^GSPO_Projection,
	gosp:          ^GOSP_Projection,
	gpos:          ^GPOS_Projection,
	posg:          ^POSG_Projection,
	valid:         bool,
}

destroy_sparql_adapter :: proc(adapter: ^Sparql_Adapter) {
	if adapter == nil do return
	adapter^ = {}
}

init_sparql_authoritative :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot) -> Error {
	if adapter == nil || snapshot == nil || !snapshot.valid do return .Invalid_Transaction
	adapter^ = {snapshot = snapshot, path = .Authoritative, valid = true}
	return .None
}

// Auto owns no projection bytes. It borrows all four Snapshot-bound indexes
// and picks the narrowest applicable prefix for every incoming SPARQL scan.
init_sparql_auto :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot, gspo: ^GSPO_Projection, gosp: ^GOSP_Projection, gpos: ^GPOS_Projection, posg: ^POSG_Projection) -> Error {
	if adapter == nil || !projection_belongs_to(snapshot, gspo) || !gosp_belongs_to(snapshot, gosp) || !gpos_belongs_to(snapshot, gpos) || !posg_belongs_to(snapshot, posg) do return .Invalid_Projection
	adapter^ = {snapshot = snapshot, path = .Auto, gspo = gspo, gosp = gosp, gpos = gpos, posg = posg, valid = true}
	return .None
}

init_sparql_auto_set :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot, set: ^Projection_Set) -> Error {
	if adapter == nil || !projection_set_belongs_to(snapshot, set) do return .Invalid_Projection
	return init_sparql_auto(adapter, snapshot, &set.gspo, &set.gosp, &set.gpos, &set.posg)
}

// init_sparql_persisted_snapshot is the benchmark-facing construction path.
// It exposes no projection representation: callers can use the adapter only
// after open has independently verified the manifest-backed projection set.
// Legacy snapshots remain readable through authoritative/rebuild paths but are
// intentionally not silently upgraded by this borrowing API.
init_sparql_persisted_snapshot :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot) -> Error {
	if snapshot == nil || !snapshot.valid || !snapshot.has_projections do return .Invalid_Projection
	return init_sparql_auto_set(adapter, snapshot, &snapshot.projections)
}

init_sparql_gspo :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot, projection: ^GSPO_Projection) -> Error {
	if adapter == nil || !projection_belongs_to(snapshot, projection) do return .Invalid_Projection
	adapter^ = {snapshot = snapshot, path = .GSPO, gspo = projection, valid = true}
	return .None
}

init_sparql_gosp :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot, projection: ^GOSP_Projection) -> Error {
	if adapter == nil || !gosp_belongs_to(snapshot, projection) do return .Invalid_Projection
	adapter^ = {snapshot = snapshot, path = .GOSP, gosp = projection, valid = true}
	return .None
}

init_sparql_gpos :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot, projection: ^GPOS_Projection) -> Error {
	if adapter == nil || !gpos_belongs_to(snapshot, projection) do return .Invalid_Projection
	adapter^ = {snapshot = snapshot, path = .GPOS, gpos = projection, valid = true}
	return .None
}

init_sparql_posg :: proc(adapter: ^Sparql_Adapter, snapshot: ^Snapshot, projection: ^POSG_Projection) -> Error {
	if adapter == nil || !posg_belongs_to(snapshot, projection) do return .Invalid_Projection
	adapter^ = {snapshot = snapshot, path = .POSG, posg = projection, valid = true}
	return .None
}

Sparql_Sink_Context :: struct {
	sink:      sparql_dataset.Scan_Sink,
	sink_data: rawptr,
}

@(private) sparql_sink :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	ctx := cast(^Sparql_Sink_Context)data
	return ctx.sink(quad, ctx.sink_data)
}

@(private) native_pattern :: proc(pattern: sparql_dataset.Quad_Pattern) -> (Scan_Pattern, bool) {
	result := Scan_Pattern{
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
	case: return {}, false
	}
	return result, true
}

@(private) dataset_error :: proc(code: Error) -> sparql_dataset.Error_Code {
	#partial switch code {
	case .None: return .None
	case .Invalid_Sink: return .Invalid_Sink
	case .Out_Of_Memory: return .Out_Of_Memory
	case .Invalid_Pattern: return .Invalid_Quad
	case .Invalid_Projection, .Invalid_Transaction: return .Invalid_View
	case: return .Invalid_Quad
	}
}

@(private) choose_auto_path :: proc(pattern: Scan_Pattern) -> Sparql_Adapter_Path {
	// Graph-local paths have a leading graph prefix. Subject gives GSPO the
	// strongest direct prefix; object gives GOSP; then predicate gives GPOS.
	if pattern.Graph_Mode == .Default || pattern.Graph_Mode == .Named {
		if pattern.Has_Subject do return .GSPO
		if pattern.Has_Predicate do return .GPOS
		if pattern.Has_Object do return .GOSP
		return .GSPO
	}
	// Only POSG begins with predicate/object and can reduce GRAPH ?graph label
	// lookup. Other graph-unbound shapes have no narrow v1 prefix yet.
	if pattern.Has_Predicate && pattern.Has_Object do return .POSG
	return .GSPO
}

@(private) sparql_scan :: proc(data: rawptr, pattern: sparql_dataset.Quad_Pattern, sink: sparql_dataset.Scan_Sink, sink_data: rawptr) -> sparql_dataset.Error_Code {
	adapter := cast(^Sparql_Adapter)data
	if adapter == nil || !adapter.valid || adapter.snapshot == nil || !adapter.snapshot.valid do return .Invalid_View
	if sink == nil do return .Invalid_Sink
	native, native_ok := native_pattern(pattern)
	if !native_ok do return .Invalid_Quad
	ctx := Sparql_Sink_Context{sink = sink, sink_data = sink_data}
	error: Error
	path := adapter.path == .Auto ? choose_auto_path(native) : adapter.path
	switch path {
	case .Auto: return .Invalid_View
	case .Authoritative: _, error = scan_authoritative(adapter.snapshot, native, sparql_sink, &ctx)
	case .GSPO: _, error = scan_gspo(adapter.snapshot, adapter.gspo, native, sparql_sink, &ctx)
	case .GOSP: _, error = scan_gosp(adapter.snapshot, adapter.gosp, native, sparql_sink, &ctx)
	case .GPOS: _, error = scan_gpos(adapter.snapshot, adapter.gpos, native, sparql_sink, &ctx)
	case .POSG: _, error = scan_posg(adapter.snapshot, adapter.posg, native, sparql_sink, &ctx)
	case: return .Invalid_View
	}
	return dataset_error(error)
}

// as_sparql_view returns a borrowed odin-sparql View. The caller retains the
// adapter, Snapshot, and projection until query evaluation has completed.
as_sparql_view :: proc(adapter: ^Sparql_Adapter) -> (sparql_dataset.View, Error) {
	if adapter == nil || !adapter.valid || adapter.snapshot == nil || !adapter.snapshot.valid do return {}, .Invalid_Transaction
	return sparql_dataset.custom_view(sparql_scan, adapter), .None
}
