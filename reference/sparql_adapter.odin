package reference

import rdf "odin-rdf:rdf"
import dataset "odin-sparql:sparql/dataset"

@(private) matches_sparql_pattern :: proc(pattern: dataset.Quad_Pattern, quad: rdf.Quad) -> bool {
	switch pattern.Graph_Mode {
	case .Default:
		if quad.has_graph do return false
	case .Named:
		if !quad.has_graph || !equal_term(pattern.Graph, quad.graph) do return false
	case .Any_Named:
		if !quad.has_graph do return false
	}
	return (!pattern.Has_Subject || equal_term(pattern.Subject, quad.subject)) &&
		(!pattern.Has_Predicate || equal_term(pattern.Predicate, quad.predicate)) &&
		(!pattern.Has_Object || equal_term(pattern.Object, quad.object))
}

@(private) Sparql_Scan_State :: struct {
	pattern:   dataset.Quad_Pattern,
	sink:      dataset.Scan_Sink,
	sink_data: rawptr,
}

@(private) sparql_scan_sink :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	state := cast(^Sparql_Scan_State)data
	if !matches_sparql_pattern(state.pattern, quad) do return true
	return state.sink(quad, state.sink_data)
}

@(private) sparql_scan :: proc(data: rawptr, pattern: dataset.Quad_Pattern, sink: dataset.Scan_Sink, sink_data: rawptr) -> dataset.Error_Code {
	snapshot := cast(^Snapshot)data
	if snapshot == nil || !snapshot.valid do return .Invalid_View
	state := Sparql_Scan_State{pattern = pattern, sink = sink, sink_data = sink_data}
	if error := scan_asserted(snapshot, sparql_scan_sink, &state); error != .None do return .Invalid_View
	return .None
}

// sparql_view adapts one immutable asserted Snapshot. The caller retains the
// Snapshot for the whole SPARQL scan/evaluation and must destroy it afterwards.
sparql_view :: proc(snapshot: ^Snapshot) -> dataset.View {
	if snapshot == nil || !snapshot.valid do return {}
	return dataset.custom_view(sparql_scan, snapshot)
}
