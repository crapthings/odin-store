// Narrow Snapshot readers for the private P7.6 candidate-review surface.
// They expose existing operational authority only: no source text, no label
// normalization, no inferred review status, and no mutation.
package native

import rdf "odin-rdf:rdf"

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

Operational_Read_Statistics :: struct { Candidates, Emitted: u64, Stopped, Used_Q9: bool }

@(private) valid_named_graph_term :: proc(value: rdf.Term) -> bool {
	return (value.kind == .IRI || value.kind == .Blank_Node) && rdf.validate_term_structure(value) == .None
}

@(private) valid_subject_term :: proc(value: rdf.Term) -> bool {
	return (value.kind == .IRI || value.kind == .Blank_Node) && rdf.validate_term_structure(value) == .None
}

@(private) triple_from_entry :: proc(state: ^Semantic_State, value: Triple_Entry) -> (rdf.Triple, Error) {
	subject, subject_found := term_at(state, value.subject)
	predicate, predicate_found := term_at(state, value.predicate)
	object, object_found := term_at(state, value.object)
	triple := rdf.Triple{subject = subject, predicate = predicate, object = object}
	if !subject_found || !predicate_found || !object_found || rdf.validate_triple_structure(triple) != .None do return {}, .Corruption
	return triple, .None
}

// validate_reader_link repeats the foreign-key checks relevant to a read. The
// loader verifies the full closure before a Snapshot exists; this check keeps
// a corrupted in-memory edge from being reported as reviewable provenance.
@(private) validate_reader_link :: proc(view: ^Snapshot, link: Operational_Evidence_Link_Entry) -> Error {
	if view == nil || link.id == 0 || link.membership == 0 || link.evidence == 0 do return .Corruption
	membership, membership_found := membership_at(&view.state, link.membership)
	document, document_found := operational_document_for(&view.operational_state, link.document)
	locator, locator_found := operational_locator_for(&view.operational_state, link.locator)
	chunk, chunk_found := operational_chunk_at(&view.operational_state, link.chunk)
	attempt, attempt_found := operational_attempt_for(&view.operational_state, link.attempt)
	invalid := !membership_found || !document_found || !locator_found || !chunk_found || !attempt_found ||
		locator.document != document.id || chunk.document != document.id || attempt.chunk != chunk.id ||
		link.evidence > u64(len(view.state.evidence)) || view.state.evidence[int(link.evidence - 1)].membership != membership.id
	if invalid do return .Corruption
	return .None
}

@(private) review_event_from_entry :: proc(view: ^Snapshot, value: Operational_Review_Entry) -> (Review_Event, Error) {
	if view == nil || value.id == 0 || value.action > u8(Review_Action.Relate) do return {}, .Corruption
	candidate_graph, candidate_found := term_at(&view.state, value.candidate_graph)
	canonical_graph, canonical_found := term_at(&view.state, value.canonical_graph)
	if !candidate_found || !canonical_found || !valid_named_graph_term(candidate_graph) || !valid_named_graph_term(canonical_graph) do return {}, .Corruption
	return {
		Review = value.id, Action = Review_Action(value.action), Reviewed_At = value.reviewed_at,
		Candidate_Graph = candidate_graph, Canonical_Graph = canonical_graph,
	}, .None
}

@(private) q9_candidate_lower_bound :: proc(rows: []Q9_Candidate_Index_Row, graph, subject: u64) -> int {
	low, high := 0, len(rows)
	for low < high {
		middle := low + (high - low) / 2
		row := rows[middle]
		before := row.graph < graph || (row.graph == graph && row.subject < subject)
		if before { low = middle + 1 } else { high = middle }
	}
	return low
}

@(private) q9_evidence_link_lower_bound :: proc(rows: []Q9_Evidence_Link_Index_Row, membership: u64) -> int {
	low, high := 0, len(rows)
	for low < high {
		middle := low + (high - low) / 2
		if rows[middle].membership < membership { low = middle + 1 } else { high = middle }
	}
	return low
}

@(private) q9_review_membership_lower_bound :: proc(rows: []Q9_Review_Membership_Index_Row, membership: u64) -> int {
	low, high := 0, len(rows)
	for low < high {
		middle := low + (high - low) / 2
		if rows[middle].membership < membership { low = middle + 1 } else { high = middle }
	}
	return low
}

@(private) q9_review_evidence_lower_bound :: proc(rows: []Q9_Review_Evidence_Index_Row, evidence_link: u64) -> int {
	low, high := 0, len(rows)
	for low < high {
		middle := low + (high - low) / 2
		if rows[middle].evidence_link < evidence_link { low = middle + 1 } else { high = middle }
	}
	return low
}

@(private) candidate_subject_evidence_q9 :: proc(view: ^Snapshot, graph, subject: u64, sink: Candidate_Evidence_Sink, user_data: rawptr) -> (Operational_Read_Statistics, Error) {
	if view == nil || !view.operational_query_indexes.has_q9 do return {}, .Corruption
	statistics := Operational_Read_Statistics{Used_Q9 = true}
	indexes := &view.operational_query_indexes
	for position := q9_candidate_lower_bound(indexes.q9_candidates[:], graph, subject); position < len(indexes.q9_candidates); position += 1 {
		candidate := indexes.q9_candidates[position]
		if candidate.graph != graph || candidate.subject != subject do break
		statistics.Candidates += 1
		membership, membership_found := membership_at(&view.state, candidate.membership)
		triple_entry: Triple_Entry
		triple_found := false
		if membership_found do triple_entry, triple_found = triple_at(&view.state, membership.triple)
		if !membership_found || !triple_found || membership.until != 0 || membership.graph != graph || triple_entry.subject != subject do return {}, .Corruption
		triple, triple_error := triple_from_entry(&view.state, triple_entry)
		if triple_error != .None do return {}, triple_error
		emitted_link := false
		for link_position := q9_evidence_link_lower_bound(indexes.q9_evidence_links[:], membership.id); link_position < len(indexes.q9_evidence_links); link_position += 1 {
			link_reference := indexes.q9_evidence_links[link_position]
			if link_reference.membership != membership.id do break
			link, link_found := operational_link_for(&view.operational_state, link_reference.evidence_link)
			if !link_found || link.membership != membership.id do return {}, .Corruption
			if link_error := validate_reader_link(view, link^); link_error != .None do return {}, link_error
			statistics.Emitted += 1
			if !sink({Membership = membership.id, Evidence_Link = link.id, Document = link.document, Locator = link.locator, Chunk = link.chunk, Attempt = link.attempt, Triple = triple}, user_data) {
				statistics.Stopped = true
				return statistics, .None
			}
			emitted_link = true
		}
		if !emitted_link {
			statistics.Emitted += 1
			if !sink({Membership = membership.id, Triple = triple}, user_data) {
				statistics.Stopped = true
				return statistics, .None
			}
		}
	}
	return statistics, .None
}

// candidate_subject_evidence returns every active exact-subject fact in one
// candidate graph together with every structured evidence link. A fact without
// a structured link is still returned once with zero lineage IDs so callers do
// not mistake lack of provenance for absence of the RDF assertion.
candidate_subject_evidence :: proc(view: ^Snapshot, candidate_graph, subject: rdf.Term, sink: Candidate_Evidence_Sink, user_data: rawptr = nil) -> (Operational_Read_Statistics, Error) {
	if view == nil || !view.valid || !view.operational_ledger do return {}, .Invalid_Transaction
	if sink == nil do return {}, .Invalid_Sink
	if !valid_named_graph_term(candidate_graph) || !valid_subject_term(subject) do return {}, .Invalid_Pattern
	graph_id := term_id_for(&view.state, candidate_graph)
	subject_id := term_id_for(&view.state, subject)
	statistics: Operational_Read_Statistics
	if graph_id == 0 || subject_id == 0 do return statistics, .None
	if view.operational_query_indexes.has_q9 do return candidate_subject_evidence_q9(view, graph_id, subject_id, sink, user_data)
	for membership in view.state.memberships {
		if membership.until != 0 do continue
		// Candidates is deliberately the physical authority work, not merely
		// graph-matching rows. P7.7 uses it to decide whether a persisted
		// provenance index is warranted by a real browsing workload.
		statistics.Candidates += 1
		if membership.graph != graph_id do continue
		triple_entry, triple_found := triple_at(&view.state, membership.triple)
		if !triple_found do return {}, .Corruption
		if triple_entry.subject != subject_id do continue
		triple, triple_error := triple_from_entry(&view.state, triple_entry)
		if triple_error != .None do return {}, triple_error
		emitted_link := false
		for link in view.operational_state.evidence_links {
			if link.membership != membership.id do continue
			if link_error := validate_reader_link(view, link); link_error != .None do return {}, link_error
			statistics.Emitted += 1
			if !sink({Membership = membership.id, Evidence_Link = link.id, Document = link.document, Locator = link.locator, Chunk = link.chunk, Attempt = link.attempt, Triple = triple}, user_data) {
				statistics.Stopped = true
				return statistics, .None
			}
			emitted_link = true
		}
		if !emitted_link {
			statistics.Emitted += 1
			if !sink({Membership = membership.id, Triple = triple}, user_data) {
				statistics.Stopped = true
				return statistics, .None
			}
		}
	}
	return statistics, .None
}

@(private) review_history_for_membership_q9 :: proc(view: ^Snapshot, membership: ^Membership_Entry, sink: Review_Event_Sink, user_data: rawptr) -> (Operational_Read_Statistics, Error) {
	if view == nil || membership == nil || !view.operational_query_indexes.has_q9 do return {}, .Corruption
	statistics := Operational_Read_Statistics{Used_Q9 = true}
	rows := view.operational_query_indexes.q9_review_members[:]
	for position := q9_review_membership_lower_bound(rows, membership.id); position < len(rows); position += 1 {
		row := rows[position]
		if row.membership != membership.id do break
		statistics.Candidates += 1
		if row.review == 0 || row.review > u64(len(view.operational_state.reviews)) do return {}, .Corruption
		review := view.operational_state.reviews[int(row.review - 1)]
		if review.id != row.review || membership.graph != review.candidate_graph do return {}, .Corruption
		event, event_error := review_event_from_entry(view, review)
		if event_error != .None do return {}, event_error
		statistics.Emitted += 1
		if !sink(event, user_data) { statistics.Stopped = true; break }
	}
	return statistics, .None
}

@(private) review_has_membership :: proc(state: ^Operational_State, review, membership: u64) -> bool {
	for value in state.review_members do if value.review == review && value.membership == membership do return true
	return false
}

@(private) review_has_evidence_link :: proc(state: ^Operational_State, review, link: u64) -> bool {
	for value in state.review_evidence do if value.review == review && value.evidence_link == link do return true
	return false
}

// review_history_for_membership streams append-only review events in durable
// ID order. It intentionally has no "latest status" result: applications must
// retain conflicting or later review events for a human decision.
review_history_for_membership :: proc(view: ^Snapshot, membership_id: u64, sink: Review_Event_Sink, user_data: rawptr = nil) -> (Operational_Read_Statistics, Error) {
	if view == nil || !view.valid || !view.operational_ledger do return {}, .Invalid_Transaction
	if sink == nil do return {}, .Invalid_Sink
	membership, membership_found := membership_at(&view.state, membership_id)
	if membership_id == 0 || !membership_found do return {}, .Invalid_Review
	if view.operational_query_indexes.has_q9 do return review_history_for_membership_q9(view, membership, sink, user_data)
	statistics: Operational_Read_Statistics
	for review in view.operational_state.reviews {
		statistics.Candidates += 1
		if !review_has_membership(&view.operational_state, review.id, membership_id) do continue
		if membership.graph != review.candidate_graph do return {}, .Corruption
		event, event_error := review_event_from_entry(view, review)
		if event_error != .None do return {}, event_error
		statistics.Emitted += 1
		if !sink(event, user_data) { statistics.Stopped = true; break }
	}
	return statistics, .None
}

@(private) review_history_for_evidence_link_q9 :: proc(view: ^Snapshot, link: ^Operational_Evidence_Link_Entry, sink: Review_Event_Sink, user_data: rawptr) -> (Operational_Read_Statistics, Error) {
	if view == nil || link == nil || !view.operational_query_indexes.has_q9 do return {}, .Corruption
	statistics := Operational_Read_Statistics{Used_Q9 = true}
	rows := view.operational_query_indexes.q9_review_evidence[:]
	for position := q9_review_evidence_lower_bound(rows, link.id); position < len(rows); position += 1 {
		row := rows[position]
		if row.evidence_link != link.id do break
		statistics.Candidates += 1
		if row.review == 0 || row.review > u64(len(view.operational_state.reviews)) do return {}, .Corruption
		review := view.operational_state.reviews[int(row.review - 1)]
		if review.id != row.review || link.membership == 0 do return {}, .Corruption
		membership, membership_found := membership_at(&view.state, link.membership)
		if !membership_found || membership.graph != review.candidate_graph do return {}, .Corruption
		event, event_error := review_event_from_entry(view, review)
		if event_error != .None do return {}, event_error
		statistics.Emitted += 1
		if !sink(event, user_data) { statistics.Stopped = true; break }
	}
	return statistics, .None
}

// review_history_for_evidence_link is the evidence-level companion to
// review_history_for_membership. It independently confirms the selected link
// and Membership relation recorded by every matching review.
review_history_for_evidence_link :: proc(view: ^Snapshot, evidence_link: u64, sink: Review_Event_Sink, user_data: rawptr = nil) -> (Operational_Read_Statistics, Error) {
	if view == nil || !view.valid || !view.operational_ledger do return {}, .Invalid_Transaction
	if sink == nil do return {}, .Invalid_Sink
	link, link_found := operational_link_for(&view.operational_state, evidence_link)
	if evidence_link == 0 || !link_found do return {}, .Invalid_Evidence_Link
	if link_error := validate_reader_link(view, link^); link_error != .None do return {}, link_error
	if view.operational_query_indexes.has_q9 do return review_history_for_evidence_link_q9(view, link, sink, user_data)
	statistics: Operational_Read_Statistics
	for review in view.operational_state.reviews {
		statistics.Candidates += 1
		if !review_has_evidence_link(&view.operational_state, review.id, evidence_link) do continue
		if !review_has_membership(&view.operational_state, review.id, link.membership) do return {}, .Corruption
		event, event_error := review_event_from_entry(view, review)
		if event_error != .None do return {}, event_error
		statistics.Emitted += 1
		if !sink(event, user_data) { statistics.Stopped = true; break }
	}
	return statistics, .None
}
