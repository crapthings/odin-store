// odin-stored is the local service boundary for an embedded Odin Store. It
// binds a Unix-domain socket, never a TCP port. v1 proves the ownership and
// Snapshot lifecycle boundary with one deliberately narrow status operation.
package main

import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:sys/darwin"
import "core:sys/posix"
import "core:strings"
import rdf "odin-rdf:rdf"
import store "../../store"

PROTOCOL_VERSION :: "odin-store-daemon/v1"
MAX_FRAME_BYTES  :: 64 * 1024
MAX_SCAN_FACTS   :: u64(1_000)

Request :: struct {
	Protocol_Version: string `json:"protocol_version"`, Operation: string `json:"operation"`, Graph: string `json:"graph"`,
	Subjects: [dynamic]string `json:"subjects"`, Max_Facts: u64 `json:"max_facts"`,
}
Response :: struct {
	Protocol_Version: string `json:"protocol_version"`, Ok: bool `json:"ok"`, Error: string `json:"error"`, Generation: u64 `json:"generation"`,
	Format_Major: u16 `json:"format_major"`, Format_Minor: u16 `json:"format_minor"`, Operational_Ledger: bool `json:"operational_ledger"`,
	Dataset_Digest: string `json:"dataset_digest"`, Ledger_Digest: string `json:"ledger_digest"`, Operational_Digest: string `json:"operational_digest"`,
}
Json_Term :: struct { Kind: string `json:"kind"`, Value: string `json:"value"`, Language: string `json:"language"`, Datatype: string `json:"datatype"` }
Json_Triple :: struct { Subject: Json_Term `json:"subject"`, Predicate: Json_Term `json:"predicate"`, Object: Json_Term `json:"object"` }
Scan_Response :: struct {
	Protocol_Version: string `json:"protocol_version"`, Ok: bool `json:"ok"`, Error: string `json:"error"`, Generation: u64 `json:"generation"`,
	Dataset_Digest: string `json:"dataset_digest"`, Ledger_Digest: string `json:"ledger_digest"`, Operational_Digest: string `json:"operational_digest"`,
	Graph: string `json:"graph"`, Facts: [dynamic]Json_Triple `json:"facts"`,
}
Prepared_Scan :: struct { Graph: rdf.Term, Subjects: [dynamic]rdf.Term, Max_Facts: u64 }
Collector :: struct { Facts: ^[dynamic]Json_Triple, Limit: u64, Overflow: bool }

usage :: proc() { fmt.eprintln("usage: odin-stored STORE_PATH SOCKET_PATH") }
fatal :: proc(message: string) { fmt.eprintln("odin-stored:", message); os.exit(1) }

hex_digest :: proc(value: [32]byte) -> string {
	result: [64]byte
	hex := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = hex[byte_value >> 4]
		result[index * 2 + 1] = hex[byte_value & 0x0f]
	}
	owned, allocation_error := strings.clone(string(result[:]))
	if allocation_error != nil do return ""
	return owned
}
read_exact :: proc(fd: posix.FD, output: []byte) -> bool {
	offset := 0
	for offset < len(output) {
		read := posix.read(fd, raw_data(output[offset:]), uint(int(len(output)) - offset))
		if read <= 0 do return false
		offset += int(read)
	}
	return true
}
write_exact :: proc(fd: posix.FD, input: []byte) -> bool {
	offset := 0
	for offset < len(input) {
		written := posix.write(fd, raw_data(input[offset:]), uint(int(len(input)) - offset))
		if written <= 0 do return false
		offset += int(written)
	}
	return true
}
decode_length :: proc(header: [4]byte) -> int { return int(header[0]) << 24 | int(header[1]) << 16 | int(header[2]) << 8 | int(header[3]) }
encode_length :: proc(length: int) -> [4]byte { return {byte(length >> 24), byte(length >> 16), byte(length >> 8), byte(length)} }

destroy_request :: proc(request: ^Request) {
	if request == nil do return
	delete(request.Protocol_Version); delete(request.Operation); delete(request.Graph)
	for &subject in request.Subjects do delete(subject)
	delete(request.Subjects); request^ = {}
}
destroy_prepared_scan :: proc(scan: ^Prepared_Scan) { if scan == nil do return; delete(scan.Subjects); scan^ = {} }
contains_term :: proc(values: []rdf.Term, value: rdf.Term) -> bool { for item in values do if rdf.term_value(item) == rdf.term_value(value) do return true; return false }
prepare_scan :: proc(request: ^Request) -> (Prepared_Scan, bool) {
	if request == nil || len(request.Graph) == 0 || request.Max_Facts == 0 || request.Max_Facts > MAX_SCAN_FACTS do return {}, false
	graph := rdf.iri(request.Graph)
	if rdf.validate_term_structure(graph) != .None do return {}, false
	result := Prepared_Scan{Graph = graph, Subjects = make([dynamic]rdf.Term), Max_Facts = request.Max_Facts}
	for subject_text in request.Subjects {
		subject := rdf.iri(subject_text)
		if rdf.validate_term_structure(subject) != .None || contains_term(result.Subjects[:], subject) { destroy_prepared_scan(&result); return {}, false }
		if _, append_error := append(&result.Subjects, subject); append_error != nil { destroy_prepared_scan(&result); return {}, false }
	}
	return result, true
}
term_kind_name :: proc(term: rdf.Term) -> string { switch rdf.term_kind(term) { case .IRI: return "iri"; case .Blank_Node: return "blank_node"; case .Literal: return "literal" }; return "invalid" }
json_term :: proc(term: rdf.Term) -> Json_Term { return {Kind = term_kind_name(term), Value = rdf.term_value(term), Language = rdf.term_language(term), Datatype = rdf.term_datatype(term)} }
collect :: proc(quad: rdf.Quad, data: rawptr) -> bool {
	collector := cast(^Collector)data
	if u64(len(collector.Facts^)) >= collector.Limit { collector.Overflow = true; return false }
	triple := rdf.triple(quad)
	_, append_error := append(collector.Facts, Json_Triple{Subject = json_term(triple.subject), Predicate = json_term(triple.predicate), Object = json_term(triple.object)})
	return append_error == nil
}

send :: proc(fd: posix.FD, response: any) {
	body, marshal_error := json.marshal(response)
	if marshal_error != nil do return
	defer delete(body)
	header := encode_length(len(body))
	_ = write_exact(fd, header[:]); _ = write_exact(fd, body[:])
}
error_response :: proc(fd: posix.FD, message: string) { send(fd, Response{Protocol_Version = PROTOCOL_VERSION, Ok = false, Error = message}) }

handle :: proc(fd: posix.FD, instance: ^store.Store) {
	defer _ = posix.close(fd)
	header: [4]byte
	if !read_exact(fd, header[:]) do return
	length := decode_length(header)
	if length <= 0 || length > MAX_FRAME_BYTES { error_response(fd, "invalid frame length"); return }
	body := make([]byte, length)
	defer delete(body)
	if !read_exact(fd, body) { error_response(fd, "truncated request"); return }
	request: Request
	if json.unmarshal(body, &request, .JSON) != nil { error_response(fd, "invalid JSON request"); return }
	defer destroy_request(&request)
	if request.Protocol_Version != PROTOCOL_VERSION { error_response(fd, "unsupported protocol version"); return }
	snapshot, snapshot_error := store.Open_Snapshot(instance)
	if snapshot_error != .None { error_response(fd, "cannot open Snapshot"); return }
	defer store.Close_Snapshot(&snapshot)
	status, status_error := store.Snapshot_Status(&snapshot)
	if status_error != .None { error_response(fd, "cannot read Snapshot status"); return }
	dataset, ledger, operational := hex_digest(status.Dataset_Digest), hex_digest(status.Ledger_Digest), hex_digest(status.Operational_Digest)
	defer delete(dataset); defer delete(ledger); defer delete(operational)
	if len(dataset) != 64 || len(ledger) != 64 || len(operational) != 64 { error_response(fd, "out of memory"); return }
	if request.Operation == "status" {
		send(fd, Response{Protocol_Version = PROTOCOL_VERSION, Ok = true, Format_Major = status.Format_Major, Format_Minor = status.Format_Minor, Operational_Ledger = status.Operational_Ledger, Generation = status.Generation, Dataset_Digest = dataset, Ledger_Digest = ledger, Operational_Digest = operational})
		return
	}
	if request.Operation != "snapshot_scan" { error_response(fd, "unsupported operation"); return }
	prepared, prepared_ok := prepare_scan(&request)
	if !prepared_ok { error_response(fd, "invalid snapshot_scan request"); return }
	defer destroy_prepared_scan(&prepared)
	result := Scan_Response{Protocol_Version = PROTOCOL_VERSION, Ok = true, Generation = status.Generation, Dataset_Digest = dataset, Ledger_Digest = ledger, Operational_Digest = operational, Graph = rdf.term_value(prepared.Graph), Facts = make([dynamic]Json_Triple)}
	defer delete(result.Facts)
	collector := Collector{Facts = &result.Facts, Limit = prepared.Max_Facts}
	if len(prepared.Subjects) == 0 {
		_, scan_error := store.Scan(&snapshot, {Graph_Mode = .Named, Graph = prepared.Graph}, collect, &collector)
		if scan_error != .None { error_response(fd, "Snapshot scan failed"); return }
	} else {
		for subject in prepared.Subjects {
			_, scan_error := store.Scan(&snapshot, {Graph_Mode = .Named, Graph = prepared.Graph, Has_Subject = true, Subject = subject}, collect, &collector)
			if scan_error != .None { error_response(fd, "Snapshot scan failed"); return }
		}
	}
	if collector.Overflow { error_response(fd, "Snapshot scan fact limit exceeded; no partial result emitted"); return }
	send(fd, result)
}

listen :: proc(socket_path: string) -> posix.FD {
	if len(socket_path) == 0 || len(socket_path) >= 103 do fatal("SOCKET_PATH must be 1–102 bytes")
	if os.exists(socket_path) do fatal("SOCKET_PATH already exists; refuse to replace an existing filesystem entry")
	listener := posix.socket(.UNIX, .STREAM)
	if listener < 0 do fatal("cannot create Unix socket")
	address: posix.sockaddr_un
	address.sun_family = .UNIX
	address.sun_len = u8(size_of(address))
	copy(address.sun_path[:], socket_path)
	if posix.bind(listener, (^posix.sockaddr)(&address), size_of(address)) != .OK { _ = posix.close(listener); fatal(fmt.tprintf("cannot bind Unix socket: errno %d", darwin.errno())) }
	if posix.listen(listener, 64) != .OK { _ = posix.close(listener); _ = os.remove(socket_path); fatal("cannot listen on Unix socket") }
	return listener
}

main :: proc() {
	if len(os.args) != 3 { usage(); return }
	instance, open_error := store.Open(os.args[1])
	if open_error != .None do fatal(fmt.tprintf("cannot open Store: %v", open_error))
	defer _ = store.Close(&instance)
	listener := listen(os.args[2])
	defer _ = posix.close(listener)
	defer _ = os.remove(os.args[2])
	fmt.printf("odin-stored listening on %s\n", os.args[2])
	for {
		client := posix.accept(listener, nil, nil)
		if client < 0 do continue
		handle(client, &instance)
	}
}
