// Package native is the local S4 storage kernel. It owns a validated immutable
// container, semantic transactions, serial writer locking, and stable local
// snapshots; query projections remain a later S5 concern.
package native

import "core:crypto"
import "core:crypto/hash"
import "core:os"
import "core:strings"
import "core:time"
import store_format "../format"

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

error_message :: proc(code: Error) -> string {
	switch code {
	case .None:                   return "no error"
	case .Invalid_Path:           return "invalid container path"
	case .Already_Exists:         return "container path already exists"
	case .Missing:                return "required container entry is missing"
	case .Not_Directory:          return "container path is not a directory"
	case .Io:                     return "filesystem operation failed"
	case .Durability:             return "filesystem does not provide required sync semantics"
	case .Corruption:             return "container bytes are corrupt or incomplete"
	case .Unsupported_Format:     return "container uses an unsupported format feature or version"
	case .Unsupported_Generation: return "generation cannot be reconstructed by the current kernel increment"
	case .Invalid_Triple:         return "invalid RDF triple"
	case .Invalid_Graph:          return "invalid RDF graph name"
	case .Invalid_Evidence:       return "invalid evidence occurrence"
	case .Invalid_Document:       return "invalid immutable document version"
	case .Invalid_Chunk:          return "invalid document chunk record"
	case .Invalid_Attempt:        return "invalid extraction attempt"
	case .Invalid_Evidence_Link:  return "invalid structured evidence link"
	case .Invalid_Review:         return "invalid explicit review decision"
	case .Unsupported_Blank_Scope:return "blank node scope was not explicitly declared"
	case .Invalid_Transaction:    return "invalid or inactive transaction"
	case .Invalid_Pattern:        return "invalid snapshot scan pattern"
	case .Invalid_Sink:           return "snapshot scan requires a sink callback"
	case .Invalid_Projection:     return "projection does not belong to this snapshot"
	case .Writer_Busy:            return "store already has an active writer"
	case .Readers_Pinned:         return "store still has active reader snapshots"
	case .Out_Of_Memory:          return "memory allocation failed"
	}
	return "unknown native-store error"
}

// Store owns its root, decoded semantic state, and the selected immutable
// manifest closure for the currently published Generation.
@(private) Closure_Pin :: struct {
	generation:      u64,
	manifest_id:     [16]byte,
	manifest_digest: [32]byte,
	references:      u32,
}

// Verified_Open_Profile partitions one successful `open` without changing its
// selected-Head or full-closure validation behavior. It is diagnostic state,
// never persisted authority and never used to choose a faster recovery path.
Verified_Open_Profile :: struct {
	Bootstrap_Millis:                f64,
	Manifest_Millis:                 f64,
	Closure_Read_Millis:             f64,
	Closure_Verify_Millis:           f64,
	Closure_Header_Manifest_Millis:  f64,
	Closure_Extent_Integrity_Millis: f64,
	Closure_Extent_Integrity_Objects: u64,
	Closure_Extent_Integrity_Payload_Bytes: u64,
	Closure_Extent_Integrity_CRC_Millis: f64,
	Closure_Extent_Integrity_SHA256_Millis: f64,
	Closure_Extent_Integrity_Framing_Millis: f64,
	Closure_Extent_Integrity_Structural_Millis: f64,
	Closure_Extent_Integrity_Descriptor_Millis: f64,
	Closure_Semantic_Digest_Millis:  f64,
	Closure_Dataset_Digest_Millis:   f64,
	Closure_Dataset_Term_Text_Millis: f64,
	Closure_Dataset_Active_Membership_Millis: f64,
	Closure_Dataset_Sort_Millis: f64,
	Closure_Dataset_Canonical_Fragment_Millis: f64,
	Closure_Dataset_Hash_Update_Millis: f64,
	Closure_Dataset_Hash_Final_Millis: f64,
	Closure_Ledger_Digest_Millis:    f64,
	Closure_Ledger_Term_Text_Millis: f64,
	Closure_Ledger_Evidence_Key_Millis: f64,
	Closure_Ledger_Entry_Preparation_Millis: f64,
	Closure_Ledger_Sort_Millis: f64,
	Closure_Ledger_Canonical_Fragment_Millis: f64,
	Closure_Ledger_Hash_Update_Millis: f64,
	Closure_Ledger_Hash_Update_Calls: u64,
	Closure_Ledger_Hash_Update_Bytes: u64,
	Closure_Ledger_Hash_Final_Millis: f64,
	Closure_Semantic_Replay_Millis:  f64,
	Closure_Projection_Validation_Millis: f64,
	Closure_Operational_Replay_Millis: f64,
	Closure_Operational_Digest_Millis: f64,
	Closure_Operational_Index_Validation_Millis: f64,
	Semantic_Decode_Millis:          f64,
	Operational_Decode_Millis:       f64,
	Operational_Index_Decode_Millis: f64,
	Projection_Decode_Millis:        f64,
	Finalize_Millis:                 f64,
	Total_Millis:                    f64,
}

Store :: struct {
	root:             string,
	format_major, format_minor: u16,
	container_id:     [16]byte,
	manifest_id:      [16]byte,
	manifest_digest:  [32]byte,
	head_epoch:       u64,
	active_head_a:    bool,
	generation:       u64,
	dataset_digest:   [32]byte,
	ledger_digest:    [32]byte,
	operational_ledger: bool,
	operational_digest: [32]byte,
	state:            Semantic_State,
	operational_state: Operational_State,
	operational_query_indexes: Operational_Query_Indexes,
	extents:          [dynamic]store_format.Extent_Descriptor,
	projections:      Projection_Set,
	has_projections:  bool,
	operational_extents: [dynamic]store_format.Extent_Descriptor,
	operational_indexes: [dynamic]store_format.Operational_Index_Descriptor,
	verified_open_profile: Verified_Open_Profile,
	writer_active:    bool,
	reader_pins:      u32,
	pinned_closures:  [dynamic]Closure_Pin,
	valid:            bool,
}

Store_Status :: struct {
	Format_Major, Format_Minor: u16,
	Generation:     u64,
	Dataset_Digest: [32]byte,
	Ledger_Digest:  [32]byte,
	Operational_Ledger: bool,
	Operational_Digest: [32]byte,
}

// Store_Check_Report is the read-only, operator-facing inventory of the
// selected verified closure. It exposes counts and digests only: source/RDF
// values remain unavailable to inspection tooling by default.
Store_Check_Report :: struct {
	Format_Major:          u16,
	Format_Minor:          u16,
	Generation:            u64,
	Head_Epoch:            u64,
	Active_Head_A:         bool,
	Dataset_Digest:        [32]byte,
	Ledger_Digest:         [32]byte,
	Operational_Ledger:    bool,
	Operational_Digest:    [32]byte,
	Semantic_Extents:      u64,
	Projection_Extents:    u64,
	Operational_Extents:   u64,
	Operational_Indexes:   u64,
	Q6_Index_Extents:      u64,
	Q7_Index_Extents:      u64,
	Q9_Index_Extents:      u64,
	Terms:                 u64,
	Triples:               u64,
	Memberships:           u64,
	Evidence:              u64,
	Documents:             u64,
	Locators:              u64,
	Chunks:                u64,
	Attempts:              u64,
	Evidence_Links:        u64,
	Reviews:               u64,
}

// Snapshot is an owned, immutable in-memory view of one published Generation.
// It also pins that Generation on its originating Store so a later reclaimer
// can retain every immutable extent referenced by the view.
Snapshot :: struct {
	base:           ^Store,
	format_major, format_minor: u16,
	manifest_id:    [16]byte,
	manifest_digest:[32]byte,
	generation:     u64,
	dataset_digest: [32]byte,
	ledger_digest:  [32]byte,
	operational_ledger: bool,
	operational_digest: [32]byte,
	state:          Semantic_State,
	operational_state: Operational_State,
	operational_query_indexes: Operational_Query_Indexes,
	extents:        [dynamic]store_format.Extent_Descriptor,
	projections:    Projection_Set,
	has_projections: bool,
	operational_extents: [dynamic]store_format.Extent_Descriptor,
	operational_indexes: [dynamic]store_format.Operational_Index_Descriptor,
	valid:          bool,
}

status :: proc(store: ^Store) -> (Store_Status, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	return {Format_Major = store.format_major, Format_Minor = store.format_minor, Generation = store.generation, Dataset_Digest = store.dataset_digest, Ledger_Digest = store.ledger_digest, Operational_Ledger = store.operational_ledger, Operational_Digest = store.operational_digest}, .None
}

// verified_open_profile exposes timing only after the Store has passed the
// same normal open checks. Callers cannot use it to bypass or relax them.
verified_open_profile :: proc(store: ^Store) -> (Verified_Open_Profile, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	return store.verified_open_profile, .None
}

// check opens the Store through the normal independent full-closure verifier,
// then returns only metadata proven by that selected immutable Head. It never
// writes, repairs, cleans staging, or follows caller-owned source locators.
check :: proc(root: string) -> (Store_Check_Report, Error) {
	store, open_error := open(root)
	if open_error != .None do return {}, open_error
	defer close(&store)
	format_bytes, format_read_error := read_named(root, "FORMAT")
	if format_read_error != .None do return {}, format_read_error
	defer delete(format_bytes)
	format_header, format_parse_error := store_format.parse_format(format_bytes[:])
	if format_parse_error != .None do return {}, format_error(format_parse_error)
	projection_extents: u64
	if store.has_projections do projection_extents = 4
	q6_index_extents, q7_index_extents, q9_index_extents: u64
	for descriptor in store.operational_indexes {
		switch descriptor.Kind {
		case .Q6_Document: q6_index_extents += 1
		case .Q7_Attempt:  q7_index_extents += 1
		case .Q8_Label:
		case .Q9_Candidate_Provenance: q9_index_extents += 1
		}
	}
	return {
		Format_Major = format_header.major,
		Format_Minor = format_header.minor,
		Generation = store.generation,
		Head_Epoch = store.head_epoch,
		Active_Head_A = store.active_head_a,
		Dataset_Digest = store.dataset_digest,
		Ledger_Digest = store.ledger_digest,
		Operational_Ledger = store.operational_ledger,
		Operational_Digest = store.operational_digest,
		Semantic_Extents = u64(len(store.extents)),
		Projection_Extents = projection_extents,
		Operational_Extents = u64(len(store.operational_extents)),
		Operational_Indexes = u64(len(store.operational_indexes)),
		Q6_Index_Extents = q6_index_extents,
		Q7_Index_Extents = q7_index_extents,
		Q9_Index_Extents = q9_index_extents,
		Terms = u64(len(store.state.terms)),
		Triples = u64(len(store.state.triples)),
		Memberships = u64(len(store.state.memberships)),
		Evidence = u64(len(store.state.evidence)),
		Documents = u64(len(store.operational_state.documents)),
		Locators = u64(len(store.operational_state.locators)),
		Chunks = u64(len(store.operational_state.chunks)),
		Attempts = u64(len(store.operational_state.attempts)),
		Evidence_Links = u64(len(store.operational_state.evidence_links)),
		Reviews = u64(len(store.operational_state.reviews)),
	}, .None
}

snapshot_status :: proc(view: ^Snapshot) -> (Store_Status, Error) {
	if view == nil || !view.valid do return {}, .Invalid_Transaction
	return {Format_Major = view.format_major, Format_Minor = view.format_minor, Generation = view.generation, Dataset_Digest = view.dataset_digest, Ledger_Digest = view.ledger_digest, Operational_Ledger = view.operational_ledger, Operational_Digest = view.operational_digest}, .None
}

@(private) active_closure_pin_count :: proc(store: ^Store) -> u64 {
	if store == nil do return 0
	count: u64
	for pin in store.pinned_closures do if pin.references != 0 do count += 1
	return count
}

@(private) pin_closure :: proc(store: ^Store, generation: u64, manifest_id: [16]byte, manifest_digest: [32]byte) -> Error {
	if store == nil || !store.valid || generation == 0 && zero_id(manifest_id) do return .Invalid_Transaction
	if store.reader_pins == max(u32) do return .Corruption
	for pin, index in store.pinned_closures {
		if pin.generation != generation || !id_equal(pin.manifest_id, manifest_id) || !digest_equal(pin.manifest_digest, manifest_digest) do continue
		if pin.references == max(u32) do return .Corruption
		store.pinned_closures[index].references += 1
		store.reader_pins += 1
		return .None
	}
	if _, append_error := append(&store.pinned_closures, Closure_Pin{generation = generation, manifest_id = manifest_id, manifest_digest = manifest_digest, references = 1}); append_error != nil do return .Out_Of_Memory
	store.reader_pins += 1
	return .None
}

@(private) unpin_closure :: proc(store: ^Store, generation: u64, manifest_id: [16]byte, manifest_digest: [32]byte) -> bool {
	if store == nil || !store.valid || store.reader_pins == 0 do return false
	for pin, index in store.pinned_closures {
		if pin.generation != generation || !id_equal(pin.manifest_id, manifest_id) || !digest_equal(pin.manifest_digest, manifest_digest) do continue
		if pin.references == 0 do return false
		store.pinned_closures[index].references -= 1
		store.reader_pins -= 1
		if store.pinned_closures[index].references == 0 {
			last := len(store.pinned_closures) - 1
			store.pinned_closures[index] = store.pinned_closures[last]
			_ = resize(&store.pinned_closures, last)
		}
		return true
	}
	return false
}

snapshot :: proc(store: ^Store) -> (Snapshot, Error) {
	if store == nil || !store.valid do return {}, .Invalid_Transaction
	cloned_state: Semantic_State
	if state_error := clone_semantic_state(&store.state, &cloned_state); state_error != .None do return {}, state_error
	cloned_operational_state: Operational_State
	if operational_clone_error := clone_operational_state(&store.operational_state, &cloned_operational_state); operational_clone_error != .None {
		destroy_semantic_state(&cloned_state)
		return {}, operational_clone_error
	}
	cloned_operational_query_indexes: Operational_Query_Indexes
	if query_index_clone_error := clone_operational_query_indexes(&store.operational_query_indexes, &cloned_operational_query_indexes); query_index_clone_error != .None {
		destroy_semantic_state(&cloned_state)
		destroy_operational_state(&cloned_operational_state)
		return {}, query_index_clone_error
	}
	cloned_extents := make([dynamic]store_format.Extent_Descriptor)
	for descriptor in store.extents {
		if _, append_error := append(&cloned_extents, descriptor); append_error != nil {
			destroy_semantic_state(&cloned_state)
			destroy_operational_state(&cloned_operational_state)
			destroy_operational_query_indexes(&cloned_operational_query_indexes)
			delete(cloned_extents)
			return {}, .Out_Of_Memory
		}
	}
	cloned_operational_extents := make([dynamic]store_format.Extent_Descriptor)
	for descriptor in store.operational_extents {
		if _, append_error := append(&cloned_operational_extents, descriptor); append_error != nil {
			destroy_semantic_state(&cloned_state)
			destroy_operational_state(&cloned_operational_state)
			destroy_operational_query_indexes(&cloned_operational_query_indexes)
			delete(cloned_extents)
			delete(cloned_operational_extents)
			return {}, .Out_Of_Memory
		}
	}
	cloned_operational_indexes := make([dynamic]store_format.Operational_Index_Descriptor)
	for descriptor in store.operational_indexes {
		if _, append_error := append(&cloned_operational_indexes, descriptor); append_error != nil {
			destroy_semantic_state(&cloned_state)
			destroy_operational_state(&cloned_operational_state)
			destroy_operational_query_indexes(&cloned_operational_query_indexes)
			delete(cloned_extents)
			delete(cloned_operational_extents)
			delete(cloned_operational_indexes)
			return {}, .Out_Of_Memory
		}
	}
	cloned_projections: Projection_Set
	if store.has_projections {
		if projection_error := clone_projection_set(&store.projections, &cloned_projections); projection_error != .None {
			destroy_semantic_state(&cloned_state)
			destroy_operational_state(&cloned_operational_state)
		destroy_operational_query_indexes(&cloned_operational_query_indexes)
		delete(cloned_extents)
			delete(cloned_operational_extents)
			delete(cloned_operational_indexes)
			return {}, projection_error
		}
	}
	if pin_error := pin_closure(store, store.generation, store.manifest_id, store.manifest_digest); pin_error != .None {
		destroy_semantic_state(&cloned_state)
		destroy_operational_state(&cloned_operational_state)
		destroy_operational_query_indexes(&cloned_operational_query_indexes)
		delete(cloned_extents)
		delete(cloned_operational_extents)
		delete(cloned_operational_indexes)
		destroy_projection_set(&cloned_projections)
		return {}, pin_error
	}
	return {
		base = store,
		format_major = store.format_major,
		format_minor = store.format_minor,
		manifest_id = store.manifest_id,
		manifest_digest = store.manifest_digest,
		generation = store.generation,
		dataset_digest = store.dataset_digest,
		ledger_digest = store.ledger_digest,
		operational_ledger = store.operational_ledger,
		operational_digest = store.operational_digest,
		state = cloned_state,
		operational_state = cloned_operational_state,
		operational_query_indexes = cloned_operational_query_indexes,
		extents = cloned_extents,
		projections = cloned_projections,
		has_projections = store.has_projections,
		operational_extents = cloned_operational_extents,
		operational_indexes = cloned_operational_indexes,
		valid = true,
	}, .None
}

destroy_snapshot :: proc(view: ^Snapshot) {
	if view == nil || !view.valid do return
	if view.base != nil && view.base.valid do _ = unpin_closure(view.base, view.generation, view.manifest_id, view.manifest_digest)
	destroy_semantic_state(&view.state)
	destroy_operational_state(&view.operational_state)
	destroy_operational_query_indexes(&view.operational_query_indexes)
	delete(view.extents)
	delete(view.operational_extents)
	delete(view.operational_indexes)
	destroy_projection_set(&view.projections)
	view^ = {}
}

@(private) id_equal :: proc(left, right: [16]byte) -> bool {
	for index in 0..<len(left) do if left[index] != right[index] do return false
	return true
}

@(private) digest_equal :: proc(left, right: [32]byte) -> bool {
	for index in 0..<len(left) do if left[index] != right[index] do return false
	return true
}

@(private) zero_id :: proc(value: [16]byte) -> bool {
	for byte_value in value do if byte_value != 0 do return false
	return true
}

@(private) put_u16_le :: proc(data: []byte, offset: int, value: u16) {
	data[offset] = byte(value)
	data[offset + 1] = byte(value >> 8)
}

@(private) put_u32_le :: proc(data: []byte, offset: int, value: u32) {
	for index in 0..<4 do data[offset + index] = byte(value >> u32(index * 8))
}

@(private) put_u64_le :: proc(data: []byte, offset: int, value: u64) {
	for index in 0..<8 do data[offset + index] = byte(value >> u64(index * 8))
}

@(private) read_u32_le :: proc(data: []byte, offset: int) -> (u32, bool) {
	if offset < 0 || len(data) - offset < 4 do return 0, false
	return u32(data[offset]) | u32(data[offset + 1]) << 8 | u32(data[offset + 2]) << 16 | u32(data[offset + 3]) << 24, true
}

@(private) read_u64_le :: proc(data: []byte, offset: int) -> (u64, bool) {
	if offset < 0 || len(data) - offset < 8 do return 0, false
	result: u64
	for index in 0..<8 do result |= u64(data[offset + index]) << u64(index * 8)
	return result, true
}

@(private) write_id :: proc(data: []byte, offset: int, value: [16]byte) {
	for index in 0..<len(value) do data[offset + index] = value[index]
}

@(private) write_digest :: proc(data: []byte, offset: int, value: [32]byte) {
	for index in 0..<len(value) do data[offset + index] = value[index]
}

@(private) format_error :: proc(code: store_format.Error) -> Error {
	#partial switch code {
	case .None: return .None
	case .Feature, .Version: return .Unsupported_Format
	case .Out_Of_Memory: return .Out_Of_Memory
	case: return .Corruption
	}
}

@(private) os_error :: proc(code: os.Error) -> Error {
	if code == .Not_Exist do return .Missing
	if code == .Out_Of_Memory do return .Out_Of_Memory
	return .Io
}

@(private) join_path :: proc(first, second: string) -> (string, Error) {
	path, join_error := os.join_path({first, second}, context.allocator)
	if join_error != nil do return "", .Out_Of_Memory
	return path, .None
}

@(private) sync_directory :: proc(path: string) -> Error {
	directory, open_error := os.open(path)
	if open_error != nil do return .Durability
	defer os.close(directory)
	if sync_error := os.sync(directory); sync_error != nil do return .Durability
	return .None
}

@(private) write_all :: proc(file: ^os.File, data: []byte) -> Error {
	position := 0
	for position < len(data) {
		count, write_error := os.write(file, data[position:])
		if write_error != nil || count <= 0 do return .Io
		position += count
	}
	return .None
}

// write_staged writes a new immutable file in staging, syncs it, then moves it
// inside the same newly created container. The destination directory and the
// staging directory are both synced after rename so this function is usable by
// later S4 commit publication as well.
@(private) write_staged :: proc(staging_directory, stage_name, destination_directory, destination_name: string, data: []byte, kind: Publish_Kind = .None) -> Error {
	stage_path, stage_path_error := join_path(staging_directory, stage_name)
	if stage_path_error != .None do return stage_path_error
	defer delete(stage_path)
	destination_path, destination_path_error := join_path(destination_directory, destination_name)
	if destination_path_error != .None do return destination_path_error
	defer delete(destination_path)
	file, create_error := os.open(stage_path, os.O_WRONLY + os.O_CREATE + os.O_EXCL, os.Permissions_Read_All + {.Write_User})
	if create_error != nil do return os_error(create_error)
	write_error := write_all(file, data)
	terminate_at(publish_crash_point(kind, .After_Write))
	sync_error := os.sync(file)
	terminate_at(publish_crash_point(kind, .After_File_Sync))
	close_error := os.close(file)
	if write_error != .None do return write_error
	if sync_error != nil || close_error != nil do return .Durability
	if staging_sync_error := sync_directory(staging_directory); staging_sync_error != .None do return staging_sync_error
	if rename_error := os.rename(stage_path, destination_path); rename_error != nil do return os_error(rename_error)
	terminate_at(publish_crash_point(kind, .After_Rename))
	if destination_sync_error := sync_directory(destination_directory); destination_sync_error != .None do return destination_sync_error
	terminate_at(publish_crash_point(kind, .After_Directory_Sync))
	if staging_sync_error := sync_directory(staging_directory); staging_sync_error != .None do return staging_sync_error
	return .None
}

@(private) new_id :: proc() -> [16]byte {
	result: [16]byte
	crypto.rand_bytes(result[:])
	// A zero ID is invalid on disk. The entropy provider is expected to be
	// cryptographically strong; this fixed fallback makes the format invariant
	// unconditional even in the astronomically unlikely all-zero result.
	if zero_id(result) do result[0] = 1
	return result
}

@(private) make_format :: proc(container_id: [16]byte, operational_ledger: bool = false) -> [dynamic]byte {
	data := make([dynamic]byte, store_format.FORMAT_BYTES)
	copy(data[:8], "ODINSTR1")
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, 0)
	put_u32_le(data[:], 12, store_format.FORMAT_BYTES)
	required_features := store_format.REQUIRED_V1_FEATURES
	if operational_ledger do required_features |= store_format.FEATURE_OPERATIONAL_LEDGER
	put_u64_le(data[:], 16, required_features)
	write_id(data[:], 32, container_id)
	put_u32_le(data[:], 48, store_format.FORMAT_BYTES)
	put_u32_le(data[:], 52, 4 * 1024 * 1024)
	put_u32_le(data[:], 56, store_format.MAX_RECORD_PAYLOAD)
	put_u32_le(data[:], 60, 8 * 1024 * 1024)
	put_u32_le(data[:], 64, 16 * 1024 * 1024)
	put_u32_le(data[:], 4_092, store_format.crc32c(data[:4_092]))
	return data
}

@(private) make_empty_manifest :: proc(manifest_id: [16]byte, dataset_digest, ledger_digest: [32]byte) -> [dynamic]byte {
	// The only Generation-0 manifest record is MANIFEST_ROOT. Its empty
	// semantic state still advances all next-ID high waters to one.
	payload := make([dynamic]byte, 8 + 184)
	payload[0] = 0x40
	payload[1] = 1
	put_u32_le(payload[:], 4, 184)
	root := payload[8:]
	put_u64_le(root, 0, 0)
	put_u64_le(root, 80, 1)
	put_u64_le(root, 88, 1)
	put_u64_le(root, 96, 1)
	put_u64_le(root, 104, 1)
	put_u64_le(root, 112, 1)
	write_digest(root, 120, dataset_digest)
	write_digest(root, 152, ledger_digest)

	data := make([dynamic]byte, store_format.OBJECT_HEADER_BYTES + len(payload) + store_format.OBJECT_FOOTER_BYTES)
	copy(data[:8], "ODINMAN1")
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, u16(store_format.Object_Kind.Manifest))
	put_u16_le(data[:], 12, 1)
	write_id(data[:], 16, manifest_id)
	put_u32_le(data[:], 56, 1)
	put_u32_le(data[:], 60, store_format.OBJECT_HEADER_BYTES)
	put_u64_le(data[:], 64, u64(len(payload)))
	put_u64_le(data[:], 72, u64(len(payload)))
	copy(data[store_format.OBJECT_HEADER_BYTES:store_format.OBJECT_HEADER_BYTES + len(payload)], payload[:])
	payload_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, payload[:], payload_digest[:])
	write_digest(data[:], 80, payload_digest)
	put_u32_le(data[:], 124, store_format.crc32c(data[:124]))
	footer := data[store_format.OBJECT_HEADER_BYTES + len(payload):]
	copy(footer[:8], "ODINEND1")
	put_u64_le(footer, 8, u64(len(payload)))
	write_digest(footer, 16, payload_digest)
	put_u32_le(footer, 48, 1)
	put_u32_le(footer, 52, store_format.crc32c(footer[:52]))
	delete(payload)
	return data
}

@(private) make_head :: proc(container_id, manifest_id: [16]byte, epoch, generation: u64, manifest_digest, dataset_digest, ledger_digest: [32]byte, operational_digest: [32]byte = {}) -> [dynamic]byte {
	data := make([dynamic]byte, store_format.HEAD_BYTES)
	copy(data[:8], "ODINHEAD")
	put_u16_le(data[:], 8, 1)
	put_u16_le(data[:], 10, store_format.HEAD_BYTES)
	put_u64_le(data[:], 12, epoch)
	put_u64_le(data[:], 20, generation)
	write_id(data[:], 28, container_id)
	write_id(data[:], 44, manifest_id)
	write_digest(data[:], 60, manifest_digest)
	write_digest(data[:], 92, dataset_digest)
	write_digest(data[:], 124, ledger_digest)
	write_digest(data[:], 156, operational_digest)
	put_u32_le(data[:], 4_092, store_format.crc32c(data[:4_092]))
	return data
}

@(private) manifest_filename :: proc(id: [16]byte) -> [36]byte {
	result: [36]byte
	hex: [32]byte
	store_format.hex_16(id, &hex)
	copy(result[:32], hex[:])
	copy(result[32:], ".odm")
	return result
}

@(private) extent_filename :: proc(id: [16]byte) -> [36]byte {
	result: [36]byte
	hex: [32]byte
	store_format.hex_16(id, &hex)
	copy(result[:32], hex[:])
	copy(result[32:], ".ode")
	return result
}

@(private) read_named :: proc(root, name: string) -> (data: []byte, error: Error) {
	path, path_error := join_path(root, name)
	if path_error != .None do return nil, path_error
	defer delete(path)
	bytes, read_error := os.read_entire_file(path, context.allocator)
	if read_error != nil do return nil, os_error(read_error)
	return bytes, .None
}

@(private) destroy_extent_inputs :: proc(inputs: ^[dynamic]store_format.Extent_Input) {
	if inputs == nil do return
	for input in inputs^ do delete(input.bytes)
	delete(inputs^)
}

@(private) read_extent_descriptors :: proc(root: string, descriptors: []store_format.Extent_Descriptor) -> (inputs: [dynamic]store_format.Extent_Input, error: Error) {
	inputs = make([dynamic]store_format.Extent_Input)
	for descriptor in descriptors {
		filename := extent_filename(descriptor.ID)
		relative, relative_error := join_path("extents", string(filename[:]))
		if relative_error != .None { destroy_extent_inputs(&inputs); return nil, relative_error }
		data, read_error := read_named(root, relative)
		delete(relative)
		if read_error != .None { destroy_extent_inputs(&inputs); return nil, read_error }
		if _, append_error := append(&inputs, store_format.Extent_Input{bytes = data}); append_error != nil {
			delete(data)
			destroy_extent_inputs(&inputs)
			return nil, .Out_Of_Memory
		}
	}
	return inputs, .None
}

@(private) read_projection_descriptors :: proc(root: string, descriptors: []store_format.Projection_Descriptor) -> (inputs: [dynamic]store_format.Extent_Input, error: Error) {
	inputs = make([dynamic]store_format.Extent_Input)
	for descriptor in descriptors {
		filename := extent_filename(descriptor.Extent.ID)
		relative, relative_error := join_path("extents", string(filename[:]))
		if relative_error != .None { destroy_extent_inputs(&inputs); return nil, relative_error }
		data, read_error := read_named(root, relative)
		delete(relative)
		if read_error != .None { destroy_extent_inputs(&inputs); return nil, read_error }
		if _, append_error := append(&inputs, store_format.Extent_Input{bytes = data}); append_error != nil {
			delete(data)
			destroy_extent_inputs(&inputs)
			return nil, .Out_Of_Memory
		}
	}
	return inputs, .None
}

@(private) read_operational_index_descriptors :: proc(root: string, descriptors: []store_format.Operational_Index_Descriptor) -> (inputs: [dynamic]store_format.Extent_Input, error: Error) {
	inputs = make([dynamic]store_format.Extent_Input)
	for descriptor in descriptors {
		filename := extent_filename(descriptor.Extent.ID)
		relative, relative_error := join_path("extents", string(filename[:]))
		if relative_error != .None { destroy_extent_inputs(&inputs); return nil, relative_error }
		data, read_error := read_named(root, relative)
		delete(relative)
		if read_error != .None { destroy_extent_inputs(&inputs); return nil, read_error }
		if _, append_error := append(&inputs, store_format.Extent_Input{bytes = data}); append_error != nil {
			delete(data)
			destroy_extent_inputs(&inputs)
			return nil, .Out_Of_Memory
		}
	}
	return inputs, .None
}

@(private) checked_root :: proc(root: string) -> Error {
	if len(root) == 0 do return .Invalid_Path
	info, stat_error := os.stat(root, context.allocator)
	if stat_error != nil do return os_error(stat_error)
	defer os.file_info_delete(info, context.allocator)
	if info.type != .Directory do return .Not_Directory
	return .None
}

@(private) make_child_directory :: proc(root, name: string) -> Error {
	path, path_error := join_path(root, name)
	if path_error != .None do return path_error
	defer delete(path)
	if make_error := os.make_directory(path); make_error != nil do return os_error(make_error)
	return .None
}

@(private) checked_child_type :: proc(root, name: string, expected: os.File_Type) -> Error {
	path, path_error := join_path(root, name)
	if path_error != .None do return path_error
	defer delete(path)
	info, stat_error := os.stat(path, context.allocator)
	if stat_error != nil do return os_error(stat_error)
	defer os.file_info_delete(info, context.allocator)
	return info.type == expected ? .None : .Corruption
}

// create writes the complete Generation-0 immutable closure before publishing
// HEAD.A. An interrupted creation has no valid Head and is therefore rejected
// by open; unrelated staging entries never participate in recovery.
create :: proc(root: string) -> (Store, Error) {
	if len(root) == 0 do return {}, .Invalid_Path
	if os.exists(root) do return {}, .Already_Exists
	if make_error := os.make_directory(root); make_error != nil do return {}, os_error(make_error)
	parent, _ := os.split_path(root)
	if len(parent) == 0 do parent = "."
	if parent_sync_error := sync_directory(parent); parent_sync_error != .None do return {}, parent_sync_error
	directories := [4]string{"manifests", "extents", "staging", "lost+found"}
	for name in directories {
		if directory_error := make_child_directory(root, name); directory_error != .None do return {}, directory_error
	}
	if root_sync_error := sync_directory(root); root_sync_error != .None do return {}, root_sync_error

	staging, staging_error := join_path(root, "staging")
	if staging_error != .None do return {}, staging_error
	defer delete(staging)
	manifests, manifests_error := join_path(root, "manifests")
	if manifests_error != .None do return {}, manifests_error
	defer delete(manifests)
	dataset_digest, ledger_digest, digest_error := store_format.empty_semantic_digests()
	if digest_error != .None do return {}, format_error(digest_error)
	container_id, manifest_id := new_id(), new_id()
	format_bytes := make_format(container_id)
	defer delete(format_bytes)
	if write_error := write_staged(staging, "bootstrap-format", root, "FORMAT", format_bytes[:]); write_error != .None do return {}, write_error
	manifest_bytes := make_empty_manifest(manifest_id, dataset_digest, ledger_digest)
	defer delete(manifest_bytes)
	manifest_name := manifest_filename(manifest_id)
	if write_error := write_staged(staging, "bootstrap-manifest", manifests, string(manifest_name[:]), manifest_bytes[:]); write_error != .None do return {}, write_error
	lock_bytes := make([dynamic]byte)
	defer delete(lock_bytes)
	if write_error := write_staged(staging, "bootstrap-lock", root, "writer.lock", lock_bytes[:]); write_error != .None do return {}, write_error
	invalid_head := make([dynamic]byte, store_format.HEAD_BYTES)
	defer delete(invalid_head)
	if write_error := write_staged(staging, "bootstrap-head-b", root, "HEAD.B", invalid_head[:]); write_error != .None do return {}, write_error
	manifest_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, manifest_bytes[:], manifest_digest[:])
	head_bytes := make_head(container_id, manifest_id, 1, 0, manifest_digest, dataset_digest, ledger_digest)
	defer delete(head_bytes)
	if write_error := write_staged(staging, "bootstrap-head-a", root, "HEAD.A", head_bytes[:]); write_error != .None do return {}, write_error
	return open(root)
}

// create_operational creates the explicit S6 format variant. It is separate
// from create so existing users keep receiving a semantic-only S5 container;
// a caller must opt into the required operational feature before any workflow
// admission APIs are introduced.
create_operational :: proc(root: string) -> (Store, Error) {
	if len(root) == 0 do return {}, .Invalid_Path
	if os.exists(root) do return {}, .Already_Exists
	if make_error := os.make_directory(root); make_error != nil do return {}, os_error(make_error)
	parent, _ := os.split_path(root)
	if len(parent) == 0 do parent = "."
	if parent_sync_error := sync_directory(parent); parent_sync_error != .None do return {}, parent_sync_error
	directories := [4]string{"manifests", "extents", "staging", "lost+found"}
	for name in directories {
		if directory_error := make_child_directory(root, name); directory_error != .None do return {}, directory_error
	}
	if root_sync_error := sync_directory(root); root_sync_error != .None do return {}, root_sync_error
	staging, staging_error := join_path(root, "staging")
	if staging_error != .None do return {}, staging_error
	defer delete(staging)
	manifests, manifests_error := join_path(root, "manifests")
	if manifests_error != .None do return {}, manifests_error
	defer delete(manifests)
	extents, extents_error := join_path(root, "extents")
	if extents_error != .None do return {}, extents_error
	defer delete(extents)
	dataset_digest, ledger_digest, digest_error := store_format.empty_semantic_digests()
	if digest_error != .None do return {}, format_error(digest_error)
	bootstrap, bootstrap_error := make_operational_bootstrap()
	if bootstrap_error != .None do return {}, bootstrap_error
	defer destroy_operational_bootstrap(&bootstrap)
	container_id, manifest_id := new_id(), new_id()
	format_bytes := make_format(container_id, true)
	defer delete(format_bytes)
	if write_error := write_staged(staging, "bootstrap-format", root, "FORMAT", format_bytes[:]); write_error != .None do return {}, write_error
	ledger_name := extent_filename(bootstrap.ledger.ID)
	if write_error := write_staged(staging, "bootstrap-operational-checkpoint", extents, string(ledger_name[:]), bootstrap.ledger_bytes[:], .Extent); write_error != .None do return {}, write_error
	q6_name := extent_filename(bootstrap.q6_index.Extent.ID)
	if write_error := write_staged(staging, "bootstrap-operational-q6", extents, string(q6_name[:]), bootstrap.q6_index_bytes[:], .Extent); write_error != .None do return {}, write_error
	q7_name := extent_filename(bootstrap.q7_index.Extent.ID)
	if write_error := write_staged(staging, "bootstrap-operational-q7", extents, string(q7_name[:]), bootstrap.q7_index_bytes[:], .Extent); write_error != .None do return {}, write_error
	q9_name := extent_filename(bootstrap.q9_index.Extent.ID)
	if write_error := write_staged(staging, "bootstrap-operational-q9", extents, string(q9_name[:]), bootstrap.q9_index_bytes[:], .Extent); write_error != .None do return {}, write_error
	manifest_bytes, manifest_error := make_empty_operational_manifest(manifest_id, dataset_digest, ledger_digest, &bootstrap)
	if manifest_error != .None do return {}, manifest_error
	defer delete(manifest_bytes)
	manifest_name := manifest_filename(manifest_id)
	if write_error := write_staged(staging, "bootstrap-manifest", manifests, string(manifest_name[:]), manifest_bytes[:]); write_error != .None do return {}, write_error
	lock_bytes := make([dynamic]byte)
	defer delete(lock_bytes)
	if write_error := write_staged(staging, "bootstrap-lock", root, "writer.lock", lock_bytes[:]); write_error != .None do return {}, write_error
	invalid_head := make([dynamic]byte, store_format.HEAD_BYTES)
	defer delete(invalid_head)
	if write_error := write_staged(staging, "bootstrap-head-b", root, "HEAD.B", invalid_head[:]); write_error != .None do return {}, write_error
	manifest_digest: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, manifest_bytes[:], manifest_digest[:])
	head_bytes := make_head(container_id, manifest_id, 1, 0, manifest_digest, dataset_digest, ledger_digest, bootstrap.operational_digest)
	defer delete(head_bytes)
	if write_error := write_staged(staging, "bootstrap-head-a", root, "HEAD.A", head_bytes[:]); write_error != .None do return {}, write_error
	return open(root)
}

// open validates layout, Heads, the selected manifest closure, and decoded
// semantic state before returning a Store for any supported Generation.
open :: proc(root: string) -> (Store, Error) {
	open_started := time.tick_now()
	stage_started := open_started
	profile: Verified_Open_Profile
	if root_error := checked_root(root); root_error != .None do return {}, root_error
	required_directories := [4]string{"manifests", "extents", "staging", "lost+found"}
	for name in required_directories {
		if layout_error := checked_child_type(root, name, .Directory); layout_error != .None do return {}, layout_error
	}
	if lock_error := checked_child_type(root, "writer.lock", .Regular); lock_error != .None do return {}, lock_error
	format_bytes, format_read_error := read_named(root, "FORMAT")
	if format_read_error != .None do return {}, format_read_error
	defer delete(format_bytes)
	format_header, parsed_format_error := store_format.parse_format(format_bytes[:])
	if parsed_format_error != .None do return {}, format_error(parsed_format_error)
	head_a, head_a_read_error := read_named(root, "HEAD.A")
	if head_a_read_error != .None do return {}, head_a_read_error
	defer delete(head_a)
	head_b, head_b_read_error := read_named(root, "HEAD.B")
	if head_b_read_error != .None do return {}, head_b_read_error
	defer delete(head_b)
	head, selected_head_error := store_format.select_published_head(head_a[:], head_b[:])
	if selected_head_error != .None do return {}, format_error(selected_head_error)
	if !id_equal(head.container_id, format_header.container_id) do return {}, .Corruption
	head_a_value, head_a_parse_error := store_format.parse_head(head_a[:])
	active_head_a := head_a_parse_error == .None && head_a_value.epoch == head.epoch &&
		head_a_value.generation == head.generation && id_equal(head_a_value.manifest_id, head.manifest_id) &&
		digest_equal(head_a_value.manifest_digest, head.manifest_digest)
	profile.Bootstrap_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	manifest_name := manifest_filename(head.manifest_id)
	manifest_relative, manifest_relative_error := join_path("manifests", string(manifest_name[:]))
	if manifest_relative_error != .None do return {}, manifest_relative_error
	defer delete(manifest_relative)
	manifest_bytes, manifest_read_error := read_named(root, manifest_relative)
	if manifest_read_error != .None do return {}, manifest_read_error
	defer delete(manifest_bytes)
	manifest_index, manifest_index_error := store_format.parse_manifest_index(manifest_bytes[:])
	if manifest_index_error != .None do return {}, format_error(manifest_index_error)
	defer store_format.destroy_manifest_index(&manifest_index)
	if manifest_index.Info.Generation != head.generation do return {}, .Corruption
	if format_header.operational_ledger != manifest_index.Has_Operational do return {}, .Corruption
	if !format_header.operational_ledger && !digest_equal(head.operational_digest, [32]byte{}) do return {}, .Corruption
	profile.Manifest_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	extents, extents_error := read_extent_descriptors(root, manifest_index.Extents[:])
	if extents_error != .None do return {}, extents_error
	defer destroy_extent_inputs(&extents)
	projection_inputs, projection_inputs_error := read_projection_descriptors(root, manifest_index.Projections[:])
	if projection_inputs_error != .None do return {}, projection_inputs_error
	defer destroy_extent_inputs(&projection_inputs)
	operational_inputs: [dynamic]store_format.Extent_Input
	defer destroy_extent_inputs(&operational_inputs)
	index_inputs: [dynamic]store_format.Extent_Input
	defer destroy_extent_inputs(&index_inputs)
	if format_header.operational_ledger {
		loaded_operational_inputs, operational_inputs_error := read_extent_descriptors(root, manifest_index.Operational_Extents[:])
		if operational_inputs_error != .None do return {}, operational_inputs_error
		operational_inputs = loaded_operational_inputs
		loaded_index_inputs, index_inputs_error := read_operational_index_descriptors(root, manifest_index.Operational_Indexes[:])
		if index_inputs_error != .None do return {}, index_inputs_error
		index_inputs = loaded_index_inputs
	}
	profile.Closure_Read_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	verified_closure: store_format.Verified_Operational_Closure
	defer store_format.destroy_verified_operational_closure(&verified_closure)
	projection_staging: Projection_Row_Staging
	defer destroy_projection_row_staging(&projection_staging)
	projection_handoff := false
	if format_header.operational_ledger {
		verification_profile: store_format.Operational_Verification_Profile
		loaded_closure: store_format.Verified_Operational_Closure
		operational_error: store_format.Error
		if len(manifest_index.Projections) != 0 {
			if staging_init_error := init_projection_row_staging(&projection_staging, head.generation, head.dataset_digest); staging_init_error != .None do return {}, staging_init_error
			staging_consumer := projection_row_staging_consumer(&projection_staging)
			loaded_closure, verification_profile, operational_error = store_format.profile_verified_operational_closure_with_projection_consumer(format_bytes[:], head_a[:], head_b[:], manifest_bytes[:], extents[:], projection_inputs[:], operational_inputs[:], index_inputs[:], &staging_consumer)
			if operational_error != .None do return {}, format_error(operational_error)
			if staging_finish_error := finish_projection_row_staging(&projection_staging); staging_finish_error != .None do return {}, staging_finish_error
			projection_handoff = true
		} else {
			loaded_closure, verification_profile, operational_error = store_format.profile_verified_operational_closure(format_bytes[:], head_a[:], head_b[:], manifest_bytes[:], extents[:], projection_inputs[:], operational_inputs[:], index_inputs[:])
		}
		if operational_error != .None do return {}, format_error(operational_error)
		verified_closure = loaded_closure
		profile.Closure_Header_Manifest_Millis = verification_profile.Header_Manifest_Millis
		profile.Closure_Extent_Integrity_Millis = verification_profile.Extent_Integrity_Millis
		profile.Closure_Extent_Integrity_Objects = verification_profile.Extent_Integrity_Objects
		profile.Closure_Extent_Integrity_Payload_Bytes = verification_profile.Extent_Integrity_Payload_Bytes
		profile.Closure_Extent_Integrity_CRC_Millis = verification_profile.Extent_Integrity_CRC_Millis
		profile.Closure_Extent_Integrity_SHA256_Millis = verification_profile.Extent_Integrity_SHA256_Millis
		profile.Closure_Extent_Integrity_Framing_Millis = verification_profile.Extent_Integrity_Framing_Millis
		profile.Closure_Extent_Integrity_Structural_Millis = verification_profile.Extent_Integrity_Structural_Millis
		profile.Closure_Extent_Integrity_Descriptor_Millis = verification_profile.Extent_Integrity_Descriptor_Millis
		profile.Closure_Semantic_Digest_Millis = verification_profile.Semantic_Digest_Millis
		profile.Closure_Dataset_Digest_Millis = verification_profile.Dataset_Digest_Millis
		profile.Closure_Dataset_Term_Text_Millis = verification_profile.Dataset_Term_Text_Millis
		profile.Closure_Dataset_Active_Membership_Millis = verification_profile.Dataset_Active_Membership_Millis
		profile.Closure_Dataset_Sort_Millis = verification_profile.Dataset_Sort_Millis
		profile.Closure_Dataset_Canonical_Fragment_Millis = verification_profile.Dataset_Canonical_Fragment_Millis
		profile.Closure_Dataset_Hash_Update_Millis = verification_profile.Dataset_Hash_Update_Millis
		profile.Closure_Dataset_Hash_Final_Millis = verification_profile.Dataset_Hash_Final_Millis
		profile.Closure_Ledger_Digest_Millis = verification_profile.Ledger_Digest_Millis
		profile.Closure_Ledger_Term_Text_Millis = verification_profile.Ledger_Term_Text_Millis
		profile.Closure_Ledger_Evidence_Key_Millis = verification_profile.Ledger_Evidence_Key_Millis
		profile.Closure_Ledger_Entry_Preparation_Millis = verification_profile.Ledger_Entry_Preparation_Millis
		profile.Closure_Ledger_Sort_Millis = verification_profile.Ledger_Sort_Millis
		profile.Closure_Ledger_Canonical_Fragment_Millis = verification_profile.Ledger_Canonical_Fragment_Millis
		profile.Closure_Ledger_Hash_Update_Millis = verification_profile.Ledger_Hash_Update_Millis
		profile.Closure_Ledger_Hash_Update_Calls = verification_profile.Ledger_Hash_Update_Calls
		profile.Closure_Ledger_Hash_Update_Bytes = verification_profile.Ledger_Hash_Update_Bytes
		profile.Closure_Ledger_Hash_Final_Millis = verification_profile.Ledger_Hash_Final_Millis
		profile.Closure_Semantic_Replay_Millis = verification_profile.Semantic_Replay_Millis
		profile.Closure_Projection_Validation_Millis = verification_profile.Projection_Validation_Millis
		profile.Closure_Operational_Replay_Millis = verification_profile.Operational_Replay_Millis
		profile.Closure_Operational_Digest_Millis = verification_profile.Operational_Digest_Millis
		profile.Closure_Operational_Index_Validation_Millis = verification_profile.Operational_Index_Validation_Millis
	} else if len(manifest_index.Projections) == 0 {
		if semantic_error := store_format.verify_semantic_container(format_bytes[:], head_a[:], head_b[:], manifest_bytes[:], extents[:]); semantic_error != .None do return {}, format_error(semantic_error)
	} else {
		if projection_error := store_format.verify_projection_container(format_bytes[:], head_a[:], head_b[:], manifest_bytes[:], extents[:], projection_inputs[:]); projection_error != .None do return {}, format_error(projection_error)
	}
	profile.Closure_Verify_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	state: Semantic_State
	persisted_projections: Projection_Set
	if head.generation == 0 {
		expected_dataset, expected_ledger, expected_error := store_format.empty_semantic_digests()
		if expected_error != .None do return {}, format_error(expected_error)
		if len(extents) != 0 || !digest_equal(head.dataset_digest, expected_dataset) || !digest_equal(head.ledger_digest, expected_ledger) do return {}, .Corruption
		if state_error := init_semantic_state(&state); state_error != .None do return {}, state_error
	} else if format_header.operational_ledger {
		if state_error := load_verified_semantic_closure(&state, &verified_closure, manifest_index.Info); state_error != .None {
			return {}, state_error
		}
	} else if state_error := load_semantic_closure(&state, extents[:], manifest_index.Info); state_error != .None {
		return {}, state_error
	}
	profile.Semantic_Decode_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	operational_state: Operational_State
	operational_query_indexes: Operational_Query_Indexes
	stage_started = time.tick_now()
	if format_header.operational_ledger {
		if operational_state_error := load_verified_operational_closure(&operational_state, &verified_closure, manifest_index.Operational); operational_state_error != .None {
			destroy_semantic_state(&state)
			return {}, operational_state_error
		}
		// Both native authority planes now own their copies. Release the format
		// handoff before persisted Q6/Q7 decode and final Store assembly.
		store_format.destroy_verified_operational_closure(&verified_closure)
	} else if operational_state_error := init_operational_state(&operational_state); operational_state_error != .None {
		destroy_semantic_state(&state)
		return {}, operational_state_error
	}
	profile.Operational_Decode_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	if format_header.operational_ledger {
		if query_index_error := load_operational_query_indexes(&operational_query_indexes, &state, &operational_state, manifest_index.Operational_Indexes[:], index_inputs[:], head.generation, head.operational_digest); query_index_error != .None {
			destroy_semantic_state(&state)
			destroy_operational_state(&operational_state)
			return {}, query_index_error
		}
	} else if query_index_error := init_operational_query_indexes(&operational_query_indexes); query_index_error != .None {
		destroy_semantic_state(&state)
		destroy_operational_state(&operational_state)
		return {}, query_index_error
	}
	profile.Operational_Index_Decode_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	if len(manifest_index.Projections) != 0 {
		if projection_handoff {
			persisted_projections = projection_staging.set
			projection_staging.set = {}
		} else {
			if projection_error := load_persisted_projection_set(&persisted_projections, manifest_index.Projections[:], projection_inputs[:], head.generation, head.dataset_digest); projection_error != .None {
				destroy_semantic_state(&state)
				destroy_operational_state(&operational_state)
				destroy_operational_query_indexes(&operational_query_indexes)
				return {}, projection_error
			}
		}
	}
	profile.Projection_Decode_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	stage_started = time.tick_now()
	owned_root, clone_error := strings.clone(root)
	if clone_error != nil {
		destroy_semantic_state(&state)
		destroy_operational_state(&operational_state)
		destroy_operational_query_indexes(&operational_query_indexes)
		destroy_projection_set(&persisted_projections)
		return {}, .Out_Of_Memory
	}
	if !digest_equal(manifest_index.Info.Dataset_Digest, head.dataset_digest) || !digest_equal(manifest_index.Info.Ledger_Digest, head.ledger_digest) ||
		(format_header.operational_ledger && !digest_equal(manifest_index.Operational.Operational_Digest, head.operational_digest)) {
		destroy_semantic_state(&state)
		destroy_operational_state(&operational_state)
		destroy_operational_query_indexes(&operational_query_indexes)
		destroy_projection_set(&persisted_projections)
		delete(owned_root)
		return {}, .Corruption
	}
	owned_extents := make([dynamic]store_format.Extent_Descriptor)
	for descriptor in manifest_index.Extents {
		if _, append_error := append(&owned_extents, descriptor); append_error != nil {
			destroy_semantic_state(&state)
			destroy_operational_state(&operational_state)
			destroy_operational_query_indexes(&operational_query_indexes)
			destroy_projection_set(&persisted_projections)
			delete(owned_extents)
			delete(owned_root)
			return {}, .Out_Of_Memory
		}
	}
	owned_operational_extents := make([dynamic]store_format.Extent_Descriptor)
	for descriptor in manifest_index.Operational_Extents {
		if _, append_error := append(&owned_operational_extents, descriptor); append_error != nil {
			destroy_semantic_state(&state)
			destroy_operational_state(&operational_state)
			destroy_operational_query_indexes(&operational_query_indexes)
			destroy_projection_set(&persisted_projections)
			delete(owned_extents)
			delete(owned_operational_extents)
			delete(owned_root)
			return {}, .Out_Of_Memory
		}
	}
	owned_operational_indexes := make([dynamic]store_format.Operational_Index_Descriptor)
	for descriptor in manifest_index.Operational_Indexes {
		if _, append_error := append(&owned_operational_indexes, descriptor); append_error != nil {
			destroy_semantic_state(&state)
			destroy_operational_state(&operational_state)
			destroy_operational_query_indexes(&operational_query_indexes)
			destroy_projection_set(&persisted_projections)
			delete(owned_extents)
			delete(owned_operational_extents)
			delete(owned_operational_indexes)
			delete(owned_root)
			return {}, .Out_Of_Memory
		}
	}
	profile.Finalize_Millis = time.duration_milliseconds(time.tick_diff(stage_started, time.tick_now()))
	profile.Total_Millis = time.duration_milliseconds(time.tick_diff(open_started, time.tick_now()))
	return {
		root = owned_root,
		format_major = format_header.major,
		format_minor = format_header.minor,
		container_id = head.container_id,
		manifest_id = head.manifest_id,
		manifest_digest = head.manifest_digest,
		head_epoch = head.epoch,
		active_head_a = active_head_a,
		generation = head.generation,
		dataset_digest = head.dataset_digest,
		ledger_digest = head.ledger_digest,
		operational_ledger = format_header.operational_ledger,
		operational_digest = head.operational_digest,
		state = state,
		operational_state = operational_state,
		operational_query_indexes = operational_query_indexes,
		extents = owned_extents,
		projections = persisted_projections,
		has_projections = len(manifest_index.Projections) != 0,
		operational_extents = owned_operational_extents,
		operational_indexes = owned_operational_indexes,
		verified_open_profile = profile,
		valid = true,
	}, .None
}

try_close :: proc(store: ^Store) -> Error {
	if store == nil || !store.valid do return .Invalid_Transaction
	if store.writer_active || store.reader_pins != 0 do return store.writer_active ? .Writer_Busy : .Readers_Pinned
	destroy_semantic_state(&store.state)
	destroy_operational_state(&store.operational_state)
	destroy_operational_query_indexes(&store.operational_query_indexes)
	delete(store.extents)
	destroy_projection_set(&store.projections)
	delete(store.operational_extents)
	delete(store.operational_indexes)
	delete(store.pinned_closures)
	delete(store.root)
	store^ = {}
	return .None
}

// close preserves the original convenience API. Call try_close when a caller
// needs to know whether an active writer or Snapshot still pins the handle.
close :: proc(store: ^Store) {
	_ = try_close(store)
}
