// Package format is the read-only S3 byte-format inspector substrate. It does
// not own a Store, mutate files, or implement a durable transaction.
package format

import "core:crypto/hash"
import "core:time"

FORMAT_BYTES        :: 4_096
HEAD_BYTES          :: 4_096
OBJECT_HEADER_BYTES :: 128
OBJECT_FOOTER_BYTES :: 56
MAX_RECORD_PAYLOAD  :: 16 * 1024 * 1024

// The base v1 feature set is retained by every compatible container. S6 adds
// its operational ledger only through an explicit required bit, so legacy S5
// containers remain readable and cannot be mistaken for workflow stores.
REQUIRED_V1_FEATURES       :: u64(0x1f)
FEATURE_OPERATIONAL_LEDGER :: u64(0x20)
SUPPORTED_V1_FEATURES      :: REQUIRED_V1_FEATURES | FEATURE_OPERATIONAL_LEDGER

Object_Kind :: enum u16 {
	Manifest           = 1,
	Semantic_Delta     = 2,
	Semantic_Checkpoint = 3,
	Projection         = 4,
	Operational_Delta  = 5,
	Operational_Checkpoint = 6,
	Operational_Index  = 7,
}

Error :: enum {
	None,
	Empty,
	Length,
	Magic,
	Version,
	Feature,
	Reserved_Bytes,
	Checksum,
	Digest,
	Header,
	Footer,
	Object_Kind,
	Record,
	Out_Of_Memory,
}

error_message :: proc(code: Error) -> string {
	switch code {
	case .None:           return "no error"
	case .Empty:          return "empty Head slot"
	case .Length:         return "invalid object length"
	case .Magic:          return "invalid magic"
	case .Version:        return "unsupported version"
	case .Feature:        return "unsupported or missing feature"
	case .Reserved_Bytes: return "reserved bytes must be zero"
	case .Checksum:       return "CRC-32C checksum mismatch"
	case .Digest:         return "SHA-256 digest mismatch"
	case .Header:         return "invalid object header"
	case .Footer:         return "invalid object footer"
	case .Object_Kind:    return "invalid object kind"
	case .Record:         return "invalid framed record"
	case .Out_Of_Memory:  return "memory allocation failed"
	}
	return "unknown format inspection error"
}

Format_Header :: struct {
	major:             u16,
	minor:             u16,
	required_features: u64,
	optional_features: u64,
	container_id:      [16]byte,
	target_extent:     u32,
	max_record:        u32,
	max_term:          u32,
	max_manifest:      u32,
	operational_ledger: bool,
}

Head :: struct {
	epoch:           u64,
	generation:      u64,
	container_id:    [16]byte,
	manifest_id:     [16]byte,
	manifest_digest: [32]byte,
	dataset_digest:  [32]byte,
	ledger_digest:   [32]byte,
	operational_digest: [32]byte,
}

Object :: struct {
	manifest:       bool,
	kind:           Object_Kind,
	schema_version: u16,
	object_id:      [16]byte,
	generation:     u64,
	first_sequence: u64,
	last_sequence:  u64,
	record_count:   u32,
	payload_bytes:  u64,
	payload_digest: [32]byte,
}

// Object_Parse_Profile attributes work already required by parse_object. It is
// diagnostic only: every field is derived from the same accepted object bytes.
@(private) Object_Parse_Profile :: struct {
	Objects:            u64,
	Payload_Bytes:      u64,
	CRC_Millis:         f64,
	SHA256_Millis:      f64,
	Framing_Millis:     f64,
	Structural_Millis:  f64,
}

@(private) magic_equal :: proc(data: []byte, text: string) -> bool {
	if len(data) != len(text) do return false
	for index in 0..<len(data) do if data[index] != text[index] do return false
	return true
}

@(private) all_zero :: proc(data: []byte) -> bool {
	for value in data do if value != 0 do return false
	return true
}

@(private) bytes_equal :: proc(left, right: []byte) -> bool {
	if len(left) != len(right) do return false
	for index in 0..<len(left) do if left[index] != right[index] do return false
	return true
}

@(private) read_u16_le :: proc(data: []byte, offset: int) -> (u16, bool) {
	if offset < 0 || len(data) - offset < 2 do return 0, false
	return u16(data[offset]) | u16(data[offset + 1]) << 8, true
}

@(private) read_u32_le :: proc(data: []byte, offset: int) -> (u32, bool) {
	if offset < 0 || len(data) - offset < 4 do return 0, false
	return u32(data[offset]) |
		u32(data[offset + 1]) << 8 |
		u32(data[offset + 2]) << 16 |
		u32(data[offset + 3]) << 24, true
}

@(private) read_u64_le :: proc(data: []byte, offset: int) -> (u64, bool) {
	if offset < 0 || len(data) - offset < 8 do return 0, false
	value: u64
	for index in 0..<8 do value |= u64(data[offset + index]) << u64(index * 8)
	return value, true
}

@(private) copy_16 :: proc(data: []byte, offset: int) -> (result: [16]byte, ok: bool) {
	if offset < 0 || len(data) - offset < 16 do return {}, false
	copy(result[:], data[offset:offset + 16])
	return result, true
}

@(private) copy_32 :: proc(data: []byte, offset: int) -> (result: [32]byte, ok: bool) {
	if offset < 0 || len(data) - offset < 32 do return {}, false
	copy(result[:], data[offset:offset + 32])
	return result, true
}

// crc32c uses the reflected Castagnoli polynomial. It is local rather than
// core:hash.crc32 because that package implements the IEEE, not CRC-32C, form.
crc32c :: proc(data: []byte) -> u32 {
	crc := ~u32(0)
	for value in data {
		crc = crc ~ u32(value)
		for _ in 0..<8 {
			mask := u32(0) - (crc & 1)
			crc = (crc >> 1) ~ (u32(0x82f63b78) & mask)
		}
	}
	return ~crc
}

@(private) sha256_matches :: proc(data: []byte, expected: [32]byte) -> bool {
	actual: [32]byte
	hash.hash_bytes_to_buffer(hash.Algorithm.SHA256, data, actual[:])
	for index in 0..<len(actual) do if actual[index] != expected[index] do return false
	return true
}

parse_format :: proc(data: []byte) -> (Format_Header, Error) {
	if len(data) != FORMAT_BYTES do return {}, .Length
	if !magic_equal(data[:8], "ODINSTR1") do return {}, .Magic
	stored_crc, crc_ok := read_u32_le(data, 4_092)
	if !crc_ok || crc32c(data[:4_092]) != stored_crc do return {}, .Checksum
	major, major_ok := read_u16_le(data, 8)
	minor, minor_ok := read_u16_le(data, 10)
	header_bytes, header_ok := read_u32_le(data, 12)
	required, required_ok := read_u64_le(data, 16)
	optional, optional_ok := read_u64_le(data, 24)
	container_id, id_ok := copy_16(data, 32)
	alignment, alignment_ok := read_u32_le(data, 48)
	target_extent, target_ok := read_u32_le(data, 52)
	max_record, record_ok := read_u32_le(data, 56)
	max_term, term_ok := read_u32_le(data, 60)
	max_manifest, manifest_ok := read_u32_le(data, 64)
	if !major_ok || !minor_ok || !header_ok || !required_ok || !optional_ok || !id_ok || !alignment_ok || !target_ok || !record_ok || !term_ok || !manifest_ok do return {}, .Header
	if major != 1 do return {}, .Version
	if header_bytes != FORMAT_BYTES || alignment != FORMAT_BYTES || all_zero(container_id[:]) do return {}, .Header
	if required & REQUIRED_V1_FEATURES != REQUIRED_V1_FEATURES || required & ~SUPPORTED_V1_FEATURES != 0 do return {}, .Feature
	if optional != 0 do return {}, .Feature
	if target_extent == 0 || target_extent > 64 * 1024 * 1024 || max_record == 0 || max_record > MAX_RECORD_PAYLOAD || max_term == 0 || max_term > 8 * 1024 * 1024 || max_manifest == 0 || max_manifest > 16 * 1024 * 1024 do return {}, .Header
	if !all_zero(data[68:4_092]) do return {}, .Reserved_Bytes
	return {
		major = major,
		minor = minor,
		required_features = required,
		optional_features = optional,
		container_id = container_id,
		target_extent = target_extent,
		max_record = max_record,
		max_term = max_term,
		max_manifest = max_manifest,
		operational_ledger = required & FEATURE_OPERATIONAL_LEDGER != 0,
	}, .None
}

parse_head :: proc(data: []byte) -> (Head, Error) {
	if len(data) != HEAD_BYTES do return {}, .Length
	if all_zero(data) do return {}, .Empty
	if !magic_equal(data[:8], "ODINHEAD") do return {}, .Magic
	stored_crc, crc_ok := read_u32_le(data, 4_092)
	if !crc_ok || crc32c(data[:4_092]) != stored_crc do return {}, .Checksum
	major, major_ok := read_u16_le(data, 8)
	head_bytes, bytes_ok := read_u16_le(data, 10)
	epoch, epoch_ok := read_u64_le(data, 12)
	generation, generation_ok := read_u64_le(data, 20)
	container_id, container_ok := copy_16(data, 28)
	manifest_id, manifest_ok := copy_16(data, 44)
	manifest_digest, manifest_digest_ok := copy_32(data, 60)
	dataset_digest, dataset_ok := copy_32(data, 92)
	ledger_digest, ledger_ok := copy_32(data, 124)
	operational_digest, operational_ok := copy_32(data, 156)
	if !major_ok || !bytes_ok || !epoch_ok || !generation_ok || !container_ok || !manifest_ok || !manifest_digest_ok || !dataset_ok || !ledger_ok || !operational_ok do return {}, .Header
	if major != 1 do return {}, .Version
	if head_bytes != HEAD_BYTES || all_zero(container_id[:]) || all_zero(manifest_id[:]) do return {}, .Header
	if !all_zero(data[188:4_092]) do return {}, .Reserved_Bytes
	return {
		epoch = epoch,
		generation = generation,
		container_id = container_id,
		manifest_id = manifest_id,
		manifest_digest = manifest_digest,
		dataset_digest = dataset_digest,
		ledger_digest = ledger_digest,
		operational_digest = operational_digest,
	}, .None
}

@(private) parse_kind :: proc(value: u16) -> (Object_Kind, bool) {
	switch Object_Kind(value) {
	case .Manifest, .Semantic_Delta, .Semantic_Checkpoint, .Projection, .Operational_Delta, .Operational_Checkpoint, .Operational_Index: return Object_Kind(value), true
	}
	return .Manifest, false
}

@(private) padded_payload_bytes :: proc(payload: u64) -> (int, bool) {
	if payload > u64(max(int)) - 7 do return 0, false
	padded := (payload + 7) & ~u64(7)
	if padded > u64(max(int)) do return 0, false
	return int(padded), true
}

@(private) verify_framed_records :: proc(payload: []byte, expected_count: u32) -> Error {
	position, count := 0, u32(0)
	for position < len(payload) {
		if len(payload) - position < 8 do return .Record
		record_type, record_version := payload[position], payload[position + 1]
		flags, flags_ok := read_u16_le(payload, position + 2)
		body_bytes, body_ok := read_u32_le(payload, position + 4)
		if !flags_ok || !body_ok || record_type == 0 || record_version != 1 || flags != 0 || body_bytes > MAX_RECORD_PAYLOAD do return .Record
		body_start := position + 8
		if u64(body_bytes) > u64(len(payload) - body_start) do return .Record
		body_end := body_start + int(body_bytes)
		padded_end := (body_end + 7) & ~int(7)
		if padded_end < body_end || padded_end > len(payload) || !all_zero(payload[body_end:padded_end]) do return .Record
		position = padded_end
		if count == max(u32) do return .Record
		count += 1
	}
	if position != len(payload) || count != expected_count do return .Record
	return .None
}

parse_object :: proc(data: []byte) -> (Object, Error) {
	return parse_object_with_profile(data, nil)
}

@(private) parse_object_with_profile :: proc(data: []byte, profile: ^Object_Parse_Profile) -> (Object, Error) {
	object_started: time.Tick
	if profile != nil do object_started = time.tick_now()
	if len(data) < OBJECT_HEADER_BYTES + OBJECT_FOOTER_BYTES do return {}, .Length
	manifest := magic_equal(data[:8], "ODINMAN1")
	extent := magic_equal(data[:8], "ODINEXT1")
	if !manifest && !extent do return {}, .Magic
	stored_header_crc, header_crc_ok := read_u32_le(data, 124)
	crc_millis: f64
	header_crc := u32(0)
	if profile == nil {
		header_crc = crc32c(data[:124])
	} else {
		started := time.tick_now()
		header_crc = crc32c(data[:124])
		crc_millis += time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
	if !header_crc_ok || header_crc != stored_header_crc do return {}, .Checksum
	major, major_ok := read_u16_le(data, 8)
	kind_raw, kind_ok := read_u16_le(data, 10)
	schema_version, schema_ok := read_u16_le(data, 12)
	flags, flags_ok := read_u16_le(data, 14)
	object_id, id_ok := copy_16(data, 16)
	generation, generation_ok := read_u64_le(data, 32)
	first_sequence, first_ok := read_u64_le(data, 40)
	last_sequence, last_ok := read_u64_le(data, 48)
	record_count, count_ok := read_u32_le(data, 56)
	header_bytes, header_ok := read_u32_le(data, 60)
	payload_bytes, payload_ok := read_u64_le(data, 64)
	logical_bytes, logical_ok := read_u64_le(data, 72)
	payload_digest, digest_ok := copy_32(data, 80)
	if !major_ok || !kind_ok || !schema_ok || !flags_ok || !id_ok || !generation_ok || !first_ok || !last_ok || !count_ok || !header_ok || !payload_ok || !logical_ok || !digest_ok do return {}, .Header
	kind, kind_valid := parse_kind(kind_raw)
	if major != 1 || schema_version != 1 do return {}, .Version
	if !kind_valid || manifest != (kind == .Manifest) || extent == (kind == .Manifest) do return {}, .Object_Kind
	if flags != 0 || header_bytes != OBJECT_HEADER_BYTES || payload_bytes != logical_bytes || all_zero(object_id[:]) || !all_zero(data[112:124]) do return {}, .Header
	padded_bytes, padded_ok := padded_payload_bytes(payload_bytes)
	if !padded_ok || len(data) != OBJECT_HEADER_BYTES + padded_bytes + OBJECT_FOOTER_BYTES do return {}, .Length
	payload_end := OBJECT_HEADER_BYTES + int(payload_bytes)
	if !all_zero(data[payload_end:OBJECT_HEADER_BYTES + padded_bytes]) do return {}, .Record
	footer := data[OBJECT_HEADER_BYTES + padded_bytes:]
	if !magic_equal(footer[:8], "ODINEND1") do return {}, .Footer
	footer_payload, footer_payload_ok := read_u64_le(footer, 8)
	footer_digest, footer_digest_ok := copy_32(footer, 16)
	footer_count, footer_count_ok := read_u32_le(footer, 48)
	footer_crc, footer_crc_ok := read_u32_le(footer, 52)
	if !footer_payload_ok || !footer_digest_ok || !footer_count_ok || !footer_crc_ok do return {}, .Footer
	computed_footer_crc := u32(0)
	if profile == nil {
		computed_footer_crc = crc32c(footer[:52])
	} else {
		started := time.tick_now()
		computed_footer_crc = crc32c(footer[:52])
		crc_millis += time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
	if computed_footer_crc != footer_crc do return {}, .Checksum
	if footer_payload != payload_bytes || footer_count != record_count || !bytes_equal(footer_digest[:], payload_digest[:]) do return {}, .Footer
	sha_millis: f64
	sha_matches := false
	if profile == nil {
		sha_matches = sha256_matches(data[OBJECT_HEADER_BYTES:payload_end], payload_digest)
	} else {
		started := time.tick_now()
		sha_matches = sha256_matches(data[OBJECT_HEADER_BYTES:payload_end], payload_digest)
		sha_millis = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
	if !sha_matches do return {}, .Digest
	framing_millis: f64
	record_error: Error
	if profile == nil {
		record_error = verify_framed_records(data[OBJECT_HEADER_BYTES:payload_end], record_count)
	} else {
		started := time.tick_now()
		record_error = verify_framed_records(data[OBJECT_HEADER_BYTES:payload_end], record_count)
		framing_millis = time.duration_milliseconds(time.tick_diff(started, time.tick_now()))
	}
	if record_error != .None do return {}, record_error
	if profile != nil {
		profile.Objects += 1
		profile.Payload_Bytes += payload_bytes
		profile.CRC_Millis += crc_millis
		profile.SHA256_Millis += sha_millis
		profile.Framing_Millis += framing_millis
		object_millis := time.duration_milliseconds(time.tick_diff(object_started, time.tick_now()))
		profile.Structural_Millis += max(0.0, object_millis - crc_millis - sha_millis - framing_millis)
	}
	return {
		manifest = manifest,
		kind = kind,
		schema_version = schema_version,
		object_id = object_id,
		generation = generation,
		first_sequence = first_sequence,
		last_sequence = last_sequence,
		record_count = record_count,
		payload_bytes = payload_bytes,
		payload_digest = payload_digest,
	}, .None
}

parse_manifest :: proc(data: []byte) -> (Object, Error) {
	object, error := parse_object(data)
	if error != .None do return {}, error
	if !object.manifest || object.kind != .Manifest do return {}, .Object_Kind
	return object, .None
}

parse_extent :: proc(data: []byte) -> (Object, Error) {
	return parse_extent_with_profile(data, nil)
}

@(private) parse_extent_with_profile :: proc(data: []byte, profile: ^Object_Parse_Profile) -> (Object, Error) {
	object, error := parse_object_with_profile(data, profile)
	if error != .None do return {}, error
	if object.manifest || object.kind == .Manifest do return {}, .Object_Kind
	return object, .None
}

hex_16 :: proc(value: [16]byte, output: ^[32]byte) {
	hex := "0123456789abcdef"
	for byte_value, index in value {
		output[index * 2] = hex[byte_value >> 4]
		output[index * 2 + 1] = hex[byte_value & 0x0f]
	}
}
