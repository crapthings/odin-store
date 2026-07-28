#+build darwin
// The on-disk writer.lock is deliberately advisory: it coordinates writers
// without becoming a source of durable truth. Published Heads remain the
// recovery authority after a crashed process releases this OS-held lock.
package native

import "core:c"
import "core:os"
import darwin "core:sys/darwin"

Writer_Lock :: struct {
	file: ^os.File,
	held: bool,
}

@(private) acquire_writer_lock :: proc(root: string) -> (Writer_Lock, Error) {
	path, path_error := join_path(root, "writer.lock")
	if path_error != .None do return {}, path_error
	defer delete(path)
	file, open_error := os.open(path, os.O_RDWR)
	if open_error != nil do return {}, os_error(open_error)
	if darwin.syscall_flock(c.int(os.fd(file)), darwin.LOCK_EX | darwin.LOCK_NB) != 0 {
		_ = os.close(file)
		return {}, .Writer_Busy
	}
	return {file = file, held = true}, .None
}

@(private) release_writer_lock :: proc(lock: ^Writer_Lock) {
	if lock == nil || !lock.held do return
	_ = darwin.syscall_flock(c.int(os.fd(lock.file)), darwin.LOCK_UN)
	_ = os.close(lock.file)
	lock^ = {}
}
