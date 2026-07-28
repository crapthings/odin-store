// odin-store-reclaim-plan freezes a retention inventory under the serial S6
// writer lock. It is deliberately dry-run only and never removes a file.
package main

import "core:fmt"
import "core:os"
import "core:strconv"
import store "../../native"

usage :: proc() {
	fmt.eprintln("usage: odin-store-reclaim-plan STORE_PATH KEEP_PREVIOUS_GENERATIONS")
	fmt.eprintln("KEEP_PREVIOUS_GENERATIONS is explicit retention input; this command never reclaims")
}

hex_id :: proc(value: [16]byte) -> [32]byte {
	result: [32]byte
	hex := "0123456789abcdef"
	for byte_value, index in value {
		result[index * 2] = hex[byte_value >> 4]
		result[index * 2 + 1] = hex[byte_value & 0x0f]
	}
	return result
}

main :: proc() {
	if len(os.args) != 3 { usage(); return }
	keep, keep_ok := strconv.parse_u64_of_base(os.args[2], 10)
	if !keep_ok { usage(); return }
	plan, plan_error := store.reclaim_dry_run_plan(os.args[1], {Retain_Previous_Generations = keep})
	if plan_error != .None {
		fmt.eprintln("odin-store-reclaim-plan:", store.error_message(plan_error))
		os.exit(1)
	}
	defer store.destroy_reclaim_dry_run_plan(&plan)
	fmt.println("verified=true")
	fmt.println("mode=dry-run-reclaim-plan")
	fmt.println("writer-lock-held=true")
	fmt.println("selected-generation=", plan.Selected_Generation)
	fmt.println("retain-previous-generations=", plan.Policy.Retain_Previous_Generations)
	fmt.println("local-snapshot-pins=", plan.Local_Snapshot_Pins)
	fmt.println("retained-closures=", len(plan.Retained))
	fmt.println("retained-extents=", plan.Retained_Extents)
	for closure in plan.Retained {
		id := hex_id(closure.Manifest_ID)
		fmt.printf("retained generation=%d manifest=%s semantic=%d projections=%d operational=%d indexes=%d\n", closure.Generation, string(id[:]), closure.Semantic_Extents, closure.Projection_Extents, closure.Operational_Extents, closure.Operational_Indexes)
	}
	fmt.println("reclaim-allowed=", plan.Reclaim_Allowed)
}
