# Safe runtime dead-code cleanup

Reviewed main at f736bb42bd1f3673bac5ac84cfcda576eb27d89b. Repository
reference review and Go SSA dead-code analysis with and without tests
identified only three runtime-unused legacy fixture helpers safe to move:
compressed, App5.save6 and App5.load6. Their unchanged function bodies now
live in proof6_legacy_test.go, not the runtime production source.
Existing fixtures and historical migration tests still exercise them.

Do not delete the legacy bucket reader/inflate/digest, RocksDB migration
and retention paths, consensus or signing logic, publicly exposed SDK methods,
or Rust FFI functions merely because they are not used in the current UI.
The serial differential test depends on the Rust FFI helper; SDK Client.Account
is public API. SSA with tests enabled found no unreachable root functions.

Before and after the change, seven focused tests passed, including the
historical ledger proof of 140 linked blocks, 5 payments, 12 accounts and
both signed state roots. The full root Go suite passed 113 tests, 6 skipped,
0 failed. A production trimpath build passed with the unchanged Rust
library (the six Rust source files matched its existing build baseline).
No production state, genesis, chain identifier or validator key changed.
