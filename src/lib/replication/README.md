# Replication Classes

![HomeStore_ReplSvc_LogStore_Classes](../../../docs/imgs/Replication/HomeStore_repl_class.png)

For Raft replication, `get_replication_status()` reports `last_applied_idx_` separately from `replication_idx_`:
a replica can receive a log entry before applying it to its state machine. The leader reports the latest samples
from followers' AppendEntries responses, including heartbeats. A remote `last_applied_idx_` of `0` means unknown,
for example during a rolling upgrade. Follower apply reporting does not change write acknowledgement behavior.
The `peer_info` layout changed in HomeStore 7.7.0. The minor version bump changes downstream package IDs
under Conan's default `minor_mode`. Rebuild consumers against matching HomeStore headers and library.
