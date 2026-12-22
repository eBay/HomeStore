#pragma once

#include <variant>

#include <boost/intrusive_ptr.hpp>
#include <boost/smart_ptr/intrusive_ref_counter.hpp>
#include <flatbuffers/flatbuffers.h>
#include <sisl/async/task.hpp>
#include <sisl/async/value_awaitable.hpp>
#include <sisl/fds/buffer.hpp>
#include <sisl/fds/utils.hpp>
#include <sisl/grpc/generic_service.hpp>
#include <sisl/grpc/rpc_client.hpp>
#include <homestore/replication/repl_decls.hpp>
#include <homestore/blkdata_service.hpp>
#include <libnuraft/snapshot.hxx>

namespace nuraft {
template < typename T >
using ptr = std::shared_ptr< T >;

class buffer;
class log_entry;
} // namespace nuraft

namespace homestore {
class repl_dev;
class repl_dev_listener;
class io_batch; // homestore/blkdata_service.hpp -- RAII batch token; passed by pointer to the async IO ops below
struct repl_req_ctx;
using raft_buf_ptr_t = nuraft::ptr< nuraft::buffer >;
using raft_cluster_config_ptr_t = nuraft::ptr< nuraft::cluster_config >;
using repl_req_ptr_t = boost::intrusive_ptr< repl_req_ctx >;
using trace_id_t = u_int64_t;

using data_service_request_handler_t = std::function< void(boost::intrusive_ptr< sisl::GenericRpcData >& rpc_data) >;
ENUM(repl_role_regex, uint8_t, LEADER, FOLLOWER, ALL, ANY);
using svr_id_t = int32_t;
using repl_dest_t = std::variant< replica_id_t, repl_role_regex, svr_id_t >;

ENUM(repl_data_rpc_error_code, uint8_t, SUCCESS, TIMEOUT, SERVER_NOT_FOUND, CANCELLED, SERVER_ALREADY_EXISTS,
     TERM_MISMATCH, BAD_REQUEST, FAILED, UNKNOWN, NOT_SUPPORTED);

// Register repl_data_rpc_error_code as a std::error_condition enum so the data-rpc surface unifies on result<T>
// while its codes stay branchable (r.error() == repl_data_rpc_error_code::SERVER_NOT_FOUND).
class repl_data_rpc_error_category : public std::error_category {
public:
    const char* name() const noexcept override { return "homestore.data_rpc"; }
    std::string message(int ev) const override {
        return std::string{enum_name(static_cast< repl_data_rpc_error_code >(ev))};
    }
};
inline std::error_category const& repl_data_rpc_error_category_inst() noexcept {
    static repl_data_rpc_error_category inst;
    return inst;
}
inline std::error_condition make_error_condition(repl_data_rpc_error_code e) noexcept {
    return std::error_condition{static_cast< int >(e), repl_data_rpc_error_category_inst()};
}
} // namespace homestore

template <>
struct std::is_error_condition_enum< homestore::repl_data_rpc_error_code > : std::true_type {};

namespace homestore {

template < typename T >
using DataRpcAsyncResult = async_result< T >;

using NullDataRpcAsyncResult = async_status;

ENUM(repl_req_state_t, uint32_t,
     INIT = 0,               // Initial state
     BLK_ALLOCATED = 1 << 0, // Local block is allocated
     DATA_RECEIVED = 1 << 1, // Data has been received and being written to the storage
     DATA_WRITTEN = 1 << 2,  // Data has been written to the storage
     LOG_RECEIVED = 1 << 3,  // Log is received and waiting for data
     LOG_FLUSHED = 1 << 4,   // Log has been flushed
     ERRORED = 1 << 5,       // Error has happened and cleaned up
     DATA_COMMITTED = 1 << 6 // Data has already been committed, used in duplication handling, will skip commit_blk
)

ENUM(journal_type_t, uint16_t,
     HS_DATA_LINKED = 0,                     // Linked data where each entry will store physical blkid where data reside
     HS_DATA_INLINED = 1,                    // Data is inlined in the header of journal entry
     HS_CTRL_DESTROY = 2,                    // Control message to destroy the repl_dev
     HS_CTRL_START_REPLACE = 3,              // Control message to start replace a member
     HS_CTRL_COMPLETE_REPLACE = 4,           // Control message to complete replace a member,
     HS_CTRL_UPDATE_TRUNCATION_BOUNDARY = 5, // Control message to update truncation boundary
     HS_CTRL_REMOVE_MEMBER = 6,              // Control message to remove a member from the group
     HS_CTRL_CLEAN_REPLACE_TASK = 7,         // Control message to clean replace member task
     HS_APP_CTRL = 8,                        // Header-only application entry proposed through repl_dev::propose()
)

ENUM(repl_dev_stage_t, uint8_t, INIT, ACTIVE, UNREADY, DESTROYING, DESTROYED, PERMANENT_DESTROYED);

// magic num comes from the first 8 bytes of 'echo homestore_resync_data | md5sum'
static constexpr uint64_t HOMESTORE_RESYNC_DATA_MAGIC = 0xa65dbd27c213f327;
static constexpr uint32_t HOMESTORE_RESYNC_DATA_PROTOCOL_VERSION_V1 = 0x01;

struct repl_key {
    int32_t server_id{0};  // Server Id which this req is originated from
    uint64_t term;         // RAFT term number
    uint64_t dsn{0};       // Data sequence number to tie the data with the raft journal entry
    trace_id_t traceID{0}; // tracing ID provided by application that connects logs.

    struct Hasher {
        size_t operator()(repl_key const& rk) const {
            return std::hash< int32_t >()(rk.server_id) ^ std::hash< uint64_t >()(rk.term) ^
                std::hash< uint64_t >()(rk.dsn);
        }
    };

    bool operator==(repl_key const& other) const = default;
    std::string to_string() const {
        return fmt::format("server={}, term={}, dsn={}, hash={}, trace_id={}", server_id, term, dsn, Hasher()(*this),
                           traceID);
    }
};

using repl_snapshot = nuraft::snapshot;
using repl_snapshot_ptr = nuraft::ptr< nuraft::snapshot >;

// Consumers of repl_dev_listener don't have to know what underlying snapshot context implementation is used by the
// repl_dev. The state of the snapshot can be exported with serialize() and loaded with
// repl_dev.deserialize_snapshot_context().
class snapshot_context {
public:
    snapshot_context(int64_t lsn) : lsn_(lsn) {}
    virtual ~snapshot_context() = default;
    virtual sisl::io_blob_safe serialize() = 0;
    int64_t get_lsn() { return lsn_; }

protected:
    int64_t lsn_;
};

struct snapshot_obj {
    void*& user_ctx;
    uint64_t offset{0};
    sisl::io_blob_safe blob;
    bool is_first_obj{false};
    bool is_last_obj{false};

    snapshot_obj(void*& ctx) : user_ctx(ctx) {}
};

// home_store has some meta information to be transmitted during the baseline resync,
// Although now only dsn needs to be synced, this structure is defined as a general message, and we can easily add data
// if needed in the future.
struct snp_repl_dev_data {
    uint64_t magic_num{HOMESTORE_RESYNC_DATA_MAGIC};
    uint32_t protocol_version{HOMESTORE_RESYNC_DATA_PROTOCOL_VERSION_V1};
    uint32_t crc{0};
    uint64_t dsn{0};
};

struct repl_journal_entry;
struct repl_req_ctx : public boost::intrusive_ref_counter< repl_req_ctx, boost::thread_safe_counter >,
                      sisl::ObjLifeCounter< repl_req_ctx > {
    friend class SoloReplDev;

public:
    repl_req_ctx() { m_start_time = sisl::Clock::now(); }
    virtual ~repl_req_ctx();
    ReplServiceError init(repl_key rkey, journal_type_t op_code, bool is_proposer, sisl::blob const& user_header,
                          sisl::blob const& key, uint32_t data_size, cshared< repl_dev_listener >& listener);

    /////////////////////// All getters ///////////////////////
    repl_key const& rkey() const { return m_rkey; }
    uint64_t dsn() const { return m_rkey.dsn; }
    uint64_t term() const { return m_rkey.term; }
    trace_id_t traceID() const { return m_rkey.traceID; }
    int64_t lsn() const { return m_lsn; }
    bool is_proposer() const { return m_is_proposer; }
    journal_type_t op_code() const { return m_op_code; }
    bool is_volatile() const { return m_is_volatile.load(); }

    sisl::blob const& header() const { return m_header; }
    sisl::blob const& key() const { return m_key; }
    multi_blk_id const& local_blkid() const {
        // Currently used by raft repl dev only where a single blob is expected.
        // Code checks if its a valid blkid so return a dummy blkid.
        if (!m_local_blkids.empty())
            return m_local_blkids[0];
        else
            return dummy_blkid;
    }

    std::vector< multi_blk_id >& local_blkids() { return m_local_blkids; }
    remote_blk_id const& remote_blkid() const { return m_remote_blkid; }
    const char* data() const {
        DEBUG_ASSERT(m_data != nullptr,
                     "m_data is nullptr, use before save_pushed/fetched_data or after release_data()");
        return reinterpret_cast< const char* >(m_data);
    }
    repl_req_state_t state() const { return repl_req_state_t(m_state.load()); }
    bool has_state(repl_req_state_t s) const { return m_state.load() & static_cast< uint32_t >(s); }
    repl_journal_entry const* journal_entry() const { return m_journal_entry; }
    uint32_t journal_entry_size() const;
    uint32_t blkids_serialized_size() const;
    bool is_localize_pending() const { return m_is_jentry_localize_pending; }
    bool has_linked_data() const { return (m_op_code == journal_type_t::HS_DATA_LINKED); }

    raft_buf_ptr_t& raft_journal_buf();
    uint8_t* raw_journal_buf();
    /////////////////////// Non modifiers methods //////////////////
    std::string to_string() const;
    std::string to_compact_string() const;
    std::string blkids_to_string() const;
    sisl::Clock::time_point created_time() const { return m_start_time; }
    void set_created_time() { m_start_time = sisl::Clock::now(); }
    bool is_expired() const;

    /////////////////////// All Modifiers methods //////////////////

    /// @brief Anytime a request needs to allocate blks for the data locally, this method needs to be called. This will
    /// call the listener blk_alloc_hints and then allocate the blks from data service and update the state.
    /// @param listener Listener associated with the repl_dev
    /// @param data_size Size of the data for which blks are to be allocated
    /// @return Any error in getting hints or allocating blkids
    ReplServiceError alloc_local_blks(cshared< repl_dev_listener >& listener, uint32_t data_size);

    /// @brief  This method creates the journal entry for the repl_req. It will allocate the buffer for the journal
    /// entry and build the basic journal entry
    /// @param is_raft_buf Is the journal entry buffer has to be raft_buf or plain buf. For Raft repl service, it will
    /// have to be true
    /// @param server_id Server id which is originating this request
    void create_journal_entry(bool is_raft_buf, int32_t server_id);

    /// @brief Change the journal entry buffer to new_buf and adjust the header and key if adjust_hdr_key is true. It is
    /// expected that the original buffer is already created as raft buffer type.
    /// @param new_buf New raft buffer to be used
    /// @param adjust_hdr_key If the header, key of this request has to be adjusted to the new buffer
    void change_raft_journal_buf(raft_buf_ptr_t new_buf, bool adjust_hdr_key);

    /// @brief Save the data that was pushed by the remote node for this request. When a push data rpc is called with
    /// the data, this method is called to save them to the request and make it shareable. This method makes a copy of
    /// the data in case the buffer is not aligned.
    /// @param pushed_data Data that was received from the RPC. This is used to keep the data alive
    /// @param data Data pointer
    /// @param data_size Size of the data
    /// @return true if the request didn't receive the data already, false otherwise
    bool save_pushed_data(intrusive< sisl::GenericRpcData > const& pushed_data, uint8_t const* data,
                          uint32_t data_size);

    /// @brief Save the data that was fetched from the remote node for this request. When a fetch data rpc is called
    /// with the data, this method is called to save them to the request and make it shareable. This method makes a copy
    /// of the data in case the buffer is not aligned.
    /// @param fetched_data Data from RPC which fetched the data. This is used to keep the data alive
    /// @param data Data pointer
    /// @param data_size Size of the data
    /// @return true if the request didn't receive the data already, false otherwise
    bool save_fetched_data(sisl::GenericClientResponse const& fetched_data, uint8_t const* data, uint32_t data_size);

    void set_remote_blkid(remote_blk_id const& rbid) { m_remote_blkid = rbid; }
    void set_local_blkids(std::vector< multi_blk_id > const& lbids) { m_local_blkids = std::move(lbids); }
    void set_is_volatile(bool is_volatile) { m_is_volatile.store(is_volatile); }
    void set_lsn(int64_t lsn);
    void add_state(repl_req_state_t s);
    bool add_state_if_not_already(repl_req_state_t s);
    void set_lentry(nuraft::ptr< nuraft::log_entry > const& lentry) { m_lentry = lentry; }
    void clear();
    void release_data();
    flatbuffers::FlatBufferBuilder& create_fb_builder() { return m_fb_builder; }
    void release_fb_builder() { m_fb_builder.Release(); }
    void disable_push_data() { m_enable_push_data = false; }
    bool is_push_data_enabled() const { return m_enable_push_data; }

public:
    // IMPORTANT: Avoid declaring variables public, since this structure carries various entries and try to work in
    // lockless way. As a result, we keep only those which are considered thread safe and others are accessed with
    // methods.
    sisl::async::value_awaitable< std::monostate > m_data_received_promise; // Fulfilled when data is received
    sisl::async::value_awaitable< std::monostate > m_data_written_promise;  // Fulfilled when data is written
    sisl::io_blob_list_t m_pkts;                                            // Pkts used for sending data
    std::mutex m_state_mtx;

private:
    repl_key m_rkey;                                           // Unique key for the request
    sisl::blob m_header;                                       // User header
    sisl::blob m_key;                                          // User supplied key for this req
    int64_t m_lsn{-1};                                         // Lsn for this replication req
    bool m_is_proposer{false};                                 // Is the repl_req proposed by this node
    sisl::Clock::time_point m_start_time;                      // Start time of the request
    journal_type_t m_op_code{journal_type_t::HS_DATA_INLINED}; // Operation code for this request
    std::atomic< bool > m_is_volatile{true};                   // Is the log still in memory and not flushed to disk yet

    /////////////// Data related section /////////////////
    static inline multi_blk_id dummy_blkid;
    std::vector< multi_blk_id > m_local_blkids; // Local blk_id for the data
    remote_blk_id m_remote_blkid;               // Corresponding remote blkid for the data
    uint8_t const* m_data;                      // Raw data pointer containing the actual data

    /////////////// Journal/Buf related section /////////////////
    std::variant< std::unique_ptr< uint8_t[] >, raft_buf_ptr_t > m_journal_buf; // Buf for the journal entry
    repl_journal_entry* m_journal_entry{nullptr};                               // pointer to the journal entry
    bool m_is_jentry_localize_pending{false}; // Is the journal entry needs to be localized from remote
    nuraft::ptr< nuraft::log_entry > m_lentry;

    /////////////// Replication state related section /////////////////
    std::atomic< uint32_t > m_state{
        static_cast< uint32_t >(repl_req_state_t::INIT)}; // State of the replication request

    /////////////// Communication packet/builder section /////////////////
    flatbuffers::FlatBufferBuilder m_fb_builder;
    sisl::io_blob_safe m_buf_for_unaligned_data;
    intrusive< sisl::GenericRpcData > m_pushed_data;
    sisl::GenericClientResponse m_fetched_data;
    bool m_enable_push_data{true};
};

//
// Callbacks to be implemented by repl_dev users.
//
class repl_dev_listener {
public:
    virtual ~repl_dev_listener() = default;

    void set_repl_dev(shared< repl_dev > rdev) { m_repl_dev = rdev; }
    shared< repl_dev > device() { return m_repl_dev.lock(); }

    /// @brief Called when the log entry has been committed in the replica set.
    ///
    /// This function is called from a dedicated commit thread which is different from the original thread calling
    /// replica_set::write(). There is only one commit thread, and lsn is guaranteed to be monotonically increasing.
    ///
    /// @param lsn - The log sequence number
    /// @param header - Header originally passed with replica_set::write() api
    /// @param key - Key originally passed with replica_set::write() api
    /// @param blkids - List of independent blkids where data is written to the storage engine.
    /// @param ctx - Context passed as part of the replica_set::write() api
    ///
    virtual void on_commit(int64_t lsn, sisl::blob const& header, sisl::blob const& key,
                           std::vector< multi_blk_id > const& blkids, cintrusive< repl_req_ctx >& ctx) = 0;

    /// @brief periodically called to notify the lastest committed lsn to the listener.
    /// NOTE: this callback will block the thread of flushing the latest committed lsn into repl_dev superblk as DC_LSN,
    /// pls take care if there is any heavy or blocking operation in this callback.
    ///
    /// @param lsn - The lasted committed log sequence number so far
    ///
    virtual void notify_committed_lsn(int64_t lsn) {}

    /// @brief Called when the log entry has been received by the replica dev.
    ///
    /// On recovery, this is called from a random worker thread before the raft server is started. It is
    /// guaranteed to be serialized in log index order.
    ///
    /// On the leader, this is called from the same thread that replica_set::write() was called.
    ///
    /// On the follower, this is called when the follower has received the log entry. It is guaranteed to be serialized
    /// in log sequence order.
    ///
    /// NOTE: Listener can choose to ignore this pre commit, however, typical use case of maintaining this is in-case
    /// replica set needs to support strong consistent reads and follower needs to ignore any keys which are not being
    /// currently in pre-commit, but yet to be committed.
    ///
    /// @param lsn - The log sequence number
    /// @param header - Header originally passed with repl_dev::write() api
    /// @param key - Key originally passed with repl_dev::write() api
    /// @param ctx - Context passed as part of the replica_set::write() api
    virtual bool on_pre_commit(int64_t lsn, const sisl::blob& header, const sisl::blob& key,
                               cintrusive< repl_req_ctx >& ctx) {
        return true;
    }

    /// @brief Called when the log entry has been rolled back by the replica set.
    ///
    /// This function is called on followers only when the log entry is going to be overwritten. This function is called
    /// from a random worker thread, but is guaranteed to be serialized.
    ///
    /// For each log index, it is guaranteed that either on_commit() or on_rollback() is called but not both.
    ///
    /// NOTE: Listener should do the free any resources created as part of pre-commit.
    ///
    /// @param lsn - The log sequence number getting rolled back
    /// @param header - Header originally passed with repl_dev::async_alloc_write() api
    /// @param key - Key originally passed with repl_dev::async_alloc_write() api
    /// @param ctx - Context passed as part of the repl_dev::async_alloc_write() api
    virtual void on_rollback(int64_t lsn, const sisl::blob& header, const sisl::blob& key,
                             cintrusive< repl_req_ctx >& ctx) {}

    /// @brief Called when the config log entry has been rolled back.
    /// @param lsn - The log sequence number getting rolled back
    virtual void on_config_rollback(int64_t lsn) {}

    /// @brief Called when the replDev is created after restart. The consumer is expected to recover all the modules
    /// necessary to replay/commit the logs.
    virtual void on_restart() {}

    /// @brief Called when the async_alloc_write call failed to initiate replication
    ///
    /// Called only on the node which called async_alloc_write
    ///
    ///
    /// NOTE: Listener should do the free any resources created as part of pre-commit.
    ///
    /// @param header - Header originally passed with repl_dev::async_alloc_write() api
    /// @param key - Key originally passed with repl_dev::async_alloc_write() api
    /// @param ctx - Context passed as part of the repl_dev::async_alloc_write() api
    virtual void on_error(ReplServiceError error, const sisl::blob& header, const sisl::blob& key,
                          cintrusive< repl_req_ctx >& ctx) {}

    /// @brief Called when replication module is trying to allocate a block to write the value
    ///
    /// This function can be called both on leader and follower when it is trying to allocate a block to write the
    /// value. Caller is expected to provide hints for allocation based on the header supplied as part of original
    /// write. In cases where caller don't care about the hints can return default blk_alloc_hints.
    ///
    /// @param header Header originally passed with repl_dev::async_alloc_write() api on the leader
    /// @param data_size Size needed to be allocated for
    /// @return Expected to return blk_alloc_hints for this write. If the hints are not available, then return the
    /// error. It is to be noted this method should return error only in very abnornal cases as in some code flow, an
    /// error would result in a crash or stall of the entire commit thread.
    virtual result< blk_alloc_hints > get_blk_alloc_hints(sisl::blob const& header, uint32_t data_size,
                                                          cintrusive< homestore::repl_req_ctx >& hs_ctx) {
        return blk_alloc_hints{};
    }

    /// @brief Called when the repl_dev is being destroyed. The consumer is expected to clean up any related resources.
    /// However, it is expected that this call be idempotent. It is possible in rare scenarios that this can be called
    /// after restart in case crash happened during the destroy.
    virtual void on_destroy(const group_id_t& group_id) {}

    /// @brief Called when start replace member.
    virtual void on_start_replace_member(const std::string& task_id, const replica_member_info& member_out,
                                         const replica_member_info& member_in, trace_id_t tid) {}

    /// @brief Called when complete replace member.
    virtual void on_complete_replace_member(const std::string& task_id, const replica_member_info& member_out,
                                            const replica_member_info& member_in, trace_id_t tid) {}

    /// @brief Called when clean replace member task (rollback).
    virtual void on_clean_replace_member_task(const std::string& task_id, const replica_member_info& member_out,
                                              const replica_member_info& member_in, trace_id_t tid) {}

    /// @brief Called when remove a member.
    virtual void on_remove_member(const replica_id_t& member, trace_id_t tid) {}

    /// @brief Called when the snapshot is being created by nuraft
    virtual async_status create_snapshot(shared< snapshot_context > context) { co_return ok(); }

    /// @brief Called when nuraft does the baseline resync and in the end apply snapshot.
    virtual bool apply_snapshot(shared< snapshot_context > context) { return true; }

    /// @brief Get the last snapshot saved.
    virtual shared< snapshot_context > last_snapshot() { return nullptr; }

    /// @brief Called on the leader side when the follower wants to do baseline resync and leader
    /// uses offset given by the follower to the know the current state of the follower.
    /// Leader sends the snapshot data to the follower in batch. This callback is called multiple
    /// times on the leader till all the data is transferred to the follower. is_last_obj in
    /// snapshot_obj will be true once all the data has been trasnferred. After this the raft on
    /// the follower side can do the incremental resync.
    virtual int read_snapshot_obj(shared< snapshot_context > context, shared< snapshot_obj > snp_obj) { return 0; }

    /// @brief Called on the follower when the leader sends the data during the baseline resyc.
    /// is_last_obj in in snapshot_obj will be true once all the data has been transfered.
    /// After this the raft on the follower side can do the incremental resync.
    virtual void write_snapshot_obj(shared< snapshot_context > context, shared< snapshot_obj > snp_obj) {}

    /// @brief Free up user-defined context inside the snapshot_obj that is allocated during read_snapshot_obj.
    virtual void free_user_snp_ctx(void*& user_snp_ctx) {}

    /// @brief ask upper layer to decide which data should be returned.
    // @param header - header of the log entry.
    // @param blkid - original blkid of the log entry
    // @param sgs - sgs to be filled with data
    // @param lsn - lsn of the log entry
    virtual sisl::async::task< iomgr::io_result > on_fetch_data(const int64_t lsn, const sisl::blob& header,
                                                                const multi_blk_id& blkid, sisl::sg_list& sgs) {
        // default implementation is reading by blkid directly
        co_return co_await data_service().async_read(blkid, sgs, sgs.size);
    }

    /// @brief ask upper layer to handle no_space_left event
    // @param lsn - on which repl_lsn no_space_left happened
    // @param header - on which header no_space_left happened when trying to allocate blk
    virtual void on_no_space_left(repl_lsn_t lsn, sisl::blob const& header) {}

    /// @brief when restart, after all the logs are replayed and before joining raft group, notify the upper layer
    virtual void on_log_replay_done(const group_id_t& group_id) {};

    virtual void on_become_leader(const group_id_t& group_id) {};

    virtual void on_become_follower(const group_id_t& group_id) {};

private:
    std::weak_ptr< repl_dev > m_repl_dev;
};

class repl_dev {
public:
    repl_dev() = default;
    virtual ~repl_dev() { detach_listener(); }

    /// @brief Allocates blkids from the storage engine to write the value into. Storage
    /// engine returns a blkid_list in cases where single contiguous blocks are not
    /// available.
    ///
    /// @param data_size - Size of the data.
    /// @param hints - Specify block allocation hints.
    /// @param out_blkids - List of bilkid's which may not be contiguous.
    virtual status alloc_blks(uint32_t data_size, const blk_alloc_hints& hints,
                              std::vector< multi_blk_id >& out_blkids) = 0;

    /// @brief  Write data locally using the specified blkid's. Data is split across the blkids.
    /// @param blkids - List of blkid's where data will be written.
    /// @param value - vector of io buffers that contain value for the key.
    /// @param batch - Optional batch token from data_service().begin_batch(); pass `&batch` to accumulate this write
    /// into that batch (the token submits on destruction).
    /// @return A Future with std::error_code to notify if it has successfully write the data or any error code in case
    /// of failure
    virtual sisl::async::task< iomgr::io_result > async_write(const std::vector< multi_blk_id >& blkids,
                                                              sisl::sg_list const& value, io_batch* batch = nullptr,
                                                              trace_id_t tid = 0) = 0;

    /// @brief Creates a log/journal entry with <header, key, blkid> and calls the on_commit listener callback.
    /// @param blkids - List of blkid's where data was written.
    /// @param header - Blob representing the header (it is opaque and will be copied
    /// as-is to the journal entry)
    /// @param key - Blob representing the key (it is opaque and will be copied as-is to
    /// the journal entry).
    /// @param data_size - Size of the data.
    /// @param ctx - User supplied context which will be passed to listener callbacks
    virtual void async_write_journal(const std::vector< multi_blk_id >& blkids, sisl::blob const& header,
                                     sisl::blob const& key, uint32_t data_size, repl_req_ptr_t ctx,
                                     trace_id_t tid = 0) = 0;

    /// @brief Replicate the data to the replica set. This method goes through the
    /// following steps:
    /// Step 1: Allocates blkid from the storage engine to write the value into. Storage
    /// engine returns a blkid_list in cases where single contiguous blocks are not
    /// available. For convenience, the comment will continue to refer blkid_list as blkids.
    /// Step 2: Uses data channel to send the <blkids, value> to all replicas
    /// Step 3: Creates a log/journal entry with <header, key, blkid> and calls nuraft to
    /// append the entry and replicate using nuraft channel (also called header_channel).
    /// Step 4: Writes the data into the allocated blk_id
    ///
    /// @param header - Blob representing the header (it is opaque and will be copied
    /// as-is to the journal entry)
    /// @param key - Blob representing the key (it is opaque and will be copied as-is to
    /// the journal entry). We are tracking this seperately to support consistent read use
    /// cases
    /// @param value - vector of io buffers that contain value for the key. It is an optional field and if the value
    /// list size is 0, then only key is written to replicadev without data.
    /// @param ctx - User supplied context which will be passed to listener callbacks
    /// @param batch - Optional batch token from data_service().begin_batch(); pass `&batch` to accumulate this write
    /// into that batch (the token submits on destruction).
    virtual void async_alloc_write(sisl::blob const& header, sisl::blob const& key, sisl::sg_list const& value,
                                   repl_req_ptr_t ctx, io_batch* batch = nullptr, trace_id_t tid = 0) = 0;

    /// @brief Replicates an opaque message through the group's RAFT log. Every member, the proposer included,
    /// receives it as the header in on_pre_commit/on_commit/on_rollback, with an empty key and a ctx whose op_code()
    /// is HS_APP_CTRL. ctx->is_proposer() is false on every member, so identify your own entries from msg.
    ///
    /// OK means committed when this member is the leader, and accepted by the leader when the entry was forwarded
    /// (repl_application::need_auto_forwarding); a forwarded entry can still be lost if that leader fails before
    /// committing it.
    /// Keep fewer than 10 forwarded calls in flight per group on a member: NuRaft queues the rest and drops the
    /// queue without a result on shutdown.
    /// On the leader the call blocks for one log flush, so call it from a control thread, not an iomgr reactor, and
    /// never wait for it inside a listener callback.
    /// The awaiting caller resumes on NuRaft's commit thread (leader) or forwarding reply thread (follower); hand any
    /// blocking work off to another thread.
    ///
    /// @param msg - Copied into the journal entry before this call returns
    /// @return NOT_LEADER on a follower without forwarding. NOT_IMPLEMENTED, STOPPING and SERVER_IS_LEAVING are final
    /// for this repl_dev. Other errors may be retried, but an entry that returned an error can still commit, so a
    /// retried msg must be idempotent or carry an id the application deduplicates on.
    virtual async_status propose([[maybe_unused]] sisl::blob const& msg, [[maybe_unused]] trace_id_t tid = 0) {
        co_return std::unexpected(make_error_condition(ReplServiceError::NOT_IMPLEMENTED));
    }

    /// @brief Reads the data and returns a future to continue on
    /// @param bid Block id to read
    /// @param sgs Scatter gather buffer list to which blkids are to be read into
    /// @param size Total size of the data read
    /// @param batch - Optional batch token from data_service().begin_batch(); pass `&batch` to accumulate this read
    /// into that batch (the token submits on destruction).
    /// @return A Future with std::error_code to notify if it has successfully read the data or any error code in case
    /// of failure
    virtual sisl::async::task< iomgr::io_result > async_read(multi_blk_id const& blkid, sisl::sg_list& sgs,
                                                             uint32_t size, io_batch* batch = nullptr,
                                                             trace_id_t tid = 0) = 0;

    /// @brief After data is replicated and on_commit to the listener is called. the blkids can be freed.
    ///
    /// @param lsn - LSN of the old blkids that is being freed
    /// @param blkids - blkids to be freed.
    virtual sisl::async::task< iomgr::io_result > async_free_blks(int64_t lsn, multi_blk_id const& blkid,
                                                                  trace_id_t tid = 0) = 0;

    /// @brief Try to switch the current replica where this method called to become a leader.
    /// @return True if it is successful, false otherwise.
    virtual async_status become_leader() = 0;

    /// @brief Checks if this replica is the leader in this repl_dev
    /// @return true or false
    virtual bool is_leader() const = 0;

    /// @brief get the leader replica_id of given group
    virtual replica_id_t get_leader_id() const = 0;

    /// @brief get replication status. If called on follower member
    /// this API can return empty result.
    virtual std::vector< peer_info > get_replication_status() const = 0;

    /// @brief Get all members in the replication quorum
    /// @return List of replica IDs that are part of the replication group
    virtual std::vector< replica_id_t > get_replication_quorum() = 0;

    /// @brief Gets the group_id this repldev is working for
    /// @return group_id
    virtual group_id_t group_id() const = 0;

    /// @brief request leadership if it should be the leader but not, yield leadership if it is leader but should not be
    virtual void reconcile_leader() = 0;

    /// @brief Yield current leadership and becomes a follower.
    /// this API call nuraft yield_leadership directly
    virtual void yield_leadership(bool immediate_yield, replica_id_t candidate) = 0;

    /// @brief Sets a custom name for the repldev. Users can assign a meaningful name to the repldev for easy debugging.
    virtual void set_custom_rdev_name(std::string const& name) = 0;

    /// @brief Gets the block size with which IO will happen on this device
    /// @return Block size
    virtual uint32_t get_blk_size() const = 0;

    /// @brief Gets the current custom commit quorum size. Returns 0 if not customized (majority-based).
    /// @return custom commit quorum size, or 0 if using default majority
    virtual uint32_t get_custom_commit_quorum() const = 0;

    /// @brief Gets the last commit lsn of this repldev
    /// @return last_commit_lsn
    virtual repl_lsn_t get_last_commit_lsn() const = 0;

    /// @brief Gets the repl lsn of the last log in log store
    /// @return last_append_repl_lsn
    virtual repl_lsn_t get_last_append_lsn() = 0;

    /// @brief if this replica is ready for accepting client IO.
    /// @return true if ready, false otherwise
    virtual bool is_ready_for_traffic() const = 0;

    /// @brief Set the stage of this repl dev, this helps user to set unready state when the condition is not met(e.g.
    /// disk is unhealthy) and vice versa which supports to run in degrade mode.
    virtual void set_stage(repl_dev_stage_t stage) = 0;

    /// @brief Get the stage of this repl dev.
    /// @return current stage of this repl dev.
    virtual repl_dev_stage_t get_stage() const = 0;

    /// @brief Clean up resources on this repl dev.
    virtual void purge() = 0;

    /// @brief Pause repl dev state machine, timeout is in milliseconds.
    virtual void pause_state_machine(size_t timeout) = 0;

    /// @brief Resume repl dev state machine.
    virtual void resume_state_machine() = 0;

    /// @brief Check if the state machine is paused.
    virtual bool is_state_machine_paused() = 0;

    virtual std::shared_ptr< snapshot_context > deserialize_snapshot_context(sisl::io_blob_safe& snp_ctx) = 0;

    virtual void attach_listener(shared< repl_dev_listener > listener) { m_listener = std::move(listener); }

    virtual void detach_listener() {
        if (m_listener) {
            m_listener->set_repl_dev(nullptr);
            m_listener.reset();
        }
    }

    virtual void reset_latch_lsn() { return; }

    virtual void flush_durable_commit_lsn() {}

    virtual shared< repl_dev_listener > get_listener() { return m_listener; }

    // we have no shutdown for repl_dev, since shutdown repl_dev is done by repl_service
    void stop() {
        start_stopping();
        for (uint64_t waited_sec{0};; ++waited_sec) {
            auto pending_request_num = get_pending_request_num();
            if (!pending_request_num) break;

            // No deadline: callers free resources (e.g. the raft server in leave_group()) that in-flight requests
            // still use. Report instead, so a leaked count shows up in the logs rather than as a silent hang.
            if (waited_sec && (waited_sec % 30 == 0)) {
                LOGWARNMOD(replication, "repl_dev group_id={} still waiting for {} pending requests after {} sec",
                           boost::uuids::to_string(group_id()), pending_request_num, waited_sec);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
        }
    }

    // complete all the requests that are in progress and start refusing new reqs
    virtual void quiesce_reqs() = 0;

    // start accepting new reqs
    virtual void resume_accepting_reqs() = 0;

    // clear reqs that has allocated blks on the given chunk.
    virtual void clear_chunk_req(chunk_num_t chunk_id) = 0;

    // create a snapshot manually and try to compact logs upto compact_lsn
    virtual void trigger_snapshot_creation(repl_lsn_t compact_lsn, bool wait_for_commit) = 0;

    // On a follower: asks the leader for its last snapshot, though this member's log may be current. The member denies
    // appends from then on, telling the leader it is receiving a snapshot; the leader then sends the last one it has,
    // and the member takes appends again once it installed it. nuraft sends a snapshot only if it covers the member's
    // last log index, and the member installs only one above its commit: the leader takes one after the request
    // (trigger_snapshot_creation()) once something committed since, and until then logs that it has none to send.
    // For a state machine whose state lives partly outside the log and fell behind it. Persisted: a restart before the
    // snapshot arrives asks again. On install the member's commit moves up to the snapshot's index, and the entries
    // after it follow as appends do. False on the leader, or where unsupported.
    virtual bool request_snapshot() { return false; }

    // Whether this member denies appends until a snapshot is installed: it asked for one (request_snapshot()), or one
    // is being sent to it. Persisted, so it holds across a restart until nuraft installs a snapshot. False where
    // unsupported.
    virtual bool is_receiving_snapshot() { return false; }

    // add a data rpc service named request_name with request_handler
    virtual bool add_data_rpc_service(std::string const& request_name,
                                      data_service_request_handler_t const& request_handler) = 0;

    // send a unidirectional data rpc to dest with request_name and cli_buf
    virtual NullDataRpcAsyncResult data_request_unidirectional(repl_dest_t const& dest, std::string const& request_name,
                                                               sisl::io_blob_list_t const& cli_buf) = 0;

    // send a bidirectional data rpc to dest with request_name and cli_buf
    virtual DataRpcAsyncResult< sisl::GenericClientResponse >
    data_request_bidirectional(repl_dest_t const& dest, std::string const& request_name,
                               sisl::io_blob_list_t const& cli_buf) = 0;

protected:
    shared< repl_dev_listener > m_listener;

    // graceful shutdown related
protected:
    std::atomic_bool m_stopping{false};
    mutable std::atomic_uint64_t pending_request_num{0};

    bool is_stopping() const { return m_stopping.load(); }
    void start_stopping() { m_stopping = true; }

    uint64_t get_pending_request_num() const { return pending_request_num.load(); }

    void incr_pending_request_num() const { pending_request_num++; }
    void decr_pending_request_num() const { pending_request_num--; }
};

} // namespace homestore

template <>
struct fmt::formatter< homestore::repl_key > : fmt::formatter< std::string > {
    auto format(const homestore::repl_key& a, format_context& ctx) const {
        return fmt::formatter< std::string >::format(a.to_string(), ctx);
    }
};
