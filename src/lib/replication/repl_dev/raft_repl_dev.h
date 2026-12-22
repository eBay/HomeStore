#pragma once

#include <string>
#include <shared_mutex>
#include <boost/unordered/concurrent_flat_map.hpp>

#include <libnuraft/ptr.hxx>
#include <nuraft_mesg/nuraft_mesg.hpp>
#include <nuraft_mesg/mesg_state_mgr.hpp>
#include <sisl/fds/buffer.hpp>
#include <sisl/fds/utils.hpp>
#include <homestore/replication/repl_dev.hpp>
#include <homestore/superblk_handler.hpp>
#include <homestore/logstore/log_store.hpp>
#include "replication/repl_dev/common.h"
#include "replication/repl_dev/raft_state_machine.h"
#include "replication/log_store/repl_log_store.h"

namespace homestore {

static constexpr uint64_t max_replace_member_task_id_len = 64;

struct replace_member_task_superblk {
    char task_id[max_replace_member_task_id_len];
    replica_id_t replica_out;
    replica_id_t replica_in;
};

#pragma pack(1)
struct raft_repl_dev_superblk : public repl_dev_superblk {
    static constexpr uint32_t RAFT_REPL_DEV_SB_VERSION = 1;

    uint32_t raft_sb_version{RAFT_REPL_DEV_SB_VERSION};
    logstore_id_t free_blks_journal_id; // Logstore id for storing free blkid records
    uint8_t is_timeline_consistent; // Flag to indicate whether the recovery of followers need to be timeline consistent
    uint64_t last_applied_dsn;      // Last applied data sequence number
    uint8_t destroy_pending;        // Flag to indicate whether the group is in destroy pending state
    repl_lsn_t last_snapshot_lsn;   // Last snapshot LSN follower received from leader
    replace_member_task_superblk replace_member_task; // Replace members task, used to track the replace member status

    uint32_t get_raft_sb_version() const { return raft_sb_version; }
};
#pragma pack()

using raft_buf_ptr_t = nuraft::ptr< nuraft::buffer >;
using raft_cluster_config_ptr_t = nuraft::ptr< nuraft::cluster_config >;

struct replace_member_ctx {
    char task_id[max_replace_member_task_id_len];
    replica_member_info replica_out;
    replica_member_info replica_in;

    replace_member_ctx() = default;
    replace_member_ctx(const std::string& id, const replica_member_info& out, const replica_member_info& in) {
        auto len = std::min(id.length(), max_replace_member_task_id_len - 1);
        std::strncpy(task_id, id.c_str(), len);
        task_id[len] = '\0';
        replica_out = out;
        replica_in = in;
    }
};

struct truncate_ctx {
    repl_lsn_t truncation_upper_limit = 0;

    truncate_ctx() = default;
    explicit truncate_ctx(repl_lsn_t limit) : truncation_upper_limit(limit) {}
};

class RaftReplDevMetrics : public sisl::MetricsGroup {
public:
    explicit RaftReplDevMetrics(const char* inst_name) : sisl::MetricsGroup("RaftReplDev", inst_name) {
        REGISTER_COUNTER(read_err_cnt, "total read error count", "read_err_cnt", {"op", "read"});
        REGISTER_COUNTER(write_err_cnt, "total write error count", "write_err_cnt", {"op", "write"});
        REGISTER_COUNTER(fetch_err_cnt, "total fetch data error count", "fetch_err_cnt", {"op", "fetch"});

        REGISTER_COUNTER(fetch_rreq_cnt, "total fetch data count", "fetch_data_req_cnt", {"op", "fetch"});
        REGISTER_COUNTER(fetch_total_blk_size, "total fetch data blocks size", "fetch_total_blk_size", {"op", "fetch"});
        REGISTER_COUNTER(fetch_total_entries_cnt, "total fetch total entries count", "fetch_total_entries_cnt",
                         {"op", "fetch"});

        // TODO: do we want to put this under _PRERELEASE only?
        REGISTER_COUNTER(total_read_cnt, "total write count", "total_write_cnt", {"op", "read"}); // placeholder
        REGISTER_COUNTER(total_write_cnt, "total read count", "total_read_cnt", {"op", "write"});
        REGISTER_COUNTER(outstanding_data_read_cnt, "Total data outstanding read cnt",
                         sisl::_publish_as::publish_as_gauge); // placeholder
        REGISTER_COUNTER(outstanding_data_write_cnt, "Total data outstanding write cnt",
                         sisl::_publish_as::publish_as_gauge);
        REGISTER_COUNTER(outstanding_data_fetch_cnt, "Total data outstanding fetch cnt",
                         sisl::_publish_as::publish_as_gauge);

        // leader: data write latency;
        // follower: from rreq push data received to data write completion;
        REGISTER_HISTOGRAM(rreq_data_write_latency_us, "rreq data write latency in us", "rreq_data_op_latency",
                           {"op", "write"}, HistogramBucketsType(OpLatecyBuckets));
        REGISTER_HISTOGRAM_WITH_CARDINALITY_REDUCTION(rreq_push_data_latency_us, "rreq data write latency in us",
                                                      "rreq_data_op_latency", {"op", "push"},
                                                      HistogramBucketsType(OpLatecyBuckets));
        // latency from follower->originator->follower, not including actual data write on follower;
        REGISTER_HISTOGRAM(rreq_data_fetch_latency_us, "rreq data fetch latency in us", "rreq_data_op_latency",
                           {"op", "fetch"}, HistogramBucketsType(OpLatecyBuckets));

        /* from rreq creation to data ops completion */
        REGISTER_HISTOGRAM(rreq_total_data_write_latency_us, "rreq data write latency in us", "rdev_data_op_latency",
                           {"op", "write"}, HistogramBucketsType(OpLatecyBuckets));

        REGISTER_HISTOGRAM_WITH_CARDINALITY_REDUCTION(rreq_pieces_per_write, "Number of individual pieces per write",
                                                      HistogramBucketsType(SteppedUpto32Buckets));

        // In the identical layout chunk, the blk num of the follower and leader is expected to be the same.
        // However, due to the concurrency between the data channel and the raft channel, there might be some
        // allocation differences on the same lsn. When a leader switch occurs, these differences could become garbage.
        // This metric can partially reflect the potential amount of garbage.
        REGISTER_HISTOGRAM_WITH_CARDINALITY_REDUCTION(blk_diff_with_proposer,
                                                      "allocated blk num diff on the same lsn with proposer "
                                                      "when chunk usage >= 0.9",
                                                      HistogramBucketsType(ExponentialOfTwoBuckets));

        // Raft channel metrics
        REGISTER_HISTOGRAM_WITH_CARDINALITY_REDUCTION(
            raft_end_of_append_batch_latency_us, "Raft end_of_append_batch latency in us",
            "raft_logstore_append_latency", {"op", "end_of_append_batch"}, HistogramBucketsType(OpLatecyBuckets));
        REGISTER_HISTOGRAM_WITH_CARDINALITY_REDUCTION(data_channel_wait_latency_us, "Data channel wait latency in us",
                                                      "raft_logstore_append_latency", {"op", "wait_for_data"},
                                                      HistogramBucketsType(OpLatecyBuckets));

        register_me_to_farm();
    }

    RaftReplDevMetrics(const RaftReplDevMetrics&) = delete;
    RaftReplDevMetrics(RaftReplDevMetrics&&) noexcept = delete;
    RaftReplDevMetrics& operator=(const RaftReplDevMetrics&) = delete;
    RaftReplDevMetrics& operator=(RaftReplDevMetrics&&) noexcept = delete;
    ~RaftReplDevMetrics() { deregister_me_from_farm(); }
};

class RaftReplService;
class CP;
struct ReplDevCPContext {
    repl_lsn_t cp_lsn;
    repl_lsn_t compacted_to_lsn;
    uint64_t last_applied_dsn;
};

class nuraft_snapshot_context : public snapshot_context {
public:
    nuraft_snapshot_context(nuraft::snapshot& snp) : snapshot_context(snp.get_last_log_idx()) {
        auto snp_buf = snp.serialize();
        snapshot_ = nuraft::snapshot::deserialize(*snp_buf);
    }

    nuraft_snapshot_context(sisl::io_blob_safe const& snp_ctx) : snapshot_context(0) { deserialize(snp_ctx); }

    sisl::io_blob_safe serialize() override {
        // Dump the context from nuraft buffer to the io blob.
        auto snp_buf = snapshot_->serialize();
        sisl::io_blob_safe blob{uint32_cast(snp_buf->size())};
        std::memcpy(blob.bytes(), snp_buf->data_begin(), snp_buf->size());
        return blob;
    }

    void deserialize(const sisl::io_blob_safe& snp_ctx) {
        // Load the context from the io blob to nuraft buffer.
        auto snp_buf = nuraft::buffer::alloc(snp_ctx.size());
        snp_buf->put_raw(snp_ctx.cbytes(), snp_ctx.size());
        snp_buf->pos(0);
        snapshot_ = nuraft::snapshot::deserialize(*snp_buf);
        lsn_ = snapshot_->get_last_log_idx();
    }

    nuraft::ptr< nuraft::snapshot > nuraft_snapshot() { return snapshot_; }

private:
    nuraft::ptr< nuraft::snapshot > snapshot_;
};

class RaftReplDev : public repl_dev,
                    public nuraft_mesg::mesg_state_mgr,
                    public std::enable_shared_from_this< RaftReplDev > {
private:
    shared< RaftStateMachine > m_state_machine;
    RaftReplService& m_repl_svc;
    boost::concurrent_flat_map< repl_key, repl_req_ptr_t, repl_key::Hasher > m_repl_key_req_map;
    nuraft_mesg::manager& m_msg_mgr;
    group_id_t m_group_id;      // Replication Group id
    std::string m_rdev_name;    // Short name for the group for easy debugging
    std::string m_identify_str; // combination of rdev_name:group_id
    replica_id_t m_my_repl_id;  // This replica's uuid
    int32_t m_raft_server_id;   // Server ID used by raft (unique within raft group)
    shared< ReplLogStore > m_data_journal;
    shared< home_log_store > m_free_blks_journal;
    sisl::urcu_scoped_ptr< repl_dev_stage_t > m_stage;

    std::mutex m_config_mtx;
    // The state nuraft reads at its start (read_state()) and keeps: request_snapshot() sets it. Under m_config_mtx.
    nuraft::ptr< nuraft::srv_state > m_raft_state;
    superblk< raft_repl_dev_superblk > m_rd_sb; // Superblk where we store the state machine etc
    json_superblk m_raft_config_sb;             // Raft Context and Config data information stored
    mutable std::shared_mutex m_sb_lock;        // Lock to protect staged sb and persisting sb
    raft_repl_dev_superblk m_sb_in_mem;         // Cached version which is used to read and for staging

    std::atomic< repl_lsn_t > m_commit_upto_lsn{0}; // LSN which was lastly committed, to track flushes
    std::atomic< repl_lsn_t > m_compact_lsn{0};     // LSN upto which it was compacted, it is used to track where to
    // The `traffic_ready_lsn` variable holds the Log Sequence Number (LSN) up to which
    // the state machine should committed to before accepting traffic. This threshold ensures that
    // all potential committed log be committed before handling incoming requests.
    std::atomic< repl_lsn_t > m_traffic_ready_lsn{0};
    std::atomic< repl_lsn_t > m_truncation_upper_limit{0}; // LSN upto which it can truncate the logs in log store

    std::mutex m_sb_mtx; // Lock to protect the repl dev superblock

    repl_lsn_t m_last_flushed_cp_lsn{0};      // LSN upto which it was flushed to persistent store at the checkpoint
    repl_lsn_t m_last_flushed_compact_lsn{0}; // LSN upto which it was compacted at the checkpoint
    iomgr::timer_handle_t m_sb_flush_timer_hdl;

    std::atomic< uint64_t > m_next_dsn{0}; // Data Sequence Number that will keep incrementing for each data entry

    iomgr::timer_handle_t m_wait_data_timer_hdl{
        iomgr::timer_handle_t{}}; // non-recurring timer doesn't need to be cancelled on shutdown;
    Clock::time_point m_destroyed_time;
    sisl::async::value_awaitable< ReplServiceError > m_destroy_promise;
    RaftReplDevMetrics m_metrics;

    static std::atomic< uint64_t > s_next_group_ordinal;
    bool m_log_store_replay_done{false};

    // pending create requests, including both raft and data channel
    std::atomic_uint64_t m_pending_init_req_num;
    std::atomic< bool > m_in_quiescence;
    // we can only accept lsn that smaller than latch_lsn
    std::atomic< int64_t > m_latch_lsn{INT64_MAX};

public:
    friend class RaftStateMachine;

    RaftReplDev(RaftReplService& svc, superblk< raft_repl_dev_superblk >&& rd_sb, bool load_existing);
    virtual ~RaftReplDev() = default;

    bool bind_data_service();
    bool join_group();
    async_status start_replace_member(std::string& task_id, const replica_member_info& member_out,
                                      const replica_member_info& member_in, uint32_t commit_quorum = 0,
                                      uint64_t trace_id = 0);
    async_status complete_replace_member(std::string& task_id, const replica_member_info& member_out,
                                         const replica_member_info& member_in, uint32_t commit_quorum = 0,
                                         uint64_t trace_id = 0);
    ReplaceMemberStatus get_replace_member_status(std::string& task_id, const replica_member_info& member_out,
                                                  const replica_member_info& member_in,
                                                  const std::vector< replica_member_info >& others,
                                                  uint64_t trace_id = 0);
    async_status flip_learner_flag(const replica_member_info& member, bool target, uint32_t commit_quorum,
                                   bool wait_and_verify = true, uint64_t trace_id = 0);
    async_status remove_member(const replica_id_t& member, uint32_t commit_quorum, bool wait_and_verify,
                               uint64_t trace_id = 0);
    async_status clean_replace_member_task(const std::string& task_id, uint32_t commit_quorum, uint64_t trace_id = 0);
    ReplServiceError do_add_member(const replica_member_info& member, uint64_t trace_id = 0);
    ReplServiceError do_remove_member(const replica_id_t& member, bool wait_and_verify = true, uint64_t trace_id = 0);
    ReplServiceError do_flip_learner(const replica_member_info& member, bool target, bool wait_and_verify,
                                     uint64_t trace_id = 0);
    ReplServiceError set_priority(const replica_id_t& member, int32_t priority, uint64_t trace_id = 0);
    nuraft::cmd_result_code retry_when_config_changing(const std::function< nuraft::cmd_result_code() >& func,
                                                       uint64_t trace_id = 0);
    bool wait_and_check(const std::function< bool() >& check_func, uint32_t timeout_ms, uint32_t interval_ms = 100);

    result< replace_member_task > get_ongoing_replace_member_task(uint64_t trace_id = 0) const;
    std::string get_replace_member_task_id() const { return {m_rd_sb->replace_member_task.task_id}; }

    sisl::async::task< ReplServiceError > destroy_group();

    //////////////// All repl_dev overrides/implementation ///////////////////////
    virtual status alloc_blks(uint32_t size, const blk_alloc_hints& hints,
                              std::vector< multi_blk_id >& out_blkids) override {
        RD_REL_ASSERT(false, "NOT SUPPORTED");
        return std::unexpected(std::make_error_condition(std::errc::operation_not_supported));
    }
    virtual sisl::async::task< iomgr::io_result > async_write(const std::vector< multi_blk_id >& blkids,
                                                              sisl::sg_list const& value, io_batch* batch = nullptr,
                                                              trace_id_t tid = 0) override {
        RD_REL_ASSERT(false, "NOT SUPPORTED");
        co_return std::unexpected(std::make_error_condition(std::errc::operation_not_supported));
    }

    virtual void async_write_journal(const std::vector< multi_blk_id >& blkids, sisl::blob const& header,
                                     sisl::blob const& key, uint32_t data_size, repl_req_ptr_t ctx,
                                     trace_id_t tid = 0) override {
        RD_REL_ASSERT(false, "NOT SUPPORTED");
    }

    void async_alloc_write(sisl::blob const& header, sisl::blob const& key, sisl::sg_list const& value,
                           repl_req_ptr_t ctx, io_batch* batch = nullptr, trace_id_t tid = 0) override;
    async_status propose(sisl::blob const& msg, trace_id_t tid = 0) override;
    sisl::async::task< iomgr::io_result > async_read(multi_blk_id const& blkid, sisl::sg_list& sgs, uint32_t size,
                                                     io_batch* batch = nullptr, trace_id_t tid = 0) override;
    sisl::async::task< iomgr::io_result > async_free_blks(int64_t lsn, multi_blk_id const& blkid,
                                                          trace_id_t tid = 0) override;
    async_status become_leader() override;
    bool is_leader() const override;
    // With auto forwarding, keeps HomeStore's own proposals and membership changes leader-only.
    bool rejects_forwardable_request() const;
    replica_id_t get_leader_id() const override;
    std::vector< peer_info > get_replication_status() const override;
    std::vector< replica_id_t > get_replication_quorum() override;
    std::set< replica_id_t > get_active_peers() const;
    static uint64_t peer_response_limit_us();
    group_id_t group_id() const override { return m_group_id; }
    void reconcile_leader() override;
    void yield_leadership(bool immediate_yield, replica_id_t candidate) override;
    void set_custom_rdev_name(std::string const& name) override {
        RD_LOGI(NO_TRACE_ID, "Resetting repl dev name from {} to {}", m_rdev_name, name);
        m_rdev_name = name;
        m_identify_str = name + ":" + group_id_str();
        m_rd_sb->set_rdev_name(m_rdev_name);
    }
    std::string group_id_str() const { return boost::uuids::to_string(m_group_id); }
    std::string rdev_name() const { return m_rd_sb->rdev_name; };
    std::string identify_str() const { return m_identify_str; };
    std::string my_replica_id_str() const { return boost::uuids::to_string(m_my_repl_id); }
    uint32_t get_blk_size() const override;
    repl_lsn_t get_last_commit_lsn() const override { return m_commit_upto_lsn.load(); }
    void set_last_commit_lsn(repl_lsn_t lsn) { m_commit_upto_lsn.store(lsn); }
    repl_lsn_t get_last_append_lsn() override { return raft_server()->get_last_log_idx(); }
    repl_lsn_t get_truncation_upper_limit() const { return m_truncation_upper_limit.load(); }
    bool is_destroy_pending() const;
    bool is_destroyed() const;
    void set_stage(repl_dev_stage_t stage);
    repl_dev_stage_t get_stage() const;
    uint32_t get_quorum_for_commit() const;
    uint32_t get_custom_commit_quorum() const override;

    Clock::time_point destroyed_time() const { return m_destroyed_time; }
    bool is_ready_for_traffic() const override;
    // purge all resources (e.g., logs in logstore) is a very dangerous operation, it is not supported yet.
    void purge() override { RD_REL_ASSERT(false, "NOT SUPPORTED YET"); }
    void pause_state_machine(size_t timeout) override;
    void resume_state_machine() override;
    bool is_state_machine_paused() override;

    bool add_data_rpc_service(std::string const& request_name,
                              data_service_request_handler_t const& request_handler) override;
    NullDataRpcAsyncResult data_request_unidirectional(repl_dest_t const& dest, std::string const& request_name,
                                                       sisl::io_blob_list_t const& cli_buf) override;
    DataRpcAsyncResult< sisl::GenericClientResponse >
    data_request_bidirectional(repl_dest_t const& dest, std::string const& request_name,
                               sisl::io_blob_list_t const& cli_buf) override;

    std::shared_ptr< snapshot_context > deserialize_snapshot_context(sisl::io_blob_safe& snp_ctx) override {
        return std::make_shared< nuraft_snapshot_context >(snp_ctx);
    }

    //////////////// Accessor/shortcut methods ///////////////////////
    nuraft_mesg::repl_service_ctx* group_msg_service();

    nuraft::raft_server* raft_server();
    RaftReplDevMetrics& metrics() { return m_metrics; }

    //////////////// Methods needed for other Raft classes to access /////////////////
    void use_config(json_superblk raft_config_sb);
    void handle_commit(repl_req_ptr_t rreq, bool recovery = false);
    void handle_config_commit(const repl_lsn_t lsn, raft_cluster_config_ptr_t& new_conf);
    void handle_rollback(repl_req_ptr_t rreq);
    void handle_config_rollback(const repl_lsn_t lsn, raft_cluster_config_ptr_t& old_conf);
    repl_req_ptr_t repl_key_to_req(repl_key const& rkey) const;
    repl_req_ptr_t applier_create_req(repl_key const& rkey, journal_type_t code, sisl::blob const& user_header,
                                      sisl::blob const& key, uint32_t data_size, bool is_data_channel,
                                      int64_t lsn = -1 /*init lsn*/);
    repl_req_ptr_t applier_create_app_ctrl_req(repl_key const& rkey, raft_buf_ptr_t const& journal_buf);
    sisl::async::task< void > notify_after_data_written(std::vector< repl_req_ptr_t >* rreqs);
    void check_and_fetch_remote_data(std::vector< repl_req_ptr_t > rreqs);
    void cp_flush(CP* cp, cshared< ReplDevCPContext > ctx);
    cshared< ReplDevCPContext > get_cp_ctx(CP* cp);
    void cp_cleanup(CP* cp);
    void become_ready();

    void become_leader_cb();

    void become_follower_cb() {
        m_traffic_ready_lsn.store(0);
        RD_LOGD(NO_TRACE_ID, "become_follower_cb called!");
        m_listener->on_become_follower(m_group_id);
    }

    /// @brief This method is called when the data journal is compacted
    ///
    /// @param upto_lsn : LSN upto which the data journal was compacted
    void on_compact(repl_lsn_t upto_lsn) { m_compact_lsn.store(upto_lsn); }

    /**
     * \brief Handles the creation of a snapshot.
     *
     * This function is called when a snapshot needs to be created in the replication process.
     * It takes a reference to a `nuraft::snapshot` object and a handler for the asynchronous result.
     * The handler will be called when the snapshot creation is completed.
     *
     * \param s The snapshot object to be created.
     * \param when_done The handler to be called when the snapshot creation is completed.
     */
    void on_create_snapshot(nuraft::snapshot& s, nuraft::async_result< bool >::handler_type& when_done);

    /**
     * \brief  Manually create a snapshot, the snapshot will be created directly based on the latest committed log
     * index.
     *
     * This function is called when we want to create a snapshot and compact the log store manually.
     * it provides an optional compact lsn for the log store, which is useful in scenarios like
     * the truncation upper limit is reset due to restart (it is a in-memory param) and the previous auto background
     * compact was skipped because of the truncation upper limit is zero.
     *
     * \param compact_lsn The specific truncation upper limit for the log store.
     * \param wait_for_commit Whether to wait for the committed lsn to reach the compact_lsn before creating the
     * snapshot.
     *
     * \note This function will trigger cp_flush before creating snapshot and after compaction to make sure the logs was
     * compacted and change has been persisted, which might take some time.
     */
    void trigger_snapshot_creation(repl_lsn_t compact_lsn, bool wait_for_commit) override;

    bool request_snapshot() override;
    bool is_receiving_snapshot() override;

#if 0
    /**
     * Truncates the replication log by providing a specified number of reserved entries.
     *
     * @param num_reserved_entries The number of reserved entries of the replication log.
     */
    void truncate(uint32_t num_reserved_entries) {
        m_data_journal->truncate(num_reserved_entries, m_compact_lsn.load());
    }
#endif

    void wait_for_logstore_ready() { m_data_journal->wait_for_log_store_ready(); }

    void gc_repl_reqs();

    /**
     * Flush the durable commit LSN to the superblock
     */
    void flush_durable_commit_lsn() override;

    /**
     * Monitor the replace_member replication status, if the new member is fully synced up and ready to take over,
     * remove the old member.
     */
    void monitor_replace_member_replication_status();

    /**
     * \brief This method is called during restart to notify the upper layer
     */
    void on_restart();

    /**
     * \brief This method is called to force leave the group without waiting for committing the destroy message.
     * it is used when the repl_dev is a stale member of a destroyed group. this stale member does not receive the
     * destroy message. but the group is already destroyed, so no leader will send this message again to this stale
     * member. we need to force leave the group to avoid the stale member to be a part of the group.
     */
    void force_leave() { leave(); }

    /**
     * \brief This method is called to check if the given LSN is within the last snapshot LSN received from the leader.
     * All logs with LSN less than or equal to the last snapshot LSN are considered as part of the baseline resync,
     * which doesn't need any more operations (e.g., replay, commit).
     *
     * \param lsn The LSN to be checked.
     * \return true if the LSN is within the last snapshot LSN, false otherwise.
     */
    bool need_skip_processing(const repl_lsn_t lsn) { return lsn <= m_rd_sb->last_snapshot_lsn; }

    void quiesce_reqs() override;
    void resume_accepting_reqs() override;

    // clear reqs that has allocated blks on the given chunk.
    void clear_chunk_req(chunk_num_t chunk_id);
    void reset_latch_lsn() override;

protected:
    //////////////// All nuraft::state_mgr overrides ///////////////////////
    nuraft::ptr< nuraft::cluster_config > load_config() override;
    void save_config(const nuraft::cluster_config& config) override;
    void save_state(const nuraft::srv_state& state) override;
    void save_state_locked(const nuraft::srv_state& state); // under m_config_mtx
    nuraft::ptr< nuraft::srv_state > read_state() override;
    nuraft::ptr< nuraft::log_store > load_log_store() override;
    int32_t server_id() override;
    void system_exit(const int exit_code) override { LOGINFO("System exiting with code [{}]", exit_code); }

    //////////////// All nuraft_mesg::mesg_state_mgr overrides ///////////////////////
    uint32_t get_logstore_id() const override;
    std::shared_ptr< nuraft::state_machine > get_state_machine() override;
    void permanent_destroy() override;
    void leave() override;

    nuraft::cb_func::ReturnCode raft_event(nuraft::cb_func::Type, nuraft::cb_func::Param*) override;

private:
    shared< nuraft::log_store > data_journal() { return m_data_journal; }
    void push_data_to_all_followers(repl_req_ptr_t rreq, sisl::sg_list const& data);
    sisl::async::task< void > push_data_coro(repl_req_ptr_t rreq, std::set< replica_id_t > peers);
    void on_push_data_received(intrusive< sisl::GenericRpcData >& rpc_data);
    void on_fetch_data_received(intrusive< sisl::GenericRpcData >& rpc_data);
    void fetch_data_from_remote(std::vector< repl_req_ptr_t > rreqs);
    sisl::async::task< void > fetch_data_coro(shared< flatbuffers::FlatBufferBuilder > builder,
                                              nuraft_mesg::svr_id_t originator, std::vector< repl_req_ptr_t > rreqs);
    void handle_fetch_data_response(sisl::GenericClientResponse response, std::vector< repl_req_ptr_t > rreqs);
    bool is_resync_mode();
    repl_data_rpc_error_code nuraft_to_hs_error(std::error_condition const& cond);
    nuraft_mesg::destination_t hs_to_nuraft_dest(repl_dest_t dest);

    /**
     * \brief This method handles errors that occur during append entries or data receiving.
     * It should not be called after the append entries phase.
     */
    void handle_error(repl_req_ptr_t const& rreq, ReplServiceError err);

    bool wait_for_data_receive(std::vector< repl_req_ptr_t > const& rreqs, uint64_t timeout_ms,
                               std::vector< repl_req_ptr_t >* timeout_rreqs = nullptr);
    void on_log_found(logstore_seq_num_t lsn, log_buffer buf, void* ctx);
    void set_log_store_last_durable_lsn(store_lsn_t lsn);
    void commit_blk(repl_req_ptr_t rreq);
    void start_replace_member(repl_req_ptr_t rreq);
    void complete_replace_member(repl_req_ptr_t rreq);
    void remove_member(repl_req_ptr_t rreq);
    void clean_replace_member_task(repl_req_ptr_t rreq);
    void reset_quorum_size(uint32_t commit_quorum, uint64_t trace_id);
    void create_snp_resync_data(raft_buf_ptr_t& data_out);
    bool save_snp_resync_data(nuraft::buffer& data, nuraft::snapshot& s);

    void update_truncation_boundary(repl_lsn_t truncation_upper_limit);
    void propose_truncate_boundary();

    void report_blk_metrics_if_needed(repl_req_ptr_t rreq);
    ReplServiceError init_req_ctx(repl_req_ptr_t rreq, repl_key rkey, journal_type_t op_code, bool is_proposer,
                                  sisl::blob const& user_header, sisl::blob const& key, uint32_t data_size,
                                  cshared< repl_dev_listener >& listener);

    bool is_in_quiescence() { return m_in_quiescence.load(std::memory_order_acquire); }

    uint64_t get_pending_init_req_num() { return m_pending_init_req_num.load(std::memory_order_acquire); }

    static size_t get_safe_append_batch_size(const std::vector< nuraft::ptr< nuraft::log_entry > >& entries);
};

} // namespace homestore
