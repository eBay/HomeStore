#include <flatbuffers/idl.h>
#include <flatbuffers/minireflect.h>
#include <iomgr/iomgr_flip.hpp>
#include <boost/lexical_cast.hpp>
#include <boost/uuid/nil_generator.hpp>

#include <sisl/fds/buffer.hpp>
#include <sisl/grpc/generic_service.hpp>
#include <sisl/grpc/rpc_client.hpp>
#include <sisl/fds/vector_pool.hpp>
#include <homestore/blkdata_service.hpp>
#include <homestore/logstore_service.hpp>
#include <homestore/superblk_handler.hpp>

#include <sisl/async/coro.hpp>
#include "common/homestore_assert.hpp"
#include "common/homestore_config.hpp"
#include "common/homestore_utils.hpp"
#include "replication/service/raft_repl_service.h"
#include "replication/repl_dev/raft_repl_dev.h"
#include <sisl/async/when_all.hpp> // sisl::async::when_all for the push-data broadcast
#include "device/chunk.h"
#include "device/device.h"
#include "push_data_rpc_generated.h"
#include "fetch_data_rpc_generated.h"
#include <nuraft_mesg/common.hpp>

#include <boost/uuid/string_generator.hpp>

namespace homestore {
std::atomic< uint64_t > RaftReplDev::s_next_group_ordinal{1};

RaftReplDev::RaftReplDev(RaftReplService& svc, superblk< raft_repl_dev_superblk >&& rd_sb, bool load_existing) :
        m_repl_svc{svc},
        m_msg_mgr{svc.msg_manager()},
        m_group_id{rd_sb->group_id},
        m_my_repl_id{svc.get_my_repl_uuid()},
        m_raft_server_id{nuraft_mesg::to_server_id(m_my_repl_id)},
        m_rd_sb{std::move(rd_sb)},
        m_metrics{fmt::format("{}_{}", group_id_str(), m_raft_server_id).c_str()} {
    m_state_machine = std::make_shared< RaftStateMachine >(*this);

    if (load_existing) {
        m_data_journal = std::make_shared< ReplLogStore >(
            *this, *m_state_machine, m_rd_sb->logdev_id, m_rd_sb->logstore_id,
            [this](logstore_seq_num_t lsn, log_buffer buf, void* key) { on_log_found(lsn, buf, key); },
            [this](std::shared_ptr< home_log_store > hs, logstore_seq_num_t lsn) {
                m_log_store_replay_done = true;
                set_log_store_last_durable_lsn(hs->tail_lsn());
            });
        m_next_dsn = m_rd_sb->last_applied_dsn + 1;
        m_commit_upto_lsn = m_rd_sb->durable_commit_lsn;
        m_last_flushed_cp_lsn = m_rd_sb->checkpoint_lsn;
        m_compact_lsn = m_rd_sb->compact_lsn;
        m_last_flushed_compact_lsn = m_compact_lsn;

        m_rdev_name = m_rd_sb->rdev_name;
        // Its ok not to do compare exchange, because loading is always single threaded as of now
        if (m_rd_sb->group_ordinal >= s_next_group_ordinal.load()) {
            s_next_group_ordinal.store(m_rd_sb->group_ordinal + 1);
        }

        if (m_rd_sb->is_timeline_consistent) {
            sisl::async::detach_then(
                logstore_service().open_log_store(m_rd_sb->logdev_id, m_rd_sb->free_blks_journal_id, false),
                [this](auto log_store) {
                    m_free_blks_journal = std::move(log_store);
                    m_rd_sb->free_blks_journal_id = m_free_blks_journal->get_store_id();
                });
        }
    } else {
        m_data_journal = std::make_shared< ReplLogStore >(*this, *m_state_machine);
        m_rd_sb->logdev_id = m_data_journal->logdev_id();
        m_rd_sb->logstore_id = m_data_journal->logstore_id();
        m_rd_sb->last_applied_dsn = 0;
        m_rd_sb->destroy_pending = 0x0;
        m_rd_sb->last_snapshot_lsn = 0;
        m_rd_sb->group_ordinal = s_next_group_ordinal.fetch_add(1);
        m_rdev_name = fmt::format("rdev{}", m_rd_sb->group_ordinal);
        m_rd_sb->set_rdev_name(m_rdev_name);

        if (m_rd_sb->is_timeline_consistent) {
            m_free_blks_journal = logstore_service().create_new_log_store(m_rd_sb->logdev_id, false /* append_mode */);
            m_rd_sb->free_blks_journal_id = m_free_blks_journal->get_store_id();
        }
        m_rd_sb.write();
        bind_data_service();
    }

    m_identify_str = m_rdev_name + ":" + group_id_str();

    RD_LOGI(NO_TRACE_ID,
            "Started {} RaftReplDev group_id={}, replica_id={}, raft_server_id={} committed_lsn={}, "
            "compact_lsn={}, checkpoint_lsn:{}, next_dsn={} "
            "log_dev={} log_store={}",
            (load_existing ? "Existing" : "New"), group_id_str(), my_replica_id_str(), m_raft_server_id,
            m_commit_upto_lsn.load(), m_compact_lsn.load(), m_rd_sb->checkpoint_lsn, m_next_dsn.load(),
            m_rd_sb->logdev_id, m_rd_sb->logstore_id);
}

bool RaftReplDev::bind_data_service() {
    RD_LOGI(NO_TRACE_ID, "Starting data channel, group_id={}, replica_id={}", group_id_str(), my_replica_id_str());
    bool success = false;
#ifdef _PRERELEASE
    success =
        m_msg_mgr.bind_data_service_request(PUSH_DATA, m_group_id, [this](intrusive< sisl::GenericRpcData >& rpc_data) {
            if (iomgr_flip::instance()->delay_flip("slow_down_data_channel", [this, rpc_data]() mutable {
                    RD_LOGI(NO_TRACE_ID, "Resuming after slow down data channel flip");
                    on_push_data_received(rpc_data);
                })) {
                RD_LOGI(NO_TRACE_ID, "Slow down data channel flip is enabled, scheduling to call later");
            } else {
                on_push_data_received(rpc_data);
            }
        });
#else
    success =
        m_msg_mgr.bind_data_service_request(PUSH_DATA, m_group_id, bind_this(RaftReplDev::on_push_data_received, 1));
#endif
    if (!success) {
        RD_LOGE(NO_TRACE_ID, "Failed to bind data service request for PUSH_DATA");
        return false;
    }
    success =
        m_msg_mgr.bind_data_service_request(FETCH_DATA, m_group_id, bind_this(RaftReplDev::on_fetch_data_received, 1));
    if (!success) {
        RD_LOGE(NO_TRACE_ID, "Failed to bind data service request for FETCH_DATA");
        return false;
    }
    return true;
}

bool RaftReplDev::join_group() {
    bind_data_service();
    auto raft_result =
        m_msg_mgr.join_group(m_group_id, "homestore_replication",
                             std::dynamic_pointer_cast< nuraft_mesg::mesg_state_mgr >(shared_from_this()));
    if (!raft_result) {
        HS_DBG_ASSERT(false, "Unable to join the group_id={} with error={}", group_id_str(),
                      raft_result.error().message());
        return false;
    }
    return true;
}

// The data-service path now returns nuraft_mesg's collapsed std::error_condition surface (errors.hpp):
// the universal cases are std::errc, everything domain-specific lands in FAILED.
repl_data_rpc_error_code RaftReplDev::nuraft_to_hs_error(std::error_condition const& cond) {
    if (!cond) { return repl_data_rpc_error_code::SUCCESS; }
    if (cond == std::errc::invalid_argument) { return repl_data_rpc_error_code::BAD_REQUEST; }
    if (cond == std::errc::operation_canceled) { return repl_data_rpc_error_code::CANCELLED; }
    if (cond == std::errc::timed_out) { return repl_data_rpc_error_code::TIMEOUT; }
    return repl_data_rpc_error_code::FAILED;
}

nuraft_mesg::destination_t RaftReplDev::hs_to_nuraft_dest(repl_dest_t dest) {
    if (std::holds_alternative< replica_id_t >(dest)) {
        return nuraft_mesg::destination_t(std::get< replica_id_t >(dest));
    } else if (std::holds_alternative< repl_role_regex >(dest)) {
        return nuraft_mesg::destination_t(static_cast< nuraft_mesg::role_regex >(std::get< repl_role_regex >(dest)));
    } else {
        return nuraft_mesg::destination_t(std::get< svr_id_t >(dest));
    }
}

bool RaftReplDev::add_data_rpc_service(std::string const& request_name,
                                       data_service_request_handler_t const& request_handler) {
    return m_msg_mgr.bind_data_service_request(request_name, m_group_id, request_handler);
}

NullDataRpcAsyncResult RaftReplDev::data_request_unidirectional(repl_dest_t const& dest,
                                                                std::string const& request_name,
                                                                sisl::io_blob_list_t const& cli_buf) {
    // r is nuraft_mesg::result = std::expected, so test it with operator bool.
    auto r = co_await group_msg_service()->data_service_request_unidirectional(hs_to_nuraft_dest(dest), request_name,
                                                                               cli_buf);
    if (!r) { co_return std::unexpected(nuraft_to_hs_error(r.error())); }
    co_return std::monostate{};
}

DataRpcAsyncResult< sisl::GenericClientResponse >
RaftReplDev::data_request_bidirectional(repl_dest_t const& dest, std::string const& request_name,
                                        sisl::io_blob_list_t const& cli_buf) {
    auto r = co_await group_msg_service()->data_service_request_bidirectional(hs_to_nuraft_dest(dest), request_name,
                                                                              cli_buf);
    if (!r) { co_return std::unexpected(nuraft_to_hs_error(r.error())); }
    co_return std::move(r.value());
}

// All the steps in the implementation should be idempotent and retryable.
async_status RaftReplDev::start_replace_member(std::string& task_id, const replica_member_info& member_out,
                                               const replica_member_info& member_in, uint32_t commit_quorum,
                                               uint64_t trace_id) {
    if (is_stopping()) {
        RD_LOGI(trace_id, "repl dev is being shutdown!");
        return make_async_error<>(ReplServiceError::STOPPING);
    }
    if (get_stage() != repl_dev_stage_t::ACTIVE) {
        RD_LOGE(trace_id, "repl dev is not ready, stage={}", static_cast< int >(get_stage()));
        return make_async_error<>(ReplServiceError::UNREADY_STATE);
    }
    init_req_counter counter(pending_request_num);

    RD_LOGI(trace_id, "Start replace member, task_id={}, member_out={} member_in={}", task_id,
            boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));

    // Step1, validate request
    bool is_leader = m_my_repl_id == get_leader_id();
    // Check if leader itself is requested to move out.
    if (m_my_repl_id == member_out.id) {
        // immediate=false successor=-1, nuraft will choose an alive peer with highest priority as successor, and wait
        // until the successor finishes the catch-up of the latest log, and then resign. Return NOT_LEADER and let
        // client retry.
        if (is_leader) {
            RD_LOGI(trace_id, "Step1. Replace member, leader is the member_out so yield leadership, task_id={}",
                    task_id);
            raft_server()->yield_leadership(false /* immediate */, -1 /* successor */);
        }
        RD_LOGE(trace_id, "Step1. Replace member, I am not leader, can not handle the request, task_id={}", task_id);
        return make_async_error<>(ReplServiceError::NOT_LEADER);
    }
    if (commit_quorum >= 1) {
        // Reduce the quorum size BEFORE checking leadership. When two members are down, the raft leader will
        // eventually yield its leadership after leadership_expiry (default: 20x heartbeat interval) because it
        // cannot reach majority. Once leadership is lost, the remaining single node cannot elect itself without a
        // reduced election quorum. By calling reset_quorum_size here first (which sets both custom_commit_quorum
        // and custom_election_quorum to 1), the current leader is able to maintain leadership, and if leadership
        // was already lost, the node will self-elect on the next election timeout. The caller should retry on
        // NOT_LEADER to allow time for self-election to complete.
        reset_quorum_size(commit_quorum, trace_id);
    }

    if (!is_leader) { return make_async_error<>(ReplServiceError::NOT_LEADER); }

    // I am leader and not out_member
    // TODO support rollback, this could happen when the first task failed, and we want to launch a new task to
    // remediate it. Need to rollback the first task. And for the same task, it's reentrant and idempotent.
    auto existing_task_id = get_replace_member_task_id();
    if (!existing_task_id.empty() && existing_task_id != task_id) {
        RD_LOGE(trace_id, "Step1. Replace member, task_id={} is not the same as existing task_id={}", task_id,
                existing_task_id);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(ReplServiceError::REPLACE_MEMBER_TASK_MISMATCH);
    }

    auto out_srv_cfg = raft_server()->get_config()->get_server(nuraft_mesg::to_server_id(member_out.id));
    if (!out_srv_cfg) {
        auto in_srv_cfg = raft_server()->get_config()->get_server(nuraft_mesg::to_server_id(member_in.id));
        if (in_srv_cfg) {
            RD_LOGI(trace_id,
                    "Step1. Replace member, the intent has already been fulfilled, ignore it, task_id={}, "
                    "member_out={} member_in={}",
                    task_id, boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));
            return make_async_success<>();
        }
        RD_LOGE(trace_id, "Step1. Replace member invalid parameter, out member is not found, task_id={}", task_id);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(ReplServiceError::SERVER_NOT_FOUND);
    }

    // quorum safety check. A peer counts when it votes, is caught up (get_active_peers(): within laggy_threshold of
    // the leader's log) and has answered the leader lately. The lag test alone counts a dead member as active while the
    // log is short: under laggy_threshold entries, its bound is 0. Step 2 would then make `out` a learner with the
    // voters left short of a live majority, and neither the add (Step 4) nor flipping `out` back could commit.
    auto active_peers = get_active_peers();
    auto const resp_limit_us = peer_response_limit_us();
    for (auto const& p : get_replication_status()) {
        if (p.id_ == m_my_repl_id || !active_peers.contains(p.id_)) { continue; }
        if (!p.can_vote) {
            active_peers.erase(p.id_);
        } else if (p.last_succ_resp_us_ > resp_limit_us) {
            RD_LOGW(trace_id,
                    "Step1. Replace member, peer {} not counted for the quorum: no response for {} ms (limit {} ms), "
                    "task_id={}",
                    boost::uuids::to_string(p.id_), p.last_succ_resp_us_ / 1000, resp_limit_us / 1000, task_id);
            active_peers.erase(p.id_);
        }
    }
    // active_peers doesn't include leader itself.
    auto active_num = active_peers.size() + 1;
    for (const auto& p : active_peers) {
        active_num = p == member_out.id ? active_num - 1 : active_num;
        active_num = p == member_in.id ? active_num - 1 : active_num;
    }
    RD_LOGD(trace_id,
            "Step1. Replace member, quorum safety check, active_peers={}, active_peers_exclude_out/in_member={}, "
            "commit_quorum={}, task_id={}",
            active_peers.size(), active_num, commit_quorum, task_id);
    // commit_quorum=0 means actual commit quorum is the majority. In this case, active normal member count should be
    // >= majority. To be more specific, if we have S1(leader), S2, S3(out), S4(in), we don't allow
    // replace_member(S3, S4) if S2 is down or laggy. Needs to recover S2 first or retry with commit_quorum=1.
    // The check guards Step 2, the demotion. `out` a learner already: an earlier call of this move got past it, and
    // a resend goes on with the idempotent steps whatever the quorum now.
    auto const out_demoted = out_srv_cfg->is_learner();
    auto quorum = get_quorum_for_commit();
    if (out_demoted) {
        RD_LOGI(trace_id, "Step1. Replace member, out member is a learner already, quorum check skipped, task_id={}",
                task_id);
    } else if (active_num < quorum && commit_quorum == 0) {
        RD_LOGE(trace_id,
                "Step1. Replace member, quorum safety check failed, active_peers={}, "
                "active_peers_exclude_out/in_member={}, required_quorum={}, commit_quorum={}, task_id={}",
                active_peers.size(), active_num, quorum, commit_quorum, task_id);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(ReplServiceError::QUORUM_NOT_MET);
    }

    // Step 2: Handle out member.
#ifdef _PRERELEASE
    if (iomgr_flip::instance()->test_flip("replace_member_set_learner_failure")) {
        RD_LOGE(trace_id, "Simulating set member to learner failure");
        reset_quorum_size(0, trace_id);
        return make_async_error(ReplServiceError::FAILED);
    }
#endif
    RD_LOGI(trace_id, "Step2. Replace member, flip out member to learner, task_id={}", task_id);
    auto learner_ret = do_flip_learner(member_out, true, true, trace_id);
    if (learner_ret != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Step2. Replace member, failed to flip out member to learner {}, task_id={}", learner_ret,
                task_id);
        reset_quorum_size(0, trace_id);
        return make_async_error(std::move(learner_ret));
    }
    RD_LOGI(trace_id, "Step2. Replace member, flip out member to learner and set priority to 0, task_id={}", task_id);

    // Step 3. Append log entry to mark the old member is out and new member is added.
    RD_LOGI(trace_id, "Step3. Replace member, propose to raft for HS_CTRL_START_REPLACE req, group_id={}, task_id={}",
            task_id, group_id_str());
    auto rreq = repl_req_ptr_t(new repl_req_ctx{});
    auto ctx = replace_member_ctx(task_id, member_out, member_in);

    sisl::blob header(r_cast< uint8_t* >(&ctx), sizeof(replace_member_ctx));

    auto status = init_req_ctx(rreq,
                               repl_key{.server_id = server_id(),
                                        .term = raft_server()->get_term(),
                                        .dsn = m_next_dsn.fetch_add(1),
                                        .traceID = trace_id},
                               journal_type_t::HS_CTRL_START_REPLACE, true /* is_proposer */, header, sisl::blob{}, 0,
                               m_listener);

    if (status != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Initializing rreq failed, rreq=[{}], error={}", rreq->to_string(), status);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(ReplServiceError::RETRY_REQUEST);
    }

    // the rreq will be recreated when appending log, which is a follower-like flow
    // TODO: refactor the rreq creation, we should put it into m_repl_key_req_map before we call propose_to_raft.

    auto err = m_state_machine->propose_to_raft(std::move(rreq));
    if (err != ReplServiceError::OK) {
        RD_LOGE(trace_id,
                "Step3. Replace member, propose to raft for HS_CTRL_START_REPLACE req failed, task_id={}, err={}",
                task_id, err);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(err));
    }

    // Step 4. Add the new member, new member will inherit the priority of the out member.
#ifdef _PRERELEASE
    if (iomgr_flip::instance()->test_flip("replace_member_add_member_failure")) {
        RD_LOGE(trace_id, "Simulating add member failure");
        return make_async_error(ReplServiceError::FAILED);
    }
#endif
    RD_LOGI(trace_id, "Step4. Replace member, propose to raft to add new member, group_id={}, task_id={}",
            group_id_str(), task_id);
    replica_member_info member_to_add = member_in;
    member_to_add.priority = out_srv_cfg.get()->get_priority();
    auto ret = do_add_member(member_to_add, trace_id);
    if (ret != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Step4. Replace member, add member failed, err={}, task_id={}", ret, task_id);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(ret));
    }
    RD_LOGI(trace_id, "Step4. Replace member, proposed to raft to add member, task_id={}, member={}", task_id,
            boost::uuids::to_string(member_in.id));
    reset_quorum_size(0, trace_id);
    return make_async_success<>();
}

async_status RaftReplDev::complete_replace_member(std::string& task_id, const replica_member_info& member_out,
                                                  const replica_member_info& member_in, uint32_t commit_quorum,
                                                  uint64_t trace_id) {
    if (is_stopping()) {
        RD_LOGI(trace_id, "repl dev is being shutdown!");
        return make_async_error<>(ReplServiceError::STOPPING);
    }
    if (get_stage() != repl_dev_stage_t::ACTIVE) {
        RD_LOGE(trace_id, "repl dev is not ready, stage={}", static_cast< int >(get_stage()));
        return make_async_error<>(ReplServiceError::UNREADY_STATE);
    }
    init_req_counter counter(pending_request_num);

    RD_LOGI(trace_id, "Complete replace member, task_id={}, member_out={}, member_in={}", task_id,
            boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));

    if (commit_quorum >= 1) {
        // Two members are down and leader cant form the quorum. Reduce the quorum size.
        reset_quorum_size(commit_quorum, trace_id);
    }

    // Step 5: Remove member
    RD_LOGI(trace_id, "Step5. Replace member, remove old member, task_id={}, member={}", task_id,
            boost::uuids::to_string(member_out.id));
#ifdef _PRERELEASE
    if (iomgr_flip::instance()->test_flip("replace_member_remove_member_failure")) {
        RD_LOGE(trace_id, "Simulating remove member failure");
        return make_async_error(ReplServiceError::FAILED);
    }
#endif
    auto ret = do_remove_member(member_out.id, true, trace_id);
    if (ret != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Step5. Replace member, failed to remove member, task_id={}, member={}, err={}", task_id,
                boost::uuids::to_string(member_out.id), ret);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(ret));
    }
    RD_LOGD(trace_id, "Step5.  Replace member, old member is removed, task_id={}, member={}", task_id,
            boost::uuids::to_string(member_out.id));

    // Step 2. Append log entry to complete replace member
    RD_LOGI(trace_id,
            "Step6. Replace member, propose to raft for HS_CTRL_COMPLETE_REPLACE req, group_id={}, task_id={}",
            group_id_str(), task_id);
    auto rreq = repl_req_ptr_t(new repl_req_ctx{});
    auto ctx = replace_member_ctx(task_id, member_out, member_in);

    sisl::blob header(r_cast< uint8_t* >(&ctx), sizeof(replace_member_ctx));

    auto status = init_req_ctx(rreq,
                               repl_key{.server_id = server_id(),
                                        .term = raft_server()->get_term(),
                                        .dsn = m_next_dsn.fetch_add(1),
                                        .traceID = trace_id},
                               journal_type_t::HS_CTRL_COMPLETE_REPLACE, true /* is_proposer */, header, sisl::blob{},
                               0, m_listener);

    if (status != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Initializing rreq failed, rreq=[{}], error={}", rreq->to_string(), status);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(ReplServiceError::RETRY_REQUEST);
    }

    // the rreq will be recreated when appending log, which is a follower-like flow
    // TODO: refactor the rreq creation, we should put it into m_repl_key_req_map before we call propose_to_raft.

    auto err = m_state_machine->propose_to_raft(std::move(rreq));
    if (err != ReplServiceError::OK) {
        RD_LOGE(trace_id,
                "Step6. Replace member, propose to raft for HS_CTRL_COMPLETE_REPLACE req failed , task_id={}, err={}",
                task_id, err);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(err));
    }

    reset_quorum_size(0, trace_id);
    RD_LOGI(trace_id, "Complete replace member done, group_id={}, task_id={}, member_out={} member_in={}",
            group_id_str(), task_id, boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));
    return make_async_success<>();
}

ReplaceMemberStatus RaftReplDev::get_replace_member_status(std::string& task_id, const replica_member_info& member_out,
                                                           const replica_member_info& member_in,
                                                           const std::vector< replica_member_info >& others,
                                                           uint64_t trace_id) {
    if (is_stopping()) {
        RD_LOGI(trace_id, "repl dev is being shutdown!");
        return ReplaceMemberStatus::UNKNOWN;
    }
    init_req_counter counter(pending_request_num);

    if (!repl_ctx() || !is_leader()) { return ReplaceMemberStatus::NOT_LEADER; }

    auto peers = get_replication_status();
    peer_info out_peer_info;
    bool found_out = false;
    bool found_in = false;
    for (auto p : peers) {
        if (p.id_ == member_out.id) {
            out_peer_info = p;
            found_out = true;
        } else if (p.id_ == member_in.id) {
            found_in = true;
        }
    }

    bool intent_completed = !found_out && found_in;
    auto persisted_task_id = get_replace_member_task_id();
    if (persisted_task_id.empty()) {
        if (intent_completed) {
            // If caller doesn't give others, won't check it.
            bool others_match = others.size() == 0 || others.size() + 1 == peers.size();
            auto detail = std::string{};
            for (const auto& other : others) {
                if (!raft_server()->get_srv_config(nuraft_mesg::to_server_id(other.id))) {
                    others_match = false;
                    detail = fmt::format("member {} is not found in raft group", boost::uuids::to_string(other.id));
                    break;
                }
            }
            if (!others_match) {
                RD_LOGE(trace_id,
                        "get_replace_member_status failed, other membership mismatch, task_id={}, detail={}, "
                        "others.size={}, "
                        "all_peers.size={}",
                        task_id, detail, others.size(), peers.size());
                return ReplaceMemberStatus::UNKNOWN;
            }
            return ReplaceMemberStatus::COMPLETED;
        }
        return ReplaceMemberStatus::TASK_NOT_FOUND;
    }
    if (m_rd_sb->replace_member_task.task_id != task_id) {
        RD_LOGE(trace_id, "get_replace_member_status failed, task_id mismatch, persisted={}, received={}",
                persisted_task_id, task_id);
        return ReplaceMemberStatus::TASK_ID_MISMATCH;
    }
    // If the first attempt to remove out_member fails because out_member is down or leader crashes between Step5(remove
    // member) and Step6(HS_CTRL_COMPLETE_REPLACE mesg). Replace member intent might be already fulfilled but
    // replace_member_task sb still exists. In this case, we honor task sb, return IN_PROGRESS, and wait for reaper
    // thread to trigger complete_replace_member again to cleanup the sb.
    if (intent_completed) {
        RD_LOGI(trace_id,
                "Member replacement fulfilled, but task still exists, wait for reaper thread to retry "
                "complete_replace_member. task_id={}, out_member={}, in_member={}",
                persisted_task_id, boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));
    }
    RD_LOGD(trace_id, "Member replacement is in progress. task_id={}, out_member={}, in_member={}", task_id,
            boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));
    return ReplaceMemberStatus::IN_PROGRESS;
}

ReplServiceError RaftReplDev::do_add_member(const replica_member_info& member, uint64_t trace_id) {
    if (m_my_repl_id != get_leader_id()) {
        RD_LOGI(trace_id, "Member to add failed, not leader");
        return ReplServiceError::BAD_REQUEST;
    }
    auto srv_config = nuraft::srv_config(nuraft_mesg::to_server_id(member.id), 0, boost::uuids::to_string(member.id),
                                         "", false, member.priority);
    // add_member now retries config-changing and is idempotent on already-exists internally, returning a
    // collapsed std::error_condition. Block for the result (control-plane, infrequent; the task is fulfilled
    // by nuraft/gRPC threads, not a homestore reactor, so the wait does not deadlock the data path).
    auto e = sisl::async::sync_get(m_msg_mgr.add_member(m_group_id, srv_config));
    if (!e) {
        RD_LOGE(trace_id, "Add member failed, member={}, err={}", boost::uuids::to_string(member.id),
                e.error().message());
        // cancelled = leadership/term moved under us; anything else is retryable (replace member is idempotent).
        return (e.error() == std::errc::operation_canceled) ? ReplServiceError::CANCELLED
                                                            : ReplServiceError::RETRY_REQUEST;
    }
    RD_LOGI(trace_id, "Proposed to raft to add member, member={}", boost::uuids::to_string(member.id));
    return ReplServiceError::OK;
}

async_status RaftReplDev::remove_member(const replica_id_t& member, uint32_t commit_quorum, bool wait_and_verify,
                                        uint64_t trace_id) {
    RD_LOGI(trace_id, "Remove member, member={}", boost::uuids::to_string(member));
    if (is_stopping()) {
        RD_LOGI(trace_id, "repl dev is being shutdown!");
        return make_async_error<>(ReplServiceError::STOPPING);
    }
    init_req_counter counter(pending_request_num);

    if (commit_quorum >= 1) { reset_quorum_size(commit_quorum, trace_id); }
    // 1.remove member
    auto ret = do_remove_member(member, wait_and_verify, trace_id);
    if (ret != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Remove member step1. Failed to remove member err={}, member={}", ret,
                boost::uuids::to_string(member));
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(ret));
    }
    RD_LOGI(trace_id, "Remove member step1. Member has been removed, member={}", boost::uuids::to_string(member));
    // 2. propose to raft to remove member
    // Note: The removed member will not receive this HS_CTRL_REMOVE_MEMBER log entry since it has already been
    // removed from the raft group in step 1. Therefore, on_remove_member callback will only be executed on the
    // remaining members.
    RD_LOGI(trace_id, "Remove member step2. Propose to raft for HS_CTRL_REMOVE_MEMBER req, group_id={}",
            group_id_str());

    auto rreq = repl_req_ptr_t(new repl_req_ctx{});
    auto member_to_remove = member;
    sisl::blob header(r_cast< uint8_t* >(&member_to_remove), sizeof(replica_id_t));
    rreq->init(repl_key{.server_id = server_id(),
                        .term = raft_server()->get_term(),
                        .dsn = m_next_dsn.fetch_add(1),
                        .traceID = trace_id},
               journal_type_t::HS_CTRL_REMOVE_MEMBER, true, header, sisl::blob{}, 0, m_listener);

    auto err = m_state_machine->propose_to_raft(std::move(rreq));
    if (err != ReplServiceError::OK) {
        RD_LOGE(trace_id,
                "Remove member step2. Failed to propose to raft for HS_CTRL_REMOVE_MEMBER req , err={}, member={}", err,
                boost::uuids::to_string(member));
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(err));
    }

    reset_quorum_size(0, trace_id);
    RD_LOGI(trace_id, "Remove member done, group_id={}, member={}", group_id_str(), boost::uuids::to_string(member));
    return make_async_success<>();
}

ReplServiceError RaftReplDev::do_remove_member(const replica_id_t& member, bool wait_and_verify, uint64_t trace_id) {
    if (rejects_forwardable_request()) {
        RD_LOGI(trace_id, "Member to remove failed, not leader");
        return ReplServiceError::RETRY_REQUEST;
    }
    // The member should not be the leader.
    if (m_my_repl_id == member && m_my_repl_id == get_leader_id()) {
        // If leader is the member requested to move out, then give up leadership and return error.
        // Client will retry replace_member request to the new leader.
        raft_server()->yield_leadership(false /* immediate */, -1 /* successor */);
        RD_LOGI(trace_id, "Member to remove is the leader so yield leadership");
        return ReplServiceError::NOT_LEADER;
    }
    // rem_member now retries config-changing and is idempotent on member-not-found internally, returning a
    // collapsed std::error_condition. Block for its result (see do_add_member).
    auto e = sisl::async::sync_get(m_msg_mgr.rem_member(m_group_id, member));
    if (!e) {
        // retryable -- replace member is idempotent.
        RD_LOGE(trace_id, "Replace member failed to remove member, member={}, err={}", boost::uuids::to_string(member),
                e.error().message());
        return ReplServiceError::RETRY_REQUEST;
    }
    RD_LOGI(trace_id, "Proposed to raft to remove member, member={}", boost::uuids::to_string(member));
    if (wait_and_verify) {
        auto timeout = HS_DYNAMIC_CONFIG(consensus.wait_for_config_change_ms);
        if (!wait_and_check(
                [&]() {
                    auto srv_conf = raft_server()->get_srv_config(nuraft_mesg::to_server_id(member));
                    if (srv_conf) {
                        RD_LOGD(trace_id, "out member still exists in raft group, member={}",
                                boost::uuids::to_string(member));
                        return false;
                    }
                    return true;
                },
                timeout)) {
            RD_LOGD(trace_id, "Wait for member removed timed out, please retry, timeout: {}, member={}", timeout,
                    boost::uuids::to_string(member));
            // If the member_out is down, leader will force remove it after
            // leave_timeout=leave_limit_(default=5)*heart_beat_interval_, it's better for client to retry it.
            return ReplServiceError::RETRY_REQUEST;
        }
        RD_LOGI(trace_id, "member has been removed, member={}", boost::uuids::to_string(member));
    }
    return ReplServiceError::OK;
}

async_status RaftReplDev::flip_learner_flag(const replica_member_info& member, bool target, uint32_t commit_quorum,
                                            bool wait_and_verify, uint64_t trace_id) {
    RD_LOGI(trace_id, "Flip learner flag to {}, member={}", target, boost::uuids::to_string(member.id));
    if (is_stopping()) {
        RD_LOGI(trace_id, "repl dev is being shutdown!");
        return make_async_error<>(ReplServiceError::STOPPING);
    }
    init_req_counter counter(pending_request_num);

    if (commit_quorum >= 1) {
        // Two members are down and leader cant form the quorum. Reduce the quorum size.
        reset_quorum_size(commit_quorum, trace_id);
    }
    auto ret = do_flip_learner(member, target, wait_and_verify, trace_id);
    if (ret != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Flip learner flag failed {}, member={}", ret, boost::uuids::to_string(member.id));
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(ret));
    }
    RD_LOGI(trace_id, "Learner flag has been set to {}, member={}", target, boost::uuids::to_string(member.id));
    return make_async_success<>();
}

ReplServiceError RaftReplDev::do_flip_learner(const replica_member_info& member, bool target, bool wait_and_verify,
                                              uint64_t trace_id) {
    // 1. Prerequisite check
    if (m_my_repl_id != get_leader_id()) {
        RD_LOGI(trace_id, "flip learner flag failed, not leader");
        return ReplServiceError::NOT_LEADER;
    }

    // 2. Flip learner
    RD_LOGI(trace_id, "flip learner flag to {}, member={}", target, boost::uuids::to_string(member.id));
    auto srv_cfg = raft_server()->get_config()->get_server(nuraft_mesg::to_server_id(member.id));
    if (!srv_cfg) {
        RD_LOGE(trace_id, "invalid parameter, member is not found, member={}", boost::uuids::to_string(member.id));
        return ReplServiceError::SERVER_NOT_FOUND;
    }
    if (srv_cfg->is_learner() != target) {
        auto ret = retry_when_config_changing(
            [&] {
                auto learner_ret = raft_server()->flip_learner_flag(nuraft_mesg::to_server_id(member.id), target);
                return learner_ret->get_result_code();
            },
            trace_id);
        if (ret != nuraft::cmd_result_code::OK) {
            RD_LOGE(trace_id, "Propose to raft to flip learner failed, err: {}", ret);
            return ReplServiceError::RETRY_REQUEST;
        }
    } else {
        RD_LOGD(trace_id, "learner flag has already been set to {}, skip, member={}", target,
                boost::uuids::to_string(member.id));
    }

    // 3. Verification
    if (wait_and_verify) {
        auto timeout = HS_DYNAMIC_CONFIG(consensus.wait_for_config_change_ms);
        if (!wait_and_check(
                [&]() {
                    auto srv_conf = raft_server()->get_srv_config(nuraft_mesg::to_server_id(member.id));
                    return srv_conf->is_learner();
                },
                timeout)) {
            RD_LOGD(trace_id, "Wait for flipping learner timed out, please retry, timeout: {}", timeout);
            return ReplServiceError::RETRY_REQUEST;
        }
    }

    return ReplServiceError::OK;
}

async_status RaftReplDev::clean_replace_member_task(const std::string& task_id, uint32_t commit_quorum,
                                                    uint64_t trace_id) {
    RD_LOGI(trace_id, "Clean replace member task, task={}, commit_quorum={}", task_id, commit_quorum);
    if (is_stopping()) {
        RD_LOGI(trace_id, "repl dev is being shutdown!");
        return make_async_error<>(ReplServiceError::STOPPING);
    }
    init_req_counter counter(pending_request_num);
    if (m_my_repl_id != get_leader_id()) {
        RD_LOGI(trace_id, "Clean replace member task failed, not leader");
        return make_async_error<>(ReplServiceError::NOT_LEADER);
    }
    auto persisted_task_id = std::string(m_rd_sb->replace_member_task.task_id);
    if (persisted_task_id.empty()) {
        RD_LOGI(trace_id, "Task not found, task_id={}", task_id);
        return make_async_success();
    }
    if (m_rd_sb->replace_member_task.task_id != task_id) {
        RD_LOGE(trace_id, "Task id mismatched, persisted_task_id={}, received_task_id={}",
                m_rd_sb->replace_member_task.task_id, task_id);
        return make_async_error<>(ReplServiceError::REPLACE_MEMBER_TASK_MISMATCH);
    }
    if (commit_quorum >= 1) { reset_quorum_size(commit_quorum, trace_id); }
    RD_LOGI(trace_id,
            "Clean replace member task, propose to raft for HS_CTRL_CLEAN_REPLACE_TASK req, group_id={}, task_id={}, "
            "member_out={}, member_in={}",
            group_id_str(), task_id, boost::uuids::to_string(m_rd_sb->replace_member_task.replica_in),
            boost::uuids::to_string(m_rd_sb->replace_member_task.replica_out));
    auto rreq = repl_req_ptr_t(new repl_req_ctx{});
    sisl::blob header(r_cast< uint8_t* >(m_rd_sb->replace_member_task.task_id), max_replace_member_task_id_len);
    rreq->init(repl_key{.server_id = server_id(),
                        .term = raft_server()->get_term(),
                        .dsn = m_next_dsn.fetch_add(1),
                        .traceID = trace_id},
               journal_type_t::HS_CTRL_CLEAN_REPLACE_TASK, true, header, sisl::blob{}, 0, m_listener);

    auto err = m_state_machine->propose_to_raft(std::move(rreq));
    if (err != ReplServiceError::OK) {
        RD_LOGE(trace_id, "Propose to raft for HS_CTRL_CLEAN_REPLACE_TASK req failed , task_id={}, err={}", task_id,
                err);
        reset_quorum_size(0, trace_id);
        return make_async_error<>(std::move(err));
    }

    reset_quorum_size(0, trace_id);
    RD_LOGI(trace_id, "Clean replace member task done, group_id={}, task_id={}", group_id_str(), task_id);
    return make_async_success<>();
}

result< replace_member_task > RaftReplDev::get_ongoing_replace_member_task(uint64_t trace_id) const {
    if (m_rd_sb->replace_member_task.replica_in == boost::uuids::nil_uuid() ||
        m_rd_sb->replace_member_task.replica_out == boost::uuids::nil_uuid()) {
        return std::unexpected(ReplServiceError::RESULT_NOT_EXIST_YET);
    }
    return replace_member_task{.task_id = std::string(m_rd_sb->replace_member_task.task_id),
                               .replica_out = m_rd_sb->replace_member_task.replica_out,
                               .replica_in = m_rd_sb->replace_member_task.replica_in};
}

nuraft::cmd_result_code RaftReplDev::retry_when_config_changing(const std::function< nuraft::cmd_result_code() >& func,
                                                                uint64_t trace_id) {
    auto ret = nuraft::cmd_result_code::OK;
    int32_t retries = HS_DYNAMIC_CONFIG(consensus.config_changing_error_retries);
    for (auto i = 0; i < retries; i++) {
        ret = func();
        if (ret == nuraft::cmd_result_code::CONFIG_CHANGING) {
            RD_LOGW(trace_id, "Propose to raft failed due to config_changing, attempt: {}", i);
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            continue;
        }
        break;
    }
    return ret;
}

bool RaftReplDev::wait_and_check(const std::function< bool() >& check_func, uint32_t timeout_ms, uint32_t interval_ms) {
    auto times = timeout_ms / interval_ms;
    if (times == 0) { times = 1; }
    for (auto i = 0; i < static_cast< int32_t >(times); i++) {
        if (check_func()) { return true; }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return false;
}

ReplServiceError RaftReplDev::set_priority(const replica_id_t& member, int32_t priority, uint64_t trace_id) {
    auto priority_ret = raft_server()->set_priority(nuraft_mesg::to_server_id(member), priority);
    // Set_priority should be handled by leader, but if the intent is to set the leader's priority to 0, it returns
    // BROADCAST. In this case return NOT_LEADER to let client retry new leader.
    // If there is an uncommitted_config, nuraft set_priority will honor this uncommitted config and generate new
    // config based on it and won't have config_changing error.
    if (priority_ret != nuraft::raft_server::PrioritySetResult::SET) {
        RD_LOGE(trace_id, "Propose to raft to set priority failed, result: {}",
                priority_ret == nuraft::raft_server::PrioritySetResult::BROADCAST ? "BROADCAST" : "IGNORED");
        return ReplServiceError::NOT_LEADER;
    }
    return ReplServiceError::OK;
}

void RaftReplDev::reset_quorum_size(uint32_t commit_quorum, uint64_t trace_id) {
    RD_LOGI(trace_id, "Reset raft quorum size={}", commit_quorum);
    nuraft::raft_params params = raft_server()->get_current_params();
    params.with_custom_commit_quorum_size(commit_quorum);
    params.with_custom_election_quorum_size(commit_quorum);
    raft_server()->update_params(params);
}

sisl::async::task< ReplServiceError > RaftReplDev::destroy_group() {
    // Set the intent to destroy the group
    m_stage.update([](auto* stage) { *stage = repl_dev_stage_t::DESTROYING; });

    // Propose to the group to destroy
    auto rreq = repl_req_ptr_t(new repl_req_ctx{});

    // if we have a rreq {originator=1, term=1, dsn=0, lsn=7} in follower and a baseline resync is triggerd before the
    // rreq is committed in the follower, then the on_commit of the rreq will not be called and as a result this rreq
    // will become a garbage rreq in this follower. now if we trigger a destroy_group, a new rreq {originator=1, term=1,
    // dsn=0} will created in the follower since the default dsn of a repl_key is 0.after the log of this rreq is
    // appended to log store and get a new lsn, if we link the new lsn to the old rreq (rreq is identified by
    // {originator, term, dsn}) which has already have a lsn, then a assert will be throw out. pls refer to
    // repl_req_ctx::set_lsn

    // here, we set the dsn to a new one , which is definitely unique in the follower, so that the new rreq will not
    // have a conflict with the old rreq.
    auto err = init_req_ctx(rreq,
                            repl_key{.server_id = server_id(),
                                     .term = raft_server()->get_term(),
                                     .dsn = m_next_dsn.fetch_add(1),
                                     .traceID = std::numeric_limits< uint64_t >::max()},
                            journal_type_t::HS_CTRL_DESTROY, true, sisl::blob{}, sisl::blob{}, 0, m_listener);

    if (err != ReplServiceError::OK) {
        // Failed to initialize the repl_req_ctx for replace member.
        LOGERROR("Failed to initialize repl_req_ctx for destorying group, error={}", err);
        co_return err;
    }

    // the rreq will be recreated when appending log, which is a follower-like flow
    // TODO: refactor the rreq creation, we should put it into m_repl_key_req_map before we call propose_to_raft.

    err = m_state_machine->propose_to_raft(std::move(rreq));
    if (err != ReplServiceError::OK) {
        m_stage.update([](auto* stage) { *stage = repl_dev_stage_t::ACTIVE; });
        LOGERROR("RaftReplDev::destroy_group failed {}", err);
        co_return err;
    }

    LOGINFO("Raft repl dev destroy_group={}", group_id_str());
    co_return co_await m_destroy_promise;
}

void RaftReplDev::use_config(json_superblk raft_config_sb) { m_raft_config_sb = std::move(raft_config_sb); }

void RaftReplDev::on_create_snapshot(nuraft::snapshot& s, nuraft::async_result< bool >::handler_type& when_done) {
    RD_LOGD(NO_TRACE_ID, "create_snapshot last_idx={}/term={}", s.get_last_log_idx(), s.get_last_log_term());
    auto snp_ctx = std::make_shared< nuraft_snapshot_context >(s);
    auto result = sisl::async::sync_get(m_listener->create_snapshot(snp_ctx));
    auto null_except = std::shared_ptr< std::exception >();
    HS_REL_ASSERT(bool(result), "Not expecting creating snapshot to return false. ");

    // propose truncate boundary on leader if needed
    if (is_leader()) { propose_truncate_boundary(); }

    auto ret_val{true};
    if (when_done) { when_done(ret_val, null_except); }
}

void RaftReplDev::trigger_snapshot_creation(repl_lsn_t compact_lsn, bool wait_for_commit) {
    // Step 1. Update truncation boundary if compact_lsn is specified
    if (compact_lsn >= 0) {
        // Step 1.1 Wait for commit upto compact_lsn if needed
        if (wait_for_commit) {
            RD_LOGI(NO_TRACE_ID, "Waiting for commit upto compact_lsn={}, current_commit_lsn={}", compact_lsn,
                    m_commit_upto_lsn.load());
            while (compact_lsn > m_commit_upto_lsn.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        // Step 1.2 trigger cp_flush to make sure all changes are flushed to disk before updating truncation boundary
        sisl::async::sync_get(hs()->cp_mgr().trigger_cp_flush(true /*force*/));
        RD_LOGI(NO_TRACE_ID, "cp_flush completed before updating truncation boundary to lsn={}", compact_lsn);
        // Step 1.3 Update truncation boundary
        RD_LOGI(NO_TRACE_ID, "Updating truncation boundary to lsn={}, current_truncation_boundary={}", compact_lsn,
                m_truncation_upper_limit.load());
        update_truncation_boundary(compact_lsn);
    }

    // Step 2. Create snapshot manually
    auto result = raft_server()->create_snapshot();
    if (result == 0) {
        RD_LOGE(NO_TRACE_ID, "Failed to create snapshot - another snapshot may be in progress");
        return;
    }
    RD_LOGI(NO_TRACE_ID, "Successfully created snapshot, result log_idx={}", result);

    // Step 3. Make sure logs are compacted upto compact_lsn after snapshot created
    // Since we want to compact logs upto compact_lsn after the snapshot created, here we check the compact_lsn and
    // trigger a compact manually if needed (since logs will only to truncated upto min(m_truncation_upper_limit,
    // snp_idx-snp_distance), there is a that real_compact_lsn < compact_lsn after snapshot created).
    // Note that manual compact may cause concurrency issue with the automatic log compaction in raft server. Currently,
    // it doesn't matter because this API is used in op scenario when members syncup and no new write are handled. If we
    // want to use it in more phase, we need to add lock to avoid concurrency issue.
    if (compact_lsn > 0 && m_compact_lsn.load() < compact_lsn) {
        RD_LOGI(NO_TRACE_ID, "Manually compacting logs upto lsn={} after snapshot, current_compact_lsn={}", compact_lsn,
                m_compact_lsn.load());
        m_data_journal->compact(compact_lsn);
        RD_LOGI(NO_TRACE_ID, "Compacted logs upto lsn={} after snapshot", compact_lsn);
    }

    // Step 4. trigger cp_flush to make sure all changes are flushed to disk after snapshot creation and log compaction
    sisl::async::sync_get(hs()->cp_mgr().trigger_cp_flush(true /*force*/));
    RD_LOGI(NO_TRACE_ID, "cp_flush completed after snapshot creation and log compaction");
    RD_LOGI(NO_TRACE_ID, "snapshot creation and compaction completed");
}

void RaftReplDev::propose_truncate_boundary() {
    init_req_counter counter(pending_request_num);
    auto repl_status = get_replication_status();
    repl_lsn_t leader_commit_idx = m_commit_upto_lsn.load();
    repl_lsn_t minimum_repl_idx = leader_commit_idx;
    for (auto p : repl_status) {
        if (p.id_ == m_my_repl_id) { continue; }
        RD_LOGD(NO_TRACE_ID, "peer_repl_idx={}, minimum_repl_idx={}", p.replication_idx_, minimum_repl_idx);
        minimum_repl_idx = std::min(minimum_repl_idx, static_cast< repl_lsn_t >(p.replication_idx_));
    }
    repl_lsn_t raft_logstore_reserve_threshold = HS_DYNAMIC_CONFIG(resource_limits.raft_logstore_reserve_threshold);
    repl_lsn_t truncation_upper_limit = std::max(leader_commit_idx - raft_logstore_reserve_threshold, minimum_repl_idx);
    RD_LOGD(NO_TRACE_ID,
            "calculated truncation_upper_limit={}, "
            "leader_commit_idx={}, raft_logstore_reserve_threshold={}, minimum_repl_idx={}",
            truncation_upper_limit, leader_commit_idx, raft_logstore_reserve_threshold, minimum_repl_idx);
    if (truncation_upper_limit > 0) {
        auto rreq = repl_req_ptr_t(new repl_req_ctx{});
        auto ctx = truncate_ctx(truncation_upper_limit);

        sisl::blob header(r_cast< uint8_t* >(&ctx), sizeof(truncate_ctx));

        auto status = init_req_ctx(rreq,
                                   repl_key{.server_id = server_id(),
                                            .term = raft_server()->get_term(),
                                            .dsn = m_next_dsn.fetch_add(1),
                                            .traceID = std::numeric_limits< uint64_t >::max()},
                                   journal_type_t::HS_CTRL_UPDATE_TRUNCATION_BOUNDARY, true /* is_proposer */, header,
                                   sisl::blob{}, 0, m_listener);

        if (status != ReplServiceError::OK) {
            RD_LOGE(std::numeric_limits< uint64_t >::max(), "Initializing rreq failed, rreq=[{}], error={}",
                    rreq->to_string(), status);
            return;
        }

        // the rreq will be recreated when appending log, which is a follower-like flow
        // TODO: refactor the rreq creation, we should put it into m_repl_key_req_map before we call propose_to_raft.

        auto err = m_state_machine->propose_to_raft(std::move(rreq));
        if (err != ReplServiceError::OK) {
            // failed to propose to raft to update truncation boundary
            // the update will be retried next create_snapshot, so we just log the error
            RD_LOGW(NO_TRACE_ID, "propose to raft for HS_CTRL_UPDATE_TRUNCATION_BOUNDARY req failed, err={}", err);
        }
    }
}

// 1 before repl_dev.stop() is called, the upper layer should make sure that there is no pending request. so graceful
// shutdown can consider when stopping repl_dev, there is no pending request.
// 2 before the log is appended to log store, repl_dev will guarantee the corresponding data is persisted on disk. so
// even if we do not care about this when stop, it will be ok, since log will replayed after restart.

// we do not have shutdown for async_alloc_write according to the two points above.
void RaftReplDev::async_alloc_write(sisl::blob const& header, sisl::blob const& key, sisl::sg_list const& data,
                                    repl_req_ptr_t rreq, io_batch* batch, trace_id_t tid) {
    if (!rreq) { rreq = repl_req_ptr_t(new repl_req_ctx{}); }
    if (m_repl_svc.auto_forwarding()) {
        // A forwarded write can commit on a new leader after this member reported it failed and freed its blocks.
        RD_LOGW(tid, "Raft channel: async_alloc_write is not supported with auto forwarding");
        m_listener->on_error(ReplServiceError::NOT_IMPLEMENTED, header, key, rreq);
        return;
    }

    {
        auto const guard = m_stage.access();
        if (auto const stage = *guard.get(); stage != repl_dev_stage_t::ACTIVE) {
            RD_LOGW(tid, "Raft channel: Not ready to accept writes, stage={}", enum_name(stage));
            handle_error(rreq,
                         (stage == repl_dev_stage_t::INIT)          ? ReplServiceError::SERVER_IS_JOINING
                             : (stage == repl_dev_stage_t::UNREADY) ? ReplServiceError::UNREADY_STATE
                                                                    : ReplServiceError::SERVER_IS_LEAVING);
            return;
        }
    }

    auto status = init_req_ctx(rreq,
                               repl_key{.server_id = server_id(),
                                        .term = raft_server()->get_term(),
                                        .dsn = m_next_dsn.fetch_add(1),
                                        .traceID = tid},
                               data.size ? journal_type_t::HS_DATA_LINKED : journal_type_t::HS_DATA_INLINED,
                               true /* is_proposer */, header, key, data.size, m_listener);

    if (status != ReplServiceError::OK) {
        RD_LOGI(tid, "Initializing rreq failed error={}, failing this req", status);
        handle_error(rreq, status);
        return;
    }

    RD_LOGD(tid, "repl_key [{}], header size [{}] bytes, user_key size [{}] bytes, data size [{}] bytes", rreq->rkey(),
            header.size(), key.size(), data.size);

    // Add the request to the repl_dev_rreq map, it will be accessed throughout the life cycle of this request
    auto const happened = m_repl_key_req_map.emplace(rreq->rkey(), rreq);
    RD_DBG_ASSERT(happened, "Duplicate repl_key={} found in the map", rreq->rkey().to_string());

    // If it is header only entry, directly propose to the raft
    if (rreq->has_linked_data()) {
        if (rreq->is_proposer() && rreq->has_state(repl_req_state_t::DATA_COMMITTED)) {
            RD_LOGE(tid, "data blks has already been allocated and committed, failing this req");
            handle_error(rreq, ReplServiceError::DATA_DUPLICATED);
            return;
        }

        // Push the data to all followers if push data is enabled
        if (rreq->is_push_data_enabled()) {
#ifdef _PRERELEASE
            if (iomgr_flip::instance()->test_flip("disable_leader_push_data")) {
                RD_LOGD(tid, "Simulating push data failure, so that all the follower will have to fetch data");
            } else
                push_data_to_all_followers(rreq, data);
#else
            push_data_to_all_followers(rreq, data);
#endif
        }

        COUNTER_INCREMENT(m_metrics, total_write_cnt, 1);
        COUNTER_INCREMENT(m_metrics, outstanding_data_write_cnt, 1);

        auto const data_write_start_time = Clock::now();
        // Write the data
        sisl::async::detach_then(data_service().async_write(data, rreq->local_blkid()),
                                 [this, rreq, data_write_start_time](iomgr::io_result const& r) {
                                     // update outstanding no matter error or not;
                                     COUNTER_DECREMENT(m_metrics, outstanding_data_write_cnt, 1);

                                     if (!r) {
                                         auto const& err = r.error();
                                         HS_DBG_ASSERT(
                                             false, "Error in writing data, err_code={}, category={}, err_message={}",
                                             err.value(), err.category().name(), err.message());
                                         handle_error(rreq, ReplServiceError::DRIVE_WRITE_ERROR);
                                     } else {
                                         // update metrics for originated rreq;
                                         const auto write_num_pieces = rreq->local_blkid().num_pieces();
                                         HISTOGRAM_OBSERVE(m_metrics, rreq_pieces_per_write, write_num_pieces);
                                         HISTOGRAM_OBSERVE(m_metrics, rreq_data_write_latency_us,
                                                           get_elapsed_time_us(data_write_start_time));
                                         HISTOGRAM_OBSERVE(m_metrics, rreq_total_data_write_latency_us,
                                                           get_elapsed_time_us(rreq->created_time()));

                                         auto raft_status = m_state_machine->propose_to_raft(rreq);
                                         if (raft_status != ReplServiceError::OK) { handle_error(rreq, raft_status); }
                                     }
                                 });
    } else {
        RD_LOGT(tid, "Skipping data channel send since value size is 0");
        rreq->add_state(repl_req_state_t::DATA_WRITTEN);
        auto raft_status = m_state_machine->propose_to_raft(rreq);
        if (raft_status != ReplServiceError::OK) { handle_error(rreq, raft_status); }
    }
}

async_status RaftReplDev::propose(sisl::blob const& msg, trace_id_t tid) {
    init_req_counter counter(pending_request_num);
    if (is_stopping()) { return make_async_error<>(ReplServiceError::STOPPING); }
    {
        auto const guard = m_stage.access();
        if (auto const stage = *guard.get(); stage != repl_dev_stage_t::ACTIVE) {
            RD_LOGW(tid, "Raft channel: Not ready to accept proposals, stage={}", enum_name(stage));
            return make_async_error<>((stage == repl_dev_stage_t::INIT)          ? ReplServiceError::SERVER_IS_JOINING
                                          : (stage == repl_dev_stage_t::UNREADY) ? ReplServiceError::UNREADY_STATE
                                                                                 : ReplServiceError::SERVER_IS_LEAVING);
        }
    }
    if (is_in_quiescence()) { return make_async_error<>(ReplServiceError::QUIESCENCE_STATE); }

    auto buf = nuraft::buffer::alloc(sizeof(repl_journal_entry) + msg.size());
    auto* jentry = new (buf->data_begin()) repl_journal_entry();
    jentry->code = journal_type_t::HS_APP_CTRL;
    jentry->traceID = tid;
    jentry->server_id = server_id();
    jentry->dsn = 0;
    jentry->user_header_size = msg.size();
    jentry->key_size = 0;
    jentry->value_size = 0;
    if (msg.size()) { std::memcpy(uintptr_cast(jentry) + sizeof(repl_journal_entry), msg.cbytes(), msg.size()); }

    auto completion = std::make_shared< sisl::async::value_awaitable< ReplServiceError > >();
    auto ret = raft_server()->append_entries_ext({buf}, nuraft::raft_server::req_ext_params{});
    if (!ret) { return make_async_error<>(ReplServiceError::FAILED); }

    // A forwarded result is accepted only when the leader's reply arrives, so success is judged here, not at return.
    ret->when_ready(nuraft::cmd_result< raft_buf_ptr_t >::handler_type2{[completion, tid, rdev = identify_str()](
                                                                            nuraft::cmd_result< raft_buf_ptr_t >& r,
                                                                            nuraft::ptr< std::exception >&) {
        auto const code = r.get_result_code();
        auto const err = (code != nuraft::cmd_result_code::OK) ? RaftReplService::to_repl_error(code)
            : r.get_accepted()                                 ? ReplServiceError::OK
                                                               : ReplServiceError::FAILED;
        LOGDEBUGMOD(replication, "[traceID={}] [{}] Raft channel: propose completed, result_code={} accepted={} err={}",
                    tid, rdev, static_cast< int >(code), r.get_accepted(), err);
        completion->complete(err);
    }});

    return [](std::shared_ptr< sisl::async::value_awaitable< ReplServiceError > > completion) -> async_status {
        if (auto const err = co_await *completion; err != ReplServiceError::OK) {
            co_return std::unexpected(make_error_condition(err));
        }
        co_return ok();
    }(std::move(completion));
}

void RaftReplDev::push_data_to_all_followers(repl_req_ptr_t rreq, sisl::sg_list const& data) {
    auto& builder = rreq->create_fb_builder();

    // Prepare the rpc request packet with all repl_reqs details
    builder.FinishSizePrefixed(CreatePushDataRequest(
        builder, rreq->traceID(), server_id(), rreq->term(), rreq->dsn(),
        builder.CreateVector(rreq->header().cbytes(), rreq->header().size()),
        builder.CreateVector(rreq->key().cbytes(), rreq->key().size()), data.size, get_time_since_epoch_ms()));

    rreq->m_pkts = sisl::io_blob::sg_list_to_ioblob_list(data);
    rreq->m_pkts.insert(rreq->m_pkts.begin(), sisl::io_blob{builder.GetBufferPointer(), builder.GetSize(), false});

    /*RD_LOGI("Data Channel: Pushing data to all followers: rreq=[{}] data=[{}]", rreq->to_string(),
           flatbuffers::FlatBufferToString(builder.GetBufferPointer() + sizeof(flatbuffers::uoffset_t),
                                           PushDataRequestTypeTable()));*/

    // Broadcast the push to every follower and release the packet buffers once all replies are in. This is
    // fire-and-forget: detach() starts the coroutine and returns immediately.
    sisl::async::detach(push_data_coro(std::move(rreq), get_active_peers()));
}

// Fans the push out to all followers via when_all and releases the rreq packet buffers when every reply is
// in. Per-peer errors are intentionally swallowed (just logged): a follower that misses the push will fetch
// the data instead -- so when_all (which never short-circuits on a child error) is exactly the right
// primitive. rreq/peers are taken BY VALUE (copied into the coroutine frame); `this` is the long-lived repl
// dev, so capturing it implicitly is safe.
sisl::async::task< void > RaftReplDev::push_data_coro(repl_req_ptr_t rreq, std::set< replica_id_t > peers) {
    std::vector< nuraft_mesg::null_async_task > calls;
    calls.reserve(peers.size());
    for (auto const& peer : peers) {
        RD_LOGD(rreq->traceID(), "Data Channel: Pushing data to follower {}, rreq=[{}]", peer, rreq->to_string());
        calls.push_back(group_msg_service()->data_service_request_unidirectional(peer, PUSH_DATA, rreq->m_pkts));
    }
    auto const results = co_await sisl::async::when_all(std::move(calls)); // vector< nuraft_mesg::result< void > >
    for (auto const& r : results) {
        if (!r) {
            RD_LOGI(rreq->traceID(), "Data Channel: Error in pushing data to all followers: rreq=[{}] error={}",
                    rreq->to_string(), r.error().message());
        }
    }
    RD_LOGD(rreq->traceID(), "Data Channel: Data push completed for rreq=[{}]", rreq->to_compact_string());
    rreq->release_fb_builder(); // release the buffer that holds the packets
    rreq->m_pkts.clear();
    co_return;
}

void RaftReplDev::on_push_data_received(intrusive< sisl::GenericRpcData >& rpc_data) {
    auto const push_data_rcv_time = Clock::now();
    auto const& incoming_buf = rpc_data->request_blob();
    if (!incoming_buf.cbytes()) {
        RD_LOGW(NO_TRACE_ID, "Data Channel: PushData received with empty buffer, ignoring this call");
        rpc_data->send_response();
        return;
    }

    auto const fb_size =
        flatbuffers::ReadScalar< flatbuffers::uoffset_t >(incoming_buf.cbytes()) + sizeof(flatbuffers::uoffset_t);
    auto push_req = GetSizePrefixedPushDataRequest(incoming_buf.cbytes());
    if (fb_size + push_req->data_size() != incoming_buf.size()) {
        RD_LOGW(NO_TRACE_ID,
                "Data Channel: PushData received with size mismatch, header size {}, data size {}, received size {}",
                fb_size, push_req->data_size(), incoming_buf.size());
        rpc_data->send_response();
        return;
    }
    sisl::blob header = sisl::blob{push_req->user_header()->Data(), push_req->user_header()->size()};
    sisl::blob key = sisl::blob{push_req->user_key()->Data(), push_req->user_key()->size()};
    repl_key rkey{.server_id = push_req->issuer_replica_id(),
                  .term = push_req->raft_term(),
                  .dsn = push_req->dsn(),
                  .traceID = push_req->trace_id()};
    auto const req_orig_time_ms = push_req->time_ms();

    RD_LOGD(rkey.traceID, "Data Channel: PushData received: time diff={} ms.", get_elapsed_time_ms(req_orig_time_ms));

#ifdef _PRERELEASE
    if (iomgr_flip::instance()->test_flip("drop_push_data_request")) {
        RD_LOGI(rkey.traceID,
                "Data Channel: Flip is enabled, skip on_push_data_received to simulate fetch remote data, "
                "server_id={}, term={}, dsn={}",
                push_req->issuer_replica_id(), push_req->raft_term(), push_req->dsn());
        rpc_data->send_response();
        return;
    }
#endif

    auto rreq = applier_create_req(rkey, journal_type_t::HS_DATA_LINKED, header, key, push_req->data_size(),
                                   true /* is_data_channel */);
    if (rreq == nullptr) {
        RD_LOGE(rkey.traceID,
                "Data Channel: Creating rreq on applier has failed, will ignore the push and let Raft channel send "
                "trigger a fetch explicitly if needed. rkey={}",
                rkey.to_string());
        rpc_data->send_response();
        return;
    }

    if (!rreq->save_pushed_data(rpc_data, incoming_buf.cbytes() + fb_size, push_req->data_size())) {
        RD_LOGT(rkey.traceID, "Data Channel: Data already received for rreq=[{}], ignoring this data",
                rreq->to_string());
        rpc_data->send_response();
        return;
    }

    COUNTER_INCREMENT(m_metrics, total_write_cnt, 1);
    COUNTER_INCREMENT(m_metrics, outstanding_data_write_cnt, 1);

    // Schedule a write and upon completion, mark the data as written.
    sisl::async::detach_then(
        data_service().async_write(r_cast< const char* >(rreq->data()), push_req->data_size(), rreq->local_blkid()),
        [this, rreq, push_data_rcv_time](iomgr::io_result const& r) {
            // update outstanding no matter error or not;
            COUNTER_DECREMENT(m_metrics, outstanding_data_write_cnt, 1);

            if (!r) {
                auto const& err = r.error();
                COUNTER_INCREMENT(m_metrics, write_err_cnt, 1);
                RD_DBG_ASSERT(false, "Error in writing data, error_code={},category={}, err_message={}", err.value(),
                              err.category().name(), err.message());
                handle_error(rreq, ReplServiceError::DRIVE_WRITE_ERROR);
            } else {
                rreq->release_data();
                rreq->add_state(repl_req_state_t::DATA_WRITTEN);
                rreq->m_data_written_promise.complete({});
                // if rreq create time is earlier than push_data receive time, that means the rreq was created by raft
                // channel log. Otherwise set to zero as rreq is created by data channel.
                const auto data_log_diff_us =
                    push_data_rcv_time.time_since_epoch().count() > rreq->created_time().time_since_epoch().count()
                    ? get_elapsed_time_us(rreq->created_time(), push_data_rcv_time)
                    : 0;

                auto const data_write_latency = get_elapsed_time_us(push_data_rcv_time);
                auto const total_data_write_latency = get_elapsed_time_us(rreq->created_time());
                auto const write_num_pieces = rreq->local_blkid().num_pieces();

                HISTOGRAM_OBSERVE(m_metrics, rreq_pieces_per_write, write_num_pieces);
                HISTOGRAM_OBSERVE(m_metrics, rreq_push_data_latency_us, data_write_latency);
                HISTOGRAM_OBSERVE(m_metrics, rreq_total_data_write_latency_us, total_data_write_latency);

                RD_LOGD(rreq->traceID(),
                        "Data Channel: Data write completed for rreq=[{}], time_diff_data_log_us={}, "
                        "data_write_latency_us={}, total_data_write_latency_us(rreq creation to write complete)={}, "
                        "local_blkid.num_pieces={}",
                        rreq->to_compact_string(), data_log_diff_us, data_write_latency, total_data_write_latency,
                        write_num_pieces);
            }
        });
}

repl_req_ptr_t RaftReplDev::applier_create_req(repl_key const& rkey, journal_type_t code, sisl::blob const& user_header,
                                               sisl::blob const& key, uint32_t data_size, bool is_data_channel,
                                               int64_t lsn) {
    if (is_data_channel) RD_DBG_ASSERT(-1 == lsn, "lsn from data channel should always be -1 , got lsn {}", lsn);

    auto const new_req = repl_req_ptr_t(new repl_req_ctx());
    repl_req_ptr_t rreq;
    auto const happened =
        m_repl_key_req_map.try_emplace_or_cvisit(rkey, new_req, [&rreq](auto const& entry) { rreq = entry.second; });
    if (happened) { rreq = new_req; }
    RD_DBG_ASSERT((rreq != nullptr), "Unexpected error in map_repl_key_to_req");

    if (!happened) {
        // We already have the entry in the map, reset its start time to prevent it from being incorrectly gc during
        // use.
        rreq->set_created_time();
        // Check if we are already allocated the blk by previous caller, in that case we need to return the req.
        if (rreq->has_state(repl_req_state_t::BLK_ALLOCATED)) {
            // Do validation if we have the correct mapping
            // RD_REL_ASSERT(blob_equals(user_header, rreq->header), "User header mismatch for repl_key={}",
            //              rkey.to_string());
            // RD_REL_ASSERT(blob_equals(user_key, rreq->key), "User key mismatch for repl_key={}", rkey.to_string());
            RD_LOGT(rkey.traceID, "Repl_key=[{}] already received  ", rkey.to_string());
            return rreq;
        }
    }

    // rreq->init will allocate the block if it has linked data.
    auto status =
        init_req_ctx(rreq, rkey, code, m_raft_server_id == rkey.server_id, user_header, key, data_size, m_listener);

    if (status != ReplServiceError::OK) {
        RD_LOGD(rkey.traceID, "For Repl_key=[{}] alloc hints returned error={}, failing this req", rkey.to_string(),
                status);
        if (status == ReplServiceError::NO_SPACE_LEFT && !is_data_channel && !rreq->is_proposer()) {
            RD_LOGD(rkey.traceID, "Repl_key=[{}] got no_space_left error on follower as lsn={}", rkey.to_string(), lsn);
            m_latch_lsn.store(lsn);
            m_listener->on_no_space_left(lsn, user_header);
        } else {
            RD_LOGD(
                rkey.traceID,
                "For Repl_key=[{}] alloc hints returned error={}, failing this req, data_channel: {}, is_proposer: {} ",
                rkey.to_string(), status, is_data_channel, rreq->is_proposer());
        }
        // Do not call handle_error here, because handle_error is for rreq which needs to be terminated. This one can be
        // retried.
        return nullptr;
    }

    RD_LOGD(rkey.traceID, "in follower_create_req: rreq={}, addr=0x{:x}", rreq->to_string(),
            reinterpret_cast< uintptr_t >(rreq.get()));
    return rreq;
}

repl_req_ptr_t RaftReplDev::applier_create_app_ctrl_req(repl_key const& rkey, raft_buf_ptr_t const& journal_buf) {
    auto rreq = repl_req_ptr_t(new repl_req_ctx());
    // Not gated on quiescence like init_req_ctx: the entry allocates no blocks and NuRaft is already appending it.
    rreq->init(rkey, journal_type_t::HS_APP_CTRL, false /* is_proposer */, sisl::blob{}, sisl::blob{}, 0, m_listener);
    rreq->change_raft_journal_buf(journal_buf, true /* adjust_hdr_key */);
    return rreq;
}

sisl::async::task< void > RaftReplDev::notify_after_data_written(std::vector< repl_req_ptr_t >* rreqs) {
    // Each awaiter holds a strong ref to its rreq (captured by value into the coroutine frame), so the
    // m_data_written_promise it awaits stays alive even if the caller releases its references.
    auto await_written = [](repl_req_ptr_t rreq) -> sisl::async::task< std::monostate > {
        co_return co_await rreq->m_data_written_promise;
    };

    std::vector< sisl::async::task< std::monostate > > futs;
    futs.reserve(rreqs->size());
    std::vector< repl_req_ptr_t > unreceived_data_reqs;

    // Walk through the list of requests and wait for the data to be received and written
    for (auto const& rreq : *rreqs) {
        if (!rreq->has_linked_data()) { continue; }
        auto const status = uint32_cast(rreq->state());
        if (status & uint32_cast(repl_req_state_t::DATA_WRITTEN)) {
            RD_LOGD(rreq->traceID(), "Data written and blkid mapped: rkey=[{}]", rreq->to_compact_string());
            continue;
        }

        if (!(status & uint32_cast(repl_req_state_t::DATA_RECEIVED))) {
            // This is a relatively rare scenario which can happen, where the data is not received or localized yet,
            // because it was called as part of pack/unpack i.e bulk data transfer for a new replica. For these
            // cases, the first step of localization doesn't happen (because raft isn't going to give us
            // append_entry handler callback). Hence we do that step of receiving data now. The same scenario can
            // happen in case of leader is not the propose (i.e raft forwarding is enabled)
            unreceived_data_reqs.emplace_back(rreq);
        } else {
            futs.emplace_back(await_written(rreq));
        }
    }

    if (!unreceived_data_reqs.empty()) {
        // Wait 10 times the actual data fetch timeout during normal scenario. We do that because, unlike in normal
        // scenario where can reject the append and let raft retry the log_entry send (which will cause fetch
        // retry), this flow can't fail or reject. So only option is to wait longer and if it fails, either a) Crash
        // this node and let addition of new raft server fail (or) b) Make this node is unavailable for read and
        // allow it to write (which is an incorrect data) and let remediation flow, replace this node. This atleast
        // allow other repl_dev's in the system accessibly instead of crashing the entire node.
        //
        // TODO: We are doing option a) now, but we should support option b)
        if (!wait_for_data_receive(unreceived_data_reqs, HS_DYNAMIC_CONFIG(consensus.data_receive_timeout_ms) * 10)) {
            HS_REL_ASSERT(false, "Data fetch timeout, should not happen");
        }
        for (auto const& rreq : unreceived_data_reqs) {
            futs.emplace_back(await_written(rreq));
        }
    }

    // All the entries are done already, no need to wait
    if (futs.size() == 0) { co_return; }

    co_await sisl::async::when_all(std::move(futs));
#ifndef NDEBUG
    for (auto const& rreq : *rreqs) {
        if ((rreq == nullptr) || (!rreq->has_linked_data())) { continue; }
        HS_DBG_ASSERT(rreq->has_state(repl_req_state_t::DATA_WRITTEN),
                      "Data written promise raised without updating DATA_WRITTEN state for rkey={}",
                      rreq->rkey().to_string());
        RD_LOGD(rreq->traceID(), "Data write completed and blkid mapped: rreq=[{}]", rreq->to_compact_string());
    }
#endif
    RD_LOGT(NO_TRACE_ID, "{} pending reqs's data are written", rreqs->size());
    co_return;
}

bool RaftReplDev::wait_for_data_receive(std::vector< repl_req_ptr_t > const& rreqs, uint64_t timeout_ms,
                                        std::vector< repl_req_ptr_t >* timeout_rreqs) {
    // Each awaiter holds a strong ref to its rreq, so the m_data_received_promise it awaits stays alive even past
    // the timeout below (the detached fan-out may still be pending; it keeps the rreq alive until completion).
    auto await_received = [](repl_req_ptr_t rreq) -> sisl::async::task< std::monostate > {
        co_return co_await rreq->m_data_received_promise;
    };

    std::vector< sisl::async::task< std::monostate > > futs;
    std::vector< repl_req_ptr_t > only_wait_reqs;
    only_wait_reqs.reserve(rreqs.size());
    futs.reserve(rreqs.size());

    for (auto const& rreq : rreqs) {
        if ((rreq == nullptr) || (!rreq->has_linked_data()) || (rreq->has_state(repl_req_state_t::DATA_RECEIVED))) {
            continue;
        }
        only_wait_reqs.emplace_back(rreq);
        futs.emplace_back(await_received(rreq));
    }

    // All the data has been received already, no need to wait
    if (futs.size() == 0) { return true; }

    // If we are currently in resync mode, we can fetch the data immediately. Otherwise, stage it and wait for
    // sometime before do an explicit fetch. This is so that, it is possible raft channel has come ahead of data
    // channel and waiting for sometime avoid expensive fetch. On steady state, after a little bit of wait data
    // would be reached automatically.
    RD_LOGD(NO_TRACE_ID,
            "We haven't received data for {} out {} in reqs batch, will fetch and wait for {} ms, in_resync_mode()={} ",
            only_wait_reqs.size(), rreqs.size(), timeout_ms, is_resync_mode());

    // We are yet to support reactive fetch from remote.
    if (is_resync_mode()) {
        check_and_fetch_remote_data(only_wait_reqs);
    } else {
        m_repl_svc.add_to_fetch_queue(shared_from_this(), only_wait_reqs);
    }

    // block waiting here until all the futs are ready (data channel filled in and promises are made);
    auto all_futs_ready =
        sisl::async::sync_wait_for(sisl::async::when_all(std::move(futs)), std::chrono::milliseconds(timeout_ms));
    if (!all_futs_ready && timeout_rreqs != nullptr) {
        timeout_rreqs->clear();
        // await_ready() == true iff that rreq's data-received promise has already completed.
        for (size_t i{0}; i < only_wait_reqs.size(); ++i) {
            if (!only_wait_reqs[i]->m_data_received_promise.await_ready()) {
                timeout_rreqs->emplace_back(only_wait_reqs[i]);
            }
        }
        all_futs_ready = timeout_rreqs->empty();
    }
    return all_futs_ready;
}

void RaftReplDev::check_and_fetch_remote_data(std::vector< repl_req_ptr_t > rreqs) {
    // Same gate as on_fetch_data_received, on the sending side: once this dev is no longer ACTIVE, the reaper calls
    // leave_group(), which frees the raft server that group_msg_service() resolves the originator through. Register
    // the request before checking, so the reaper's stop() either waits for it or this check sees is_stopping().
    incr_pending_request_num();
    if (is_stopping() || (get_stage() != repl_dev_stage_t::ACTIVE)) {
        RD_LOGD(NO_TRACE_ID, "Data Channel: not fetching data while not active (stopping={} stage={})", is_stopping(),
                static_cast< int >(get_stage()));
        decr_pending_request_num();
        return;
    }

    auto total_size_to_fetch = 0ul;
    std::vector< repl_req_ptr_t > next_batch_rreqs;
    auto const max_batch_size = HS_DYNAMIC_CONFIG(consensus.data_fetch_max_size_kb) * 1024ull;
    auto const originator = rreqs.front()->remote_blkid().server_id;

    for (auto const& rreq : rreqs) {
        auto const cur_state = uint32_cast(rreq->state());
        if (cur_state == uint32_cast(repl_req_state_t::ERRORED)) {
            RD_LOGD(rreq->traceID(), "rreq=[{}] already errored out, ignoring the fetch", rreq->to_compact_string());
            continue;
        } else if (cur_state == uint32_cast(repl_req_state_t::DATA_RECEIVED)) {
            // We already received the data before, just ignore this data
            RD_LOGD(rreq->traceID(), "Data already received for rreq=[{}], ignoring the fetch",
                    rreq->to_compact_string());
            continue;
        }

        RD_REL_ASSERT_EQ(
            rreq->remote_blkid().server_id, originator,
            "Batch of remote pull has different originator, not expected, continuing can cause data corruption");

        auto const size = rreq->remote_blkid().blkid.blk_count() * get_blk_size();
        if ((total_size_to_fetch + size) >= max_batch_size) {
            fetch_data_from_remote(std::move(next_batch_rreqs));
            next_batch_rreqs.clear();
            total_size_to_fetch = 0;
        }

        total_size_to_fetch += size;
        next_batch_rreqs.emplace_back(rreq);
    }
    fetch_data_from_remote(std::move(next_batch_rreqs));
    decr_pending_request_num();
}

void RaftReplDev::fetch_data_from_remote(std::vector< repl_req_ptr_t > rreqs) {
    if (rreqs.size() == 0) { return; }

    std::vector< ::flatbuffers::Offset< RequestEntry > > entries;
    entries.reserve(rreqs.size());

    shared< flatbuffers::FlatBufferBuilder > builder = std::make_shared< flatbuffers::FlatBufferBuilder >();
    RD_LOGD(NO_TRACE_ID, "Data Channel : FetchData from remote: rreq.size={}, my server_id={}", rreqs.size(),
            server_id());
    auto const& originator = rreqs.front()->remote_blkid().server_id;

    for (auto const& rreq : rreqs) {
        entries.push_back(CreateRequestEntry(*builder, rreq->lsn(), rreq->term(), rreq->dsn(),
                                             builder->CreateVector(rreq->header().cbytes(), rreq->header().size()),
                                             builder->CreateVector(rreq->key().cbytes(), rreq->key().size()),
                                             rreq->remote_blkid().server_id /* blkid_originator */,
                                             builder->CreateVector(rreq->remote_blkid().blkid.serialize().cbytes(),
                                                                   rreq->remote_blkid().blkid.serialized_size())));
        // relax this assert if there is a case in same batch originator can be different (can't think of one now)
        // but if there were to be such case, we need to group rreqs by originator and send them in separate
        // batches;
        RD_DBG_ASSERT_EQ(rreq->remote_blkid().server_id, originator, "Unexpected originator for rreq={}",
                         rreq->to_string());

        RD_LOGT(rreq->traceID(),
                "Fetching data from originator={}, remote: rreq=[{}], remote_blkid={}, my server_id={}", originator,
                rreq->to_string(), rreq->remote_blkid().blkid.to_string(), server_id());
    }

    builder->FinishSizePrefixed(
        CreateFetchData(*builder, CreateFetchDataRequest(*builder, builder->CreateVector(entries))));

    COUNTER_INCREMENT(m_metrics, fetch_rreq_cnt, 1);
    COUNTER_INCREMENT(m_metrics, fetch_total_entries_cnt, rreqs.size());
    COUNTER_INCREMENT(m_metrics, outstanding_data_fetch_cnt, 1);

    // leader can change, on the receiving side, we need to check if the leader is still the one who originated the
    // blkid;
    // Fetch is fire-and-forget: detach() starts the coroutine and returns. Copy originator out of
    // rreqs.front() before rreqs is moved into the coroutine frame -- the reference would otherwise dangle.
    nuraft_mesg::svr_id_t const originator_id = originator;
    incr_pending_request_num(); // released by fetch_data_coro once the fetch is fully handled
    sisl::async::detach(fetch_data_coro(std::move(builder), originator_id, std::move(rreqs)));
}

// Single bidirectional fetch to the originator: on success hands the response to handle_fetch_data_response
// on a worker reactor, on failure fails the still-pending rreqs. builder/originator/rreqs are by-value
// coroutine params (copied into the frame); `this` is the long-lived repl dev. response is
// nuraft_mesg::result = std::expected, so it is tested with operator bool.
sisl::async::task< void > RaftReplDev::fetch_data_coro(shared< flatbuffers::FlatBufferBuilder > builder,
                                                       nuraft_mesg::svr_id_t originator,
                                                       std::vector< repl_req_ptr_t > rreqs) {
    auto const fetch_start_time = Clock::now();
    auto response = co_await group_msg_service()->data_service_request_bidirectional(
        originator, FETCH_DATA,
        sisl::io_blob_list_t{sisl::io_blob{builder->GetBufferPointer(), builder->GetSize(), false /* is_aligned */}});

    COUNTER_DECREMENT(m_metrics, outstanding_data_fetch_cnt, 1);
    auto const fetch_latency_us = get_elapsed_time_us(fetch_start_time);
    HISTOGRAM_OBSERVE(m_metrics, rreq_data_fetch_latency_us, fetch_latency_us);

    RD_LOGT(NO_TRACE_ID, "Data Channel: FetchData from remote completed, time taken={} us", fetch_latency_us);

    if (!response) {
        // if we are here, it means the original who sent the log entries are down.
        // we need to handle error and when the other member becomes leader, it will resend the log entries;
        RD_LOGE(NO_TRACE_ID,
                "Not able to fetching data from originator={}, error={}, probably originator is down. Will "
                "retry when new leader start appending log entries",
                rreqs.front()->remote_blkid().server_id, response.error().message());
        for (auto const& rreq : rreqs) {
            // TODO: Set the data_received promise with error, so that waiting threads can be unblocked and
            // reject the request. Without that, it will timeout and then reject it.

            // We could have get to a scenario, where didn't receive the data at the time of fetch, but we
            // received after issuing fetch and that leader has already switched. In this case, we don't want to
            // fail the request.
            if (!rreq->has_state(repl_req_state_t::DATA_RECEIVED)) {
                handle_error(rreq, RaftReplService::to_repl_error(response.error()));
            }
        }
        COUNTER_INCREMENT(m_metrics, fetch_err_cnt, 1);
        decr_pending_request_num();
        co_return;
    }

    builder->Release();

    iomanager.run_on_forget(iomgr::reactor_regex::random_worker,
                            [this, r = std::move(response.value()), rreqs = std::move(rreqs)]() {
                                handle_fetch_data_response(std::move(r), std::move(rreqs));
                                decr_pending_request_num();
                            });
    co_return;
}

void RaftReplDev::on_fetch_data_received(intrusive< sisl::GenericRpcData >& rpc_data) {
    // A FetchData RPC can land on a gRPC handler thread for a repl dev that is no longer serving: either being torn
    // down (is_stopping, set by stop()) or already removed/destroyed -- leave()/permanent_destroy() move the stage
    // to DESTROYED/PERMANENT_DESTROYED but DO NOT unbind this data-service handler, so the binding outlives the
    // dev's active life and a late fetch would dereference a freed/null data layer (get_blk_size() -> null
    // m_data_service, m_listener). Reject anything not ACTIVE (the same readiness gate every other handler uses);
    // the follower simply retries the fetch. Register the request first so stop() drains an in-flight fetch before
    // teardown rather than racing past a just-starting one.
    incr_pending_request_num();
    if (is_stopping() || (get_stage() != repl_dev_stage_t::ACTIVE)) {
        RD_LOGD(NO_TRACE_ID, "Data Channel: FetchData received while not active (stopping={} stage={}), ignoring",
                is_stopping(), static_cast< int >(get_stage()));
        rpc_data->send_response();
        decr_pending_request_num();
        return;
    }

    auto const& incoming_buf = rpc_data->request_blob();
    if (!incoming_buf.cbytes()) {
        RD_LOGW(NO_TRACE_ID, "Data Channel: PushData received with empty buffer, ignoring this call");
        rpc_data->send_response();
        decr_pending_request_num();
        return;
    }
    auto fetch_req = GetSizePrefixedFetchData(incoming_buf.cbytes());

    RD_LOGT(NO_TRACE_ID, "Data Channel: FetchData received: fetch_req.size={}",
            fetch_req->request()->entries()->size());

    // on_fetch_data is a lazy coroutine that when_all defers, and it takes blkid/sgs (and header) BY REFERENCE.
    // So those args must outlive the deferral -- persist them in reserved (no realloc) vectors and pass stable
    // .back() references; the vectors are then moved into the completion continuation so they live across when_all.
    std::vector< sisl::sg_list > sgs_vec;
    std::vector< multi_blk_id > blkids_vec;
    std::vector< sisl::blob > headers_vec;
    std::vector< sisl::async::task< iomgr::io_result > > futs;
    auto const n_entries = fetch_req->request()->entries()->size();
    sgs_vec.reserve(n_entries);
    blkids_vec.reserve(n_entries);
    headers_vec.reserve(n_entries);
    futs.reserve(n_entries);

    for (auto const& req : *(fetch_req->request()->entries())) {
        auto const& lsn = req->lsn();
        auto const& originator = req->blkid_originator();
        auto const& remote_blkid = req->remote_blkid();
        multi_blk_id local_blkid;
        local_blkid.deserialize(sisl::blob{remote_blkid->Data(), remote_blkid->size()}, true /* copy */);
        // prepare the sgs data buffer to read into;
        auto const total_size = local_blkid.blk_count() * get_blk_size();
        sisl::sg_list sgs;
        sgs.size = total_size;
        sgs.iovs.emplace_back(
            iovec{.iov_base = iomanager.iobuf_alloc(get_blk_size(), total_size), .iov_len = total_size});

        // accumulate the sgs for later use (send back to the requester));
        sgs_vec.push_back(sgs);
        blkids_vec.push_back(local_blkid);

        if (originator != server_id()) {
            RD_LOGD(NO_TRACE_ID, "non-originator FetchData received:  dsn={} lsn={} originator={}, my_server_id={}",
                    req->dsn(), lsn, originator, server_id());
        } else {
            RD_LOGT(NO_TRACE_ID, "Data Channel: FetchData received:  dsn={} lsn={}", req->dsn(), lsn);
        }

        auto const& header = req->user_header();
        headers_vec.push_back(sisl::blob{header->Data(), header->size()});
        RD_LOGT(NO_TRACE_ID, "Data Channel: FetchData handled, my_blkid={}", local_blkid.to_string());
        // Pass the persistent vector elements (stable: vectors are reserved) by reference -- the local sgs/
        // local_blkid/header above would dangle once this loop iteration ends, before the deferred task runs.
        futs.emplace_back(m_listener->on_fetch_data(lsn, headers_vec.back(), blkids_vec.back(), sgs_vec.back()));
    }

    // Fan out the reads concurrently; respond once all complete (non-blocking -- this is an RPC handler).
    sisl::async::detach_then(
        sisl::async::when_all(std::move(futs)),
        [this, rpc_data = std::move(rpc_data), sgs_vec = std::move(sgs_vec), blkids_vec = std::move(blkids_vec),
         headers_vec = std::move(headers_vec)](std::vector< iomgr::io_result > const& results) {
            // Reads are done; release the drain hold taken at entry. Remaining work (buffer free, send_response)
            // touches only global iomgr state and the self-owned rpc_data, not destroyable repl-dev state.
            decr_pending_request_num();
            for (auto const& r : results) {
                if (!r) {
                    auto const& err = r.error();
                    // if read data failed, we should ignore the rpc_data and let the follower retry the fetch
                    RD_LOGD(NO_TRACE_ID,
                            "Data Channel: Error happens when fetching data. value={}, category={}, err_message={}, "
                            "ignoring this call",
                            err.value(), err.category().name(), err.message());

                    for (auto const& sgs : sgs_vec) {
                        for (auto const& iov : sgs.iovs) {
                            iomanager.iobuf_free(reinterpret_cast< uint8_t* >(iov.iov_base));
                        }
                    }
                    rpc_data->send_response();
                    return;
                }
            }

            RD_LOGT(NO_TRACE_ID, "Data Channel: FetchData data read completed for {} buffers", sgs_vec.size());

            // now prepare the io_blob_list to response back to requester;
            nuraft_mesg::io_blob_list_t pkts = sisl::io_blob_list_t{};
            for (auto const& sgs : sgs_vec) {
                auto const ret = sisl::io_blob::sg_list_to_ioblob_list(sgs);
                pkts.insert(pkts.end(), ret.begin(), ret.end());
            }

            rpc_data->set_comp_cb([sgs_vec = std::move(sgs_vec)](boost::intrusive_ptr< sisl::GenericRpcData >&) {
                for (auto const& sgs : sgs_vec) {
                    for (auto const& iov : sgs.iovs) {
                        iomanager.iobuf_free(reinterpret_cast< uint8_t* >(iov.iov_base));
                    }
                }
            });

            rpc_data->send_response(pkts);
        });
}

void RaftReplDev::handle_fetch_data_response(sisl::GenericClientResponse response,
                                             std::vector< repl_req_ptr_t > rreqs) {
    auto resp_blob = response.response_blob();
    auto raw_data = resp_blob.cbytes();
    auto total_size = resp_blob.size();

    if (!total_size || !raw_data) {
        RD_LOGW(NO_TRACE_ID, "Empty response from remote!");
        return;
    }

    COUNTER_INCREMENT(m_metrics, fetch_total_blk_size, total_size);

    RD_LOGD(NO_TRACE_ID, "Data Channel: FetchData completed for {} requests", rreqs.size());

    for (auto const& rreq : rreqs) {
        auto const data_size = rreq->remote_blkid().blkid.blk_count() * get_blk_size();

        if (!rreq->save_fetched_data(response, raw_data, data_size)) {
            RD_DBG_ASSERT(rreq->local_blkid().is_valid(), "Invalid blkid for rreq={}", rreq->to_string());
            auto const local_size = rreq->local_blkid().blk_count() * get_blk_size();
            RD_DBG_ASSERT_EQ(data_size, local_size, "Data size mismatch for rreq={} remote size: {}, local size: {}",
                             rreq->to_string(), data_size, local_size);

            RD_LOGT(rreq->traceID(),
                    "Data Channel: Data already received for rreq=[{}], skip and move on to next rreq.",
                    rreq->to_compact_string());
        } else {
            auto const data_write_start_time = Clock::now();
            COUNTER_INCREMENT(m_metrics, total_write_cnt, 1);
            COUNTER_INCREMENT(m_metrics, outstanding_data_write_cnt, 1);
            sisl::async::detach_then(
                data_service().async_write(r_cast< const char* >(rreq->data()), data_size, rreq->local_blkid()),
                [this, rreq, data_write_start_time](iomgr::io_result const& r) {
                    // update outstanding no matter error or not;
                    COUNTER_DECREMENT(m_metrics, outstanding_data_write_cnt, 1);
                    auto const data_write_latency = get_elapsed_time_us(data_write_start_time);
                    auto const total_data_write_latency = get_elapsed_time_us(rreq->created_time());
                    auto const write_num_pieces = rreq->local_blkid().num_pieces();

                    HISTOGRAM_OBSERVE(m_metrics, rreq_pieces_per_write, write_num_pieces);
                    HISTOGRAM_OBSERVE(m_metrics, rreq_data_write_latency_us, data_write_latency);
                    HISTOGRAM_OBSERVE(m_metrics, rreq_total_data_write_latency_us, total_data_write_latency);

                    RD_REL_ASSERT(bool(r), "Error in writing data, error_code={}, category={}, err_message={}",
                                  r.error().value(), r.error().category().name(), r.error().message());
                    // TODO: Find a way to return error to the Listener
                    rreq->release_data();
                    rreq->add_state(repl_req_state_t::DATA_WRITTEN);
                    rreq->m_data_written_promise.complete({});

                    RD_LOGD(rreq->traceID(),
                            "Data Channel: Data Write completed rreq=[{}], data_write_latency_us={}, "
                            "total_write_latency_us={}, write_num_pieces={}",
                            rreq->to_compact_string(), data_write_latency, total_data_write_latency, write_num_pieces);
                });

            RD_LOGT(rreq->traceID(),
                    "Data Channel: Data fetched from remote: rreq=[{}], data_size: {}, total_size: {}, local_blkid: {}",
                    rreq->to_compact_string(), data_size, total_size, rreq->local_blkid().to_string());
        }
        raw_data += data_size;
        total_size -= data_size;
    }

    RD_DBG_ASSERT_EQ(total_size, 0, "Total size mismatch, some data is not consumed");
}

void RaftReplDev::commit_blk(repl_req_ptr_t rreq) {
    if (rreq->local_blkid().is_valid()) {
        if (!data_service().commit_blk(rreq->local_blkid())) {
            if (hs()->device_mgr()->is_boot_in_degraded_mode() && m_log_store_replay_done)
                return;
            else
                RD_DBG_ASSERT(false, "fail to commit blk when applying log in non-degraded mode.")
        }
    }
}

void RaftReplDev::handle_rollback(repl_req_ptr_t rreq) {
    // 1. call the listener to rollback
    RD_LOGD(rreq->traceID(), "Rolling back rreq: {}", rreq->to_compact_string());
    m_listener->on_rollback(rreq->lsn(), rreq->header(), rreq->key(), rreq);
    // 2. remove the request from maps
    m_state_machine->unlink_lsn_to_req(rreq->lsn(), rreq);
    if (rreq->op_code() != journal_type_t::HS_APP_CTRL) { m_repl_key_req_map.erase(rreq->rkey()); }

    // 3. free the allocated blocks
    if (rreq->has_state(repl_req_state_t::BLK_ALLOCATED)) {
        auto blkid = rreq->local_blkid();
        sisl::async::detach_then(data_service().async_free_blk(blkid), [this, blkid, rreq](iomgr::io_result const& r) {
            HS_LOG_ASSERT(bool(r), "freeing blkid={} upon error failed, potential to cause blk leak",
                          blkid.to_string());
            RD_LOGD(rreq->traceID(), "Releasing blkid={} freed successfully", blkid.to_string());
        });
    }
    // 4. reset latch lsn
    reset_latch_lsn();
}

void RaftReplDev::handle_commit(repl_req_ptr_t rreq, bool recovery) {
    if (!rreq->has_state(repl_req_state_t::DATA_COMMITTED)) { commit_blk(rreq); }

    auto cur_dsn = m_next_dsn.load(std::memory_order_relaxed);
    while ((rreq->op_code() != journal_type_t::HS_APP_CTRL) && (cur_dsn <= rreq->dsn())) {
        m_next_dsn.compare_exchange_strong(cur_dsn, rreq->dsn() + 1);
    }

    RD_LOGD(rreq->traceID(), "Raft channel: Commit rreq=[{}]", rreq->to_compact_string());
    switch (rreq->op_code()) {
    case journal_type_t::HS_CTRL_DESTROY:
        leave();
        break;
    case journal_type_t::HS_CTRL_START_REPLACE:
        start_replace_member(rreq);
        break;
    case journal_type_t::HS_CTRL_COMPLETE_REPLACE:
        complete_replace_member(rreq);
        break;
    case journal_type_t::HS_CTRL_UPDATE_TRUNCATION_BOUNDARY:
        update_truncation_boundary(r_cast< const truncate_ctx* >(rreq->header().cbytes())->truncation_upper_limit);
        break;
    case journal_type_t::HS_CTRL_REMOVE_MEMBER:
        remove_member(rreq);
        break;
    case journal_type_t::HS_CTRL_CLEAN_REPLACE_TASK:
        clean_replace_member_task(rreq);
        break;
    default:
        m_listener->on_commit(rreq->lsn(), rreq->header(), rreq->key(), {rreq->local_blkid()}, rreq);
        break;
    }

    if (!recovery) {
        auto prev_lsn = m_commit_upto_lsn.exchange(rreq->lsn());
        RD_DBG_ASSERT_GT(rreq->lsn(), prev_lsn,
                         "Out of order commit of lsns, it is not expected in RaftReplDev. cur_lsns={}, prev_lsns={}",
                         rreq->lsn(), prev_lsn);
    }

    // Remove the request from repl_key map only after the listener operation is completed.
    // This prevents unnecessary block allocation in the following scenario:
    // 1. The follower processes a commit for LSN 100 and remove rreq from rep_key map before listener commit
    // 2. The follower receives a duplicate append request from leader and attempts to localize it in 'raft_event' step
    // 3. since the old rreq has been removed, the follower alloc new blks for LSN 100, resulting in unnecessary garbage
    // By deferring the removal of the request until after the listener's commit, the listener can recognize that
    // data already exist for duplicated requests, preventing the unnecessary allocation described in step 3.
    if (rreq->op_code() != journal_type_t::HS_APP_CTRL) { m_repl_key_req_map.erase(rreq->rkey()); }
    // Remove the request from lsn map.
    m_state_machine->unlink_lsn_to_req(rreq->lsn(), rreq);
    if (!rreq->is_proposer()) rreq->clear();
}

void RaftReplDev::handle_config_commit(const repl_lsn_t lsn, raft_cluster_config_ptr_t& new_conf) {
    // when reaching here, the new config has already been applied to the cluster.
    // since we didn't create repl req for config change, we just need to update m_commit_upto_lsn here.
    RD_LOGD(NO_TRACE_ID, "config commit on lsn {}", lsn);
    // keep this variable in case it is needed later
    (void)new_conf;
    auto prev_lsn = m_commit_upto_lsn.load(std::memory_order_relaxed);
    if (prev_lsn >= lsn || !m_commit_upto_lsn.compare_exchange_strong(prev_lsn, lsn)) {
        RD_LOGE(NO_TRACE_ID, "Raft Channel: unexpected log {} committed before config {} committed", prev_lsn, lsn);
    }
}

void RaftReplDev::handle_config_rollback(const repl_lsn_t lsn, raft_cluster_config_ptr_t& conf) {
    RD_LOGD(NO_TRACE_ID, "roll back config on lsn {}", lsn);
    // keep this variable in case it is needed later
    (void)conf;
    m_listener->on_config_rollback(lsn);
    // reset latch lsn
    reset_latch_lsn();
}

void RaftReplDev::handle_error(repl_req_ptr_t const& rreq, ReplServiceError err) {
    if (err == ReplServiceError::OK) { return; }
    RD_LOGE(rreq->traceID(), "Raft Channel: Error in processing rreq=[{}] error={}", rreq->to_string(), err);

    if (!rreq->add_state_if_not_already(repl_req_state_t::ERRORED)) {
        RD_LOGE(rreq->traceID(), "Raft Channel: Error has been added for rreq=[{}] error={}", rreq->to_string(), err);
        return;
    }

    // Remove from the map and thus its no longer accessible from applier_create_req
    if (rreq->op_code() != journal_type_t::HS_APP_CTRL) { m_repl_key_req_map.erase(rreq->rkey()); }

    // Ensure non-volatile lsn not exist because handle_error should not be called after append entries.
    auto exist_rreq = m_state_machine->lsn_to_req(rreq->lsn());
    if (exist_rreq != nullptr && !exist_rreq->is_volatile()) {
        HS_REL_ASSERT(false, "Unexpected: LSN={} is already ready to commit, exist_rreq=[{}]", rreq->lsn(),
                      exist_rreq->to_string());
    }
    if (err == ReplServiceError::DATA_DUPLICATED) {
        RD_LOGE(rreq->traceID(), "Raft Channel: Error in processing rreq=[{}] error={}", rreq->to_string(), err);
        m_listener->on_error(err, rreq->header(), rreq->key(), rreq);
        rreq->clear();
        return;
    }
    if (rreq->op_code() == journal_type_t::HS_DATA_LINKED) {
        // Free the blks which is allocated already
        if (rreq->has_state(repl_req_state_t::BLK_ALLOCATED)) {
            auto blkid = rreq->local_blkid();
            sisl::async::detach_then(data_service().async_free_blk(blkid), [blkid](iomgr::io_result const& r) {
                HS_LOG_ASSERT(bool(r), "freeing blkid={} upon error failed, potential to cause blk leak",
                              blkid.to_string());
            });
        }
    } else if (rreq->op_code() == journal_type_t::HS_CTRL_DESTROY) {
        if (rreq->is_proposer()) {
            RD_LOGE(rreq->traceID(), "Raft Channel: Error in processing rreq=[{}] error={}", rreq->to_string(), err);
            m_destroy_promise.complete(err);
        }
    }

    // TODO: Validate if this is a correct assert or not. Is it possible that the log is already flushed and we receive
    // a new request for the same log?
    // HS_DBG_ASSERT(!(rreq->state.load() & uint32_cast(repl_req_state_t::LOG_FLUSHED)),
    //               "Unexpected state, received error after log is flushed for rreq=[{}]", rreq->to_string());

    if (rreq->is_proposer()) {
        // Notify the proposer about the error
        m_listener->on_error(err, rreq->header(), rreq->key(), rreq);
    }
    rreq->clear();
}

void RaftReplDev::start_replace_member(repl_req_ptr_t rreq) {
    auto ctx = r_cast< const replace_member_ctx* >(rreq->header().cbytes());

    RD_LOGI(rreq->traceID(), "Raft repl start_replace_member commit, task_id={} member_out={} member_in={}",
            ctx->task_id, boost::uuids::to_string(ctx->replica_out.id), boost::uuids::to_string(ctx->replica_in.id));

    m_listener->on_start_replace_member(ctx->task_id, ctx->replica_out, ctx->replica_in, rreq->traceID());
    // record the replace_member intent
    std::unique_lock lg{m_sb_mtx};
    std::strncpy(m_rd_sb->replace_member_task.task_id, ctx->task_id, max_replace_member_task_id_len);
    m_rd_sb->replace_member_task.replica_in = ctx->replica_in.id;
    m_rd_sb->replace_member_task.replica_out = ctx->replica_out.id;
    m_rd_sb.write();
}

void RaftReplDev::complete_replace_member(repl_req_ptr_t rreq) {
    auto ctx = r_cast< const replace_member_ctx* >(rreq->header().cbytes());
    auto task_id = std::string(ctx->task_id);
    RD_LOGI(rreq->traceID(), "Raft repl complete_replace_member commit, task_id={} member_out={} member_in={}", task_id,
            boost::uuids::to_string(ctx->replica_out.id), boost::uuids::to_string(ctx->replica_in.id));

    m_listener->on_complete_replace_member(ctx->task_id, ctx->replica_out, ctx->replica_in, rreq->traceID());

    // clear the replace_member intent
    std::unique_lock lg{m_sb_mtx};
    auto persisted_task_id = get_replace_member_task_id();
    if (!persisted_task_id.empty()) {
        RD_DBG_ASSERT(persisted_task_id == task_id,
                      "Invalid task_id in complete_replace_member message, received {}, expected {}", ctx->task_id,
                      m_rd_sb->replace_member_task.task_id);
        m_rd_sb->replace_member_task = replace_member_task_superblk{};
        m_rd_sb.write();
    }
    RD_LOGI(rreq->traceID(), "Raft repl replace_member_task has been cleared.");
}

void RaftReplDev::remove_member(repl_req_ptr_t rreq) {
    auto member = *r_cast< const replica_id_t* >(rreq->header().cbytes());
    RD_LOGI(rreq->traceID(), "Raft repl remove_member commit, member={}", boost::uuids::to_string(member));
    m_listener->on_remove_member(member, rreq->traceID());
}

void RaftReplDev::clean_replace_member_task(repl_req_ptr_t rreq) {
    auto task_id = std::string(r_cast< const char* >(rreq->header().cbytes()));
    RD_LOGI(rreq->traceID(), "Raft repl clean_replace_member_task commit, task_id={}", task_id);

    replica_member_info member_out;
    replica_member_info member_in;

    // Step 1: Check and read member info from superblk
    {
        std::unique_lock lg{m_sb_mtx};
        auto persisted_task_id = get_replace_member_task_id();
        if (persisted_task_id.empty()) {
            RD_LOGI(rreq->traceID(), "Raft repl clean_replace_member_task: task not found, task_id={}", task_id);
            return;
        }

        if (persisted_task_id != task_id) {
            RD_LOGW(rreq->traceID(),
                    "Raft repl clean_replace_member_task: task_id mismatch, received={}, persisted={}, skip cleaning",
                    task_id, persisted_task_id);
            return;
        }

        // Read member info from superblk
        member_out.id = m_rd_sb->replace_member_task.replica_out;
        member_in.id = m_rd_sb->replace_member_task.replica_in;
    }

    // Step 2: Call listener callback to rollback membership in HomeObject
    if (member_out.id != boost::uuids::nil_uuid() && member_in.id != boost::uuids::nil_uuid()) {
        RD_LOGI(rreq->traceID(),
                "Raft repl clean_replace_member_task, callback to listener, task_id={}, member_out={}, member_in={}",
                task_id, boost::uuids::to_string(member_out.id), boost::uuids::to_string(member_in.id));
        m_listener->on_clean_replace_member_task(task_id, member_out, member_in, rreq->traceID());
    } else {
        RD_LOGW(rreq->traceID(), "Raft repl clean_replace_member_task: invalid member info, skip callback");
    }

    // Step 3: Clear the replace_member task from superblk
    {
        std::unique_lock lg{m_sb_mtx};
        auto persisted_task_id = get_replace_member_task_id();
        if (!persisted_task_id.empty()) {
            m_rd_sb->replace_member_task = replace_member_task_superblk{};
            m_rd_sb.write();
            RD_LOGI(rreq->traceID(), "Raft repl replace_member_task has been cleared, task_id={}", task_id);
        }
    }
}

void RaftReplDev::update_truncation_boundary(repl_lsn_t truncation_upper_limit) {
    repl_lsn_t cur_checkpoint_lsn = 0;
    {
        std::unique_lock lg{m_sb_mtx};
        cur_checkpoint_lsn = m_rd_sb->checkpoint_lsn;
    }
    // expected truncation_upper_limit should not larger than the current checkpoint_lsn, this is to ensure that
    // when a crash happens before index flushed to disk, all the logs larger than checkpoint_lsn are still available
    // to replay.
    auto exp_truncation_upper_limit = std::min(truncation_upper_limit, cur_checkpoint_lsn);
    auto cur_truncation_upper_limit = m_truncation_upper_limit.load();
    // exp_truncation_upper_limit might be less or equal to cur_truncation_upper_limit after Baseline Re-sync,
    // we should skip update to ensure the truncation_upper_limit is always increasing.
    // for example:
    // T1: Leader commits upto 10000, truncate logs upto 5000, while one of followers F1 is lagging behind with lsn 100
    // T2: F1 receives a snapshot with lsn 10000, start catching up
    // T3: Leader commits upto 11000, propose truncation_upper_limit as 6000
    // T4: F1 catches up and commits upto 10000, this time truncation_upper_limit is updated as 10000
    // T5: F1 doing incremental re-sync, applies the log with truncation_upper_limit=6000, which is less than 10000
    if (exp_truncation_upper_limit <= cur_truncation_upper_limit) {
        RD_LOGW(NO_TRACE_ID, "exp_truncation_upper_limit {} is no larger than cur_truncation_upper_limit {}",
                exp_truncation_upper_limit, cur_truncation_upper_limit);
        return;
    }

    while (cur_truncation_upper_limit < exp_truncation_upper_limit &&
           !m_truncation_upper_limit.compare_exchange_weak(cur_truncation_upper_limit, exp_truncation_upper_limit)) {}
    RD_LOGI(NO_TRACE_ID, "Raft repl update truncation_upper_limit to {}", exp_truncation_upper_limit);
}

static bool blob_equals(sisl::blob const& a, sisl::blob const& b) {
    if (a.size() != b.size()) { return false; }
    return (std::memcmp(a.cbytes(), b.cbytes(), a.size()) == 0);
}

repl_req_ptr_t RaftReplDev::repl_key_to_req(repl_key const& rkey) const {
    repl_req_ptr_t rreq;
    m_repl_key_req_map.cvisit(rkey, [&rreq](auto const& entry) { rreq = entry.second; });
    return rreq;
}

// async_read and async_free_blks graceful shutdown will be handled by data_service.

sisl::async::task< iomgr::io_result > RaftReplDev::async_read(multi_blk_id const& bid, sisl::sg_list& sgs,
                                                              uint32_t size, io_batch* batch, trace_id_t tid) {
    if (is_stopping()) {
        LOGINFO("repl dev is being shutdown!");
        co_return std::unexpected(std::make_error_condition(std::errc::operation_canceled));
    }
    if (get_stage() != repl_dev_stage_t::ACTIVE) {
        LOGINFO("repl dev is not active!");
        co_return std::unexpected(std::make_error_condition(std::errc::operation_canceled));
    }
    co_return co_await data_service().async_read(bid, sgs, size, batch);
}

sisl::async::task< iomgr::io_result > RaftReplDev::async_free_blks(int64_t, multi_blk_id const& bid, trace_id_t tid) {
    // TODO: For timeline consistency required, we should retain the blkid that is changed and write that to another
    // journal.
    if (is_stopping()) {
        LOGINFO("repl dev is being shutdown!");
        co_return std::unexpected(std::make_error_condition(std::errc::operation_canceled));
    }
    if (get_stage() != repl_dev_stage_t::ACTIVE) {
        LOGINFO("repl dev is not active!");
        co_return std::unexpected(std::make_error_condition(std::errc::operation_canceled));
    }
    co_return co_await data_service().async_free_blk(bid);
}

async_status RaftReplDev::become_leader() {
    if (is_stopping()) {
        LOGINFO("repl dev is being shutdown!");
        return make_async_error<>(ReplServiceError::STOPPING);
    }
    init_req_counter counter(pending_request_num);

    // become_leader is control-plane; block for its result and wrap into the async_result task this method
    // returns. counter lives on this frame until sync_get returns, the same span the old continuation kept alive.
    auto e = sisl::async::sync_get(m_msg_mgr.become_leader(m_group_id));
    if (!e) {
        RD_LOGE(NO_TRACE_ID, "Error in becoming leader: {}", e.error().message());
        return make_async_error<>(RaftReplService::to_repl_error(e.error()));
    }
    return make_async_success<>();
}

bool RaftReplDev::is_leader() const { return repl_ctx() && repl_ctx()->is_raft_leader(); }

bool RaftReplDev::rejects_forwardable_request() const { return m_repl_svc.auto_forwarding() && !is_leader(); }

replica_id_t RaftReplDev::get_leader_id() const {
    static replica_id_t empty_uuid = boost::uuids::nil_uuid();
    if (!repl_ctx()) { return empty_uuid; }
    auto leader = repl_ctx()->raft_leader_id();
    return leader.empty() ? empty_uuid : boost::lexical_cast< replica_id_t >(leader);
}

std::vector< peer_info > RaftReplDev::get_replication_status() const {
    std::vector< peer_info > pi;
    if (!repl_ctx()) {
        RD_LOGD(NO_TRACE_ID, "m_repl_svc_ctx doesn't exist, returning empty peer info");
        return pi;
    }
    auto rep_status = repl_ctx()->get_raft_status();
    for (auto const& pinfo : rep_status) {
        pi.emplace_back(peer_info{.id_ = boost::lexical_cast< replica_id_t >(pinfo.id_),
                                  .replication_idx_ = pinfo.last_log_idx_,
                                  .last_succ_resp_us_ = pinfo.last_succ_resp_us_,
                                  .priority_ = pinfo.priority_,
                                  .can_vote = !pinfo.is_learner_});
    }
    return pi;
}

std::vector< replica_id_t > RaftReplDev::get_replication_quorum() {
    std::vector< replica_id_t > member_ids;
    auto msg_service = group_msg_service();

    if (msg_service) {
        std::list< nuraft_mesg::replica_config > cluster_config;
        msg_service->get_cluster_config(cluster_config);
        for (auto const& config : cluster_config) {
            member_ids.push_back(boost::uuids::string_generator()(config.peer_id));
        }
        RD_LOGD(NO_TRACE_ID, "get_replication_quorum: found {} members in cluster config", member_ids.size());
    } else {
        RD_LOGW(NO_TRACE_ID, "get_replication_quorum: msg_service is null, returning empty member list");
    }

    return member_ids;
}

void RaftReplDev::reconcile_leader() {
    int32_t my_priority = raft_server()->get_srv_config(m_raft_server_id)->get_priority();
    if (!is_leader()) {
        // follower only has the view of itself, so we just check its own priority here.
        if (my_priority == raft_leader_priority) {
            bool success = raft_server()->request_leadership();
            RD_LOGI(NO_TRACE_ID, "Not the leader, but have the highest priority, try to request leader, result: {}",
                    success ? "succeed" : "failed");
        } else {
            RD_LOGD(NO_TRACE_ID, "Not the leader, no need to reconcile");
        }
        return;
    }

    // Find the expected leader with the highest priority before yield leadership
    replica_id_t expected_leader_id = m_my_repl_id;
    int32_t highest_priority = my_priority;
    auto repl_status = get_replication_status();
    for (const auto& peer_info : repl_status) {
        if (peer_info.id_ == m_my_repl_id) { continue; }
        auto peer_priority = static_cast< int32_t >(peer_info.priority_);
        if (peer_priority > highest_priority) {
            highest_priority = peer_priority;
            expected_leader_id = peer_info.id_;
            RD_LOGD(NO_TRACE_ID, "Found higher priority peer {}, priority {}", expected_leader_id, peer_priority);
        }
    }

    if (expected_leader_id == m_my_repl_id) {
        RD_LOGD(NO_TRACE_ID, "Current leader {} has highest priority {}, no need to reconcile", get_leader_id(),
                my_priority);
        return;
    }

    RD_LOGI(NO_TRACE_ID, "Current leader {} is different from expected leader {}, reconciling it, my id={}",
            get_leader_id(), expected_leader_id, m_my_repl_id);
    raft_server()->yield_leadership(false /* immediate_yield */,
                                    nuraft_mesg::to_server_id(expected_leader_id) /* successor_id */);
    RD_LOGI(NO_TRACE_ID, "Yielded leadership");
}

void RaftReplDev::yield_leadership(bool immediate_yield, replica_id_t candidate) {
    raft_server()->yield_leadership(immediate_yield, nuraft_mesg::to_server_id(candidate));
}

// How long a peer may go without answering the leader and still count as live: nuraft's own bound for a peer not
// responding, leadership_expiry_ms, or 20 heartbeats when that is 0 (nuraft's default) or -1 (never expires).
uint64_t RaftReplDev::peer_response_limit_us() {
    auto const expiry_ms = HS_DYNAMIC_CONFIG(consensus.leadership_expiry_ms);
    uint64_t const limit_ms =
        expiry_ms > 0 ? static_cast< uint64_t >(expiry_ms) : 20ull * HS_DYNAMIC_CONFIG(consensus.heartbeat_period_ms);
    return limit_ms * 1000;
}

std::set< replica_id_t > RaftReplDev::get_active_peers() const {
    auto repl_status = get_replication_status();
    std::set< replica_id_t > res;
    auto my_committed_idx = m_commit_upto_lsn.load();
    auto laggy = HS_DYNAMIC_CONFIG(consensus.laggy_threshold);
    uint64_t least_active_repl_idx = my_committed_idx > HS_DYNAMIC_CONFIG(consensus.laggy_threshold)
        ? my_committed_idx - HS_DYNAMIC_CONFIG(consensus.laggy_threshold)
        : 0;
    // peer's last log idx should also >= leader's start_index-1(ensure existence), otherwise leader can't append log
    // entries to it and baseline resync will be triggered. Try to avoid conflict between baseline resync and normal
    // replication.
    least_active_repl_idx = std::max(least_active_repl_idx, m_data_journal->start_index() - 1);
    for (auto p : repl_status) {
        if (p.id_ == m_my_repl_id) { continue; }
        if (p.replication_idx_ >= least_active_repl_idx) {
            res.insert(p.id_);
            RD_LOGT(NO_TRACE_ID,
                    "Found active peer {}, lag {}, my lsn {}, peer lsn {}, least_active_repl_idx {}, laggy={}", p.id_,
                    my_committed_idx - p.replication_idx_, my_committed_idx, p.replication_idx_, least_active_repl_idx,
                    laggy);
        } else {
            RD_LOGW(NO_TRACE_ID,
                    "Excluding peer {} from active_peers, lag {}, my lsn {}, peer lsn {}, least_active_repl_idx {}",
                    p.id_, my_committed_idx - p.replication_idx_, my_committed_idx, p.replication_idx_,
                    least_active_repl_idx);
        }
    }
    return res;
}

uint32_t RaftReplDev::get_quorum_for_commit() const {
    auto peers = get_replication_status();
    auto quorum = 0;
    for (auto& p : peers) {
        if (p.can_vote) { quorum++; }
    }
    return quorum / 2 + 1;
}

uint32_t RaftReplDev::get_custom_commit_quorum() const {
    auto* const server = repl_ctx() ? repl_ctx()->raft_server() : nullptr;
    if (!server) { return 0; }
    return static_cast< uint32_t >(server->get_current_params().custom_commit_quorum_size_);
}

uint32_t RaftReplDev::get_blk_size() const { return data_service().get_blk_size(); }

nuraft_mesg::repl_service_ctx* RaftReplDev::group_msg_service() { return repl_ctx(); }
nuraft::raft_server* RaftReplDev::raft_server() { return repl_ctx()->raft_server(); }

///////////////////////////////////  Config Serialize/Deserialize Section ////////////////////////////////////
static nlohmann::json serialize_server_config(std::list< nuraft::ptr< nuraft::srv_config > > const& server_list) {
    auto servers = nlohmann::json::array();
    for (auto const& server_conf : server_list) {
        if (!server_conf) { continue; }
        servers.push_back(nlohmann::json{{"id", server_conf->get_id()},
                                         {"dc_id", server_conf->get_dc_id()},
                                         {"endpoint", server_conf->get_endpoint()},
                                         {"aux", server_conf->get_aux()},
                                         {"learner", server_conf->is_learner()},
                                         {"priority", server_conf->get_priority()}});
    }
    return servers;
}

static nlohmann::json serialize_cluster_config(const nuraft::cluster_config& config) {
    return nlohmann::json{{"log_idx", config.get_log_idx()},
                          {"prev_log_idx", config.get_prev_log_idx()},
                          {"eventual_consistency", config.is_async_replication()},
                          {"user_ctx", config.get_user_ctx()},
                          {"servers", serialize_server_config(config.get_servers())}};
}

static nuraft::ptr< nuraft::srv_config > deserialize_server_config(nlohmann::json const& server) {
    DEBUG_ASSERT(server.contains("id"), "Missing field")
    auto const id = static_cast< int32_t >(server["id"]);
    DEBUG_ASSERT(server.contains("dc_id"), "Missing field")
    auto const dc_id = static_cast< int32_t >(server["dc_id"]);
    DEBUG_ASSERT(server.contains("endpoint"), "Missing field")
    auto const endpoint = server["endpoint"];
    DEBUG_ASSERT(server.contains("aux"), "Missing field")
    auto const aux = server["aux"];
    DEBUG_ASSERT(server.contains("learner"), "Missing field")
    auto const learner = server["learner"];
    DEBUG_ASSERT(server.contains("priority"), "Missing field")
    auto const prior = static_cast< int32_t >(server["priority"]);
    return nuraft::cs_new< nuraft::srv_config >(id, dc_id, endpoint, aux, learner, prior);
}

static void deserialize_server_list(nlohmann::json const& servers,
                                    std::list< nuraft::ptr< nuraft::srv_config > >& server_list) {
    for (auto const& server_conf : servers) {
        server_list.push_back(deserialize_server_config(server_conf));
    }
}

nuraft::ptr< nuraft::cluster_config > deserialize_cluster_config(nlohmann::json const& cluster_config) {
    DEBUG_ASSERT(cluster_config.contains("log_idx"), "Missing field")
    auto const& log_idx = cluster_config["log_idx"];
    DEBUG_ASSERT(cluster_config.contains("prev_log_idx"), "Missing field")
    auto const& prev_log_idx = cluster_config["prev_log_idx"];
    DEBUG_ASSERT(cluster_config.contains("eventual_consistency"), "Missing field")
    auto const& eventual = cluster_config["eventual_consistency"];

    auto raft_config = nuraft::cs_new< nuraft::cluster_config >(log_idx, prev_log_idx, eventual);
    DEBUG_ASSERT(cluster_config.contains("user_ctx"), "Missing field")
    raft_config->set_user_ctx(cluster_config["user_ctx"]);
    DEBUG_ASSERT(cluster_config.contains("servers"), "Missing field")
    deserialize_server_list(cluster_config["servers"], raft_config->get_servers());
    return raft_config;
}

nuraft::ptr< nuraft::cluster_config > RaftReplDev::load_config() {
    std::unique_lock lg{m_config_mtx};
    auto& js = *m_raft_config_sb;

    if (!js.contains("config")) {
        auto cluster_conf = nuraft::cs_new< nuraft::cluster_config >();
        cluster_conf->get_servers().push_back(nuraft::cs_new< nuraft::srv_config >(
            m_raft_server_id, 0, my_replica_id_str(), "", false, raft_leader_priority));
        js["config"] = serialize_cluster_config(*cluster_conf);
    }
    return deserialize_cluster_config(js["config"]);
}

void RaftReplDev::save_config(const nuraft::cluster_config& config) {
    std::unique_lock lg{m_config_mtx};
    (*m_raft_config_sb)["config"] = serialize_cluster_config(config);
    m_raft_config_sb.write();
    RD_LOGI(NO_TRACE_ID, "Saved config {}", (*m_raft_config_sb)["config"].dump());
}

void RaftReplDev::save_state(const nuraft::srv_state& state) {
    std::unique_lock lg{m_config_mtx};
    save_state_locked(state);
}

void RaftReplDev::save_state_locked(const nuraft::srv_state& state) {
    // Use NuRaft's native binary serialization
    auto buf = state.serialize();
    std::vector< uint8_t > byte_array(static_cast< const uint8_t* >(buf->data_begin()),
                                      static_cast< const uint8_t* >(buf->data_begin()) + buf->size());
    (*m_raft_config_sb)["nuraft_state"] = byte_array;
    // Clear legacy state field to ensure rollback version doesn't read old state
    (*m_raft_config_sb)["state"] = nlohmann::json();
    m_raft_config_sb.write();

    RD_LOGI(NO_TRACE_ID,
            "Saved state in binary format (size={} bytes): term={}, voted_for={}, "
            "election_timer_allowed={}, catching_up={}, receiving_snapshot={}",
            byte_array.size(), state.get_term(), state.get_voted_for(), state.is_election_timer_allowed(),
            state.is_catching_up(), state.is_receiving_snapshot());
}

nuraft::ptr< nuraft::srv_state > RaftReplDev::read_state() {
    std::unique_lock lg{m_config_mtx};
    auto& js = *m_raft_config_sb;
    auto state = nuraft::cs_new< nuraft::srv_state >();

    if (js["state"].empty() && js["nuraft_state"].empty()) {
        RD_LOGI(NO_TRACE_ID, "No existing state found, using default state");
        m_raft_state = state;
        return state;
    }

    if (!js["nuraft_state"].empty()) {
        // New binary format
        try {
            std::vector< uint8_t > byte_array = js["nuraft_state"];
            auto buf = nuraft::buffer::alloc(byte_array.size());
            std::memcpy(buf->data_begin(), byte_array.data(), byte_array.size());
            buf->pos(0);
            state = nuraft::srv_state::deserialize(*buf);
            RD_LOGI(NO_TRACE_ID,
                    "Loaded state in binary format (size={} bytes): term={}, voted_for={}, "
                    "election_timer_allowed={}, catching_up={}, receiving_snapshot={}",
                    byte_array.size(), state->get_term(), state->get_voted_for(), state->is_election_timer_allowed(),
                    state->is_catching_up(), state->is_receiving_snapshot());
        } catch (std::exception const& e) {
            RD_LOGE(NO_TRACE_ID, "Failed to deserialize state in binary format: {}, using default state", e.what());
        }
    } else {
        // Legacy JSON object format
        try {
            state->set_term(uint64_cast(js["state"]["term"]));
            state->set_voted_for(static_cast< int >(js["state"]["voted_for"]));
            state->allow_election_timer(static_cast< bool >(js["state"]["election_timer_allowed"]));
            state->set_catching_up(static_cast< bool >(js["state"]["catching_up"]));
            // Note: receiving_snapshot_ is NOT in legacy format, will default to false
            RD_LOGW(NO_TRACE_ID,
                    "Loaded state from legacy JSON object format: term={}, voted_for={}, election_timer_allowed={}, "
                    "catching_up={}. "
                    "Will be automatically migrated to binary format on next save.",
                    state->get_term(), state->get_voted_for(), state->is_election_timer_allowed(),
                    state->is_catching_up());
        } catch (std::out_of_range const&) {
            RD_LOGE(NO_TRACE_ID, "State data in legacy JSON object format is corrupted, using default state");
        }
    }
    m_raft_state = state;
    return state;
}

bool RaftReplDev::request_snapshot() {
    if (is_leader()) {
        RD_LOGW(NO_TRACE_ID, "Snapshot requested on the leader: ignored");
        return false;
    }
    std::unique_lock lg{m_config_mtx};
    if (!m_raft_state) {
        RD_LOGW(NO_TRACE_ID, "Snapshot requested before the raft server read its state: ignored");
        return false;
    }
    if (m_raft_state->is_receiving_snapshot()) return true; // asked already, or one is arriving
    // nuraft reads the flag on its own threads (atomic) and clears it, saving the state, once the snapshot's last
    // object is in.
    m_raft_state->set_receiving_snapshot(true);
    save_state_locked(*m_raft_state);
    RD_LOGI(NO_TRACE_ID, "Snapshot requested: appends are denied until the leader's snapshot is installed");
    return true;
}

bool RaftReplDev::is_receiving_snapshot() {
    std::unique_lock lg{m_config_mtx};
    return m_raft_state && m_raft_state->is_receiving_snapshot();
}

nuraft::ptr< nuraft::log_store > RaftReplDev::load_log_store() { return m_data_journal; }

int32_t RaftReplDev::server_id() { return m_raft_server_id; }

bool RaftReplDev::is_destroy_pending() const { return (*m_stage.access().get() == repl_dev_stage_t::DESTROYED); }
bool RaftReplDev::is_destroyed() const { return (*m_stage.access().get() == repl_dev_stage_t::PERMANENT_DESTROYED); }

repl_dev_stage_t RaftReplDev::get_stage() const { return *m_stage.access().get(); }

void RaftReplDev::set_stage(repl_dev_stage_t stage) {
    m_stage.update([stage](auto* s) { *s = stage; });
}

///////////////////////////////////  nuraft_mesg::mesg_state_mgr overrides ////////////////////////////////////
void RaftReplDev::become_ready() {
    m_stage.update([](auto* stage) { *stage = repl_dev_stage_t::ACTIVE; });
}

uint32_t RaftReplDev::get_logstore_id() const { return m_data_journal->logstore_id(); }

std::shared_ptr< nuraft::state_machine > RaftReplDev::get_state_machine() { return m_state_machine; }

void RaftReplDev::permanent_destroy() {
    RD_LOGI(NO_TRACE_ID, "Permanent destroy for raft repl dev group_id={}", group_id_str());
    // let the listener know at first, so that they can cleanup persistent structures before raft repl dev is destroyed
    m_listener->on_destroy(group_id());
    m_raft_config_sb.destroy();
    m_data_journal->remove_store();
    logstore_service().destroy_log_dev(m_data_journal->logdev_id());
    m_stage.update([](auto* stage) { *stage = repl_dev_stage_t::PERMANENT_DESTROYED; });

    // we should destroy repl_dev superblk only after all the resources are cleaned up, so that is crash recovery
    // occurs, we have a chance to find the stale repl_dev and reclaim all the stale resources.
    m_rd_sb.destroy();
}

void RaftReplDev::leave() {
    // this will be called in 3 cases :
    //  1. commit log entry of journal_type_t::HS_CTRL_DESTROY
    //  2. it is removed from the cluster and the new config(excluding this node) is being committed on this node
    //  3. it is removed from the cluster , but the node is down and new config log(excluding this node) is not
    //  replicated to this removed node. when the node restart, leader will not send any append entry to this node,
    //  since it is not a member of the raft group. it will become a candidate and send request-vote request to other
    //  members of this raft group. a member will send RemovedFromCluster to the node if this member finds the node
    //  is no longer a member of the raft group.

    // leave() will never be called concurrently, since config change and journal_type_t::HS_CTRL_DESTROY are all log
    // entry, which will be committed sequentially.
    if (is_destroy_pending()) return;

    // We update that this repl_dev in destroyed state, actual clean up of resources happen in reaper thread later
    m_stage.update([](auto* stage) { *stage = repl_dev_stage_t::DESTROYED; });
    m_destroyed_time = Clock::now();

    // Persist that destroy pending in superblk, so that in case of crash before cleanup of resources, it can be done
    // post restart.
    {
        std::unique_lock lg{m_sb_mtx};
        m_rd_sb->destroy_pending = 0x1;
        m_rd_sb.write();
    }

    RD_LOGI(NO_TRACE_ID, "RaftReplDev leave group_id={}", group_id_str());
    m_destroy_promise.complete(ReplServiceError::OK); // In case proposer is waiting for the destroy to complete
}

nuraft::cb_func::ReturnCode RaftReplDev::raft_event(nuraft::cb_func::Type type, nuraft::cb_func::Param* param) {
    auto ret = nuraft::cb_func::ReturnCode::Ok;

    switch (type) {
    case nuraft::cb_func::Type::GotAppendEntryReqFromLeader: {
        auto raft_req = r_cast< nuraft::req_msg* >(param->ctx);
        auto const& entries = raft_req->log_entries();

        auto start_lsn = raft_req->get_last_log_idx() + 1;
        if (entries.size() == 0) {
            RD_LOGT(NO_TRACE_ID, "Raft channel: Received no entry, leader committed lsn {}",
                    raft_req->get_commit_idx());
            return ret;
        }

#ifdef _PRERELEASE
        if (iomgr_flip::instance()->callback_flip("raft_append_batch_received", raft_req)) {
            RD_LOGT(NO_TRACE_ID, "Raft channel: Append entries callback flip completed, lsn {} ~ {}", start_lsn,
                    start_lsn + entries.size() - 1);
        }
        if (iomgr_flip::instance()->test_flip("fake_reject_append_raft_channel")) {
            RD_LOGD(NO_TRACE_ID, "Raft channel: Reject append entries requested by flip, lsn {} ~ {}", start_lsn,
                    start_lsn + entries.size() - 1);
            return nuraft::cb_func::ReturnCode::ReturnNull;
        }
#endif

        // there is a very corner case like following:
        // T1: L1 is leader, push data to follower F1, F1 generate rreq1 and allocate blk for this data. let`s say the
        // lsn of this data is lsn-100

        // T2: leader switches to L2, L2 send log to F1, F1 generate rreq2 and try to allocate blk but got
        // no_space_left. then it will set the quiesce flag and waiting for the commit of lsn-99 (100 - 1).

        // T3: leader switches back to L1, L1 send log (lsn-100) to F1, when F1 tries to create rreq for lsn-100,  rreq1
        // (which is created at T1) will be found since the rkey{server,term,dsn} is same as rreq1. so F1 will skip
        // creating a new rreq. since the data for lsn-100 is already in written at T1, F1 start appending log entries
        // to its log store, which will call logstore::append_log_entries and thus call localize_journal_entry_finish.

        // T4: lsn-99 is committed at F1 and clear_chunk_req is called, so all the rreqs in F1 including rreq1 are
        // cleared.

        // T5: F1 call localize_journal_entry_finish, rreq1 is not found since it is cleared at T4, so F1 will try to
        // create a new rreq for lsn-100. but now, F1 is in quiesce state, all the rreq creation will be rejected, so a
        // nullptr will be returned. and cause RELEASE_ASSERT(rreq != nullptr) failure.

        if (start_lsn + entries.size() - 1 >= (uint64_t)(m_latch_lsn.load())) {
            // when we got no_space_left in log channel at follower, we set this latch_lsn, so if any lsn in this batch
            // that is >= latch_lsn, the whole batch will be rejected.

            // after we successfully handle no_space_left and call resume_accepting_reqs, rollback happens,
            // become_leader, latch_lsn will be reset to max value.
            RD_LOGW(
                NO_TRACE_ID,
                "Raft channel: Reject append entries on follower from leader due to latch_lsn {}, start_lsn {} ~ {}",
                m_latch_lsn.load(), start_lsn, start_lsn + entries.size() - 1);
            return nuraft::cb_func::ReturnCode::ReturnNull;
        }

        // NuRaft flushes the log store immediately when it appends a config entry. Reject a batch if that config
        // entry follows an app log, otherwise the config flush can make the app log durable before its linked data.
        // The saved hint is returned after NuRaft's rejection handshake, causing the leader to resend only the safe
        // prefix. For example, [A, A, A, C, A, C] is retried as [A, A, A], then [C, A], then [C].
        const auto safe_batch_size = get_safe_append_batch_size(entries);
        if (safe_batch_size < entries.size()) {
            m_state_machine->reset_next_batch_size_hint(int64_cast(safe_batch_size));
            RD_LOGW(NO_TRACE_ID,
                    "Raft channel: Reject mixed app+conf append entries to avoid config flush bypassing the "
                    "data-write barrier: lsn {} ~ {}, first unsafe config lsn {}, retry batch size {}",
                    start_lsn, start_lsn + entries.size() - 1, start_lsn + safe_batch_size, safe_batch_size);
            return nuraft::cb_func::ReturnCode::ReturnNull;
        }

        RD_LOGT(NO_TRACE_ID,
                "Raft channel: Received {} append entries on follower from leader, term {}, lsn {} ~ {} , my "
                "committed lsn {} , leader committed lsn {}",
                entries.size(), raft_req->get_last_log_term(), start_lsn, start_lsn + entries.size() - 1,
                m_commit_upto_lsn.load(), raft_req->get_commit_idx());

        auto reqs = sisl::VectorPool< repl_req_ptr_t >::alloc();
        auto last_commit_lsn = uint64_cast(get_last_commit_lsn());
        for (unsigned long i = 0; i < entries.size(); i++) {
            auto& entry = entries[i];
            auto lsn = start_lsn + i;
            auto term = entry->get_term();
            if (entry->get_val_type() != nuraft::log_val_type::app_log) { continue; }
            if (entry->get_buf_ptr()->size() == 0) { continue; }
            // localize_journal_entry_finish creates its request at append, outside the repl_key map.
            if (r_cast< repl_journal_entry const* >(entry->get_buf().data_begin())->code ==
                journal_type_t::HS_APP_CTRL) {
                continue;
            }
            // skipping localize for already committed log(dup), they anyway will be discard
            // by nuraft before append_log.
            if (lsn <= last_commit_lsn) {
                RD_LOGT(NO_TRACE_ID, "Raft channel: term {}, lsn {}, skipping dup, last_commit_lsn {}", term, lsn,
                        last_commit_lsn);
                continue;
            }
            // Those LSNs already in logstore but not yet committed, will be dedup here,
            // applier_create_req will return same req as previous one
            auto req = m_state_machine->localize_journal_entry_prepare(*entry, lsn);
            if (req == nullptr) {
                sisl::VectorPool< repl_req_ptr_t >::free(reqs);
                // The hint set here will be used by the next after next appendEntry, the next one
                // always go with -1 from NuRraft code.
                //
                // We are rejecting this log entry, meaning we can accept previous log entries.
                // If there is nothing we can accept(i==0), that means we are waiting for commit
                // of previous lsn, set it to 1 in this case.
                m_state_machine->reset_next_batch_size_hint(std::max(1ul, i));
                return nuraft::cb_func::ReturnCode::ReturnNull;
            }
            report_blk_metrics_if_needed(req);
            reqs->emplace_back(std::move(req));
        }

        // Wait till we receive the data from its originator for all the requests
        std::vector< repl_req_ptr_t > timeout_rreqs;
        if (!wait_for_data_receive(*reqs, HS_DYNAMIC_CONFIG(consensus.data_receive_timeout_ms), &timeout_rreqs)) {
            for (auto const& rreq : timeout_rreqs) {
                handle_error(rreq, ReplServiceError::TIMEOUT);
            }
            ret = nuraft::cb_func::ReturnCode::ReturnNull;
        }
        sisl::VectorPool< repl_req_ptr_t >::free(reqs);
        if (ret == nuraft::cb_func::ReturnCode::Ok) { m_state_machine->inc_next_batch_size_hint(); }
        return ret;
    }
    case nuraft::cb_func::Type::JoinedCluster:
        RD_LOGD(NO_TRACE_ID, "Raft channel: Received JoinedCluster, implies become_follower");
        become_follower_cb();
        return nuraft::cb_func::ReturnCode::Ok;
    case nuraft::cb_func::Type::BecomeFollower: {
        RD_LOGD(NO_TRACE_ID, "Raft channel: Received BecomeFollower");
        become_follower_cb();
        return nuraft::cb_func::ReturnCode::Ok;
    }
    case nuraft::cb_func::Type::BecomeLeader: {
        RD_LOGD(NO_TRACE_ID, "Raft channel: Received BecomeLeader");
        become_leader_cb();
        return nuraft::cb_func::ReturnCode::Ok;
    }

    // RemovedFromCluster will be handled in nuraft_mesg::generic_raft_event_handler where leave() is called

    // TODO: Add more type handler if necessary
    default:
        break;
    }
    return nuraft::cb_func::ReturnCode::Ok;
}

void RaftReplDev::flush_durable_commit_lsn() {
    auto const lsn = m_commit_upto_lsn.load();
    m_listener->notify_committed_lsn(lsn);

    if (is_destroyed()) {
        RD_LOGI(NO_TRACE_ID, "Raft repl dev is destroyed, ignore flush durable commit lsn");
        return;
    }

    RD_LOGT_EVERY_N(unmove(HS_DYNAMIC_CONFIG(consensus.flush_durable_commit_lsn_log_frequency)), NO_TRACE_ID,
                    "Flushing durable commit lsn to {}", lsn);
    std::unique_lock lg{m_sb_mtx};
    m_rd_sb->durable_commit_lsn = lsn;
    m_rd_sb.write();
}

void RaftReplDev::monitor_replace_member_replication_status() {
    if (is_destroyed() || get_stage() == repl_dev_stage_t::UNREADY) {
        RD_LOGI(NO_TRACE_ID, "Raft repl dev is destroyed or unready, ignore check replace member status");
        return;
    }
    if (!repl_ctx() || !is_leader()) { return; }
    if (m_rd_sb->replace_member_task.replica_in == boost::uuids::nil_uuid() ||
        m_rd_sb->replace_member_task.replica_out == boost::uuids::nil_uuid()) {
        RD_LOGT(NO_TRACE_ID, "No replace member in progress, return");
        return;
    }

    auto peers = get_replication_status();
    auto task_id = std::string(m_rd_sb->replace_member_task.task_id);
    auto replica_in = m_rd_sb->replace_member_task.replica_in;
    auto replica_out = m_rd_sb->replace_member_task.replica_out;
    repl_lsn_t in_lsn = 0;
    repl_lsn_t out_lsn = 0;
    repl_lsn_t laggy = HS_DYNAMIC_CONFIG(consensus.laggy_threshold);
    auto in_member_found = false;

    for (auto& peer : peers) {
        if (peer.id_ == replica_out) {
            out_lsn = peer.replication_idx_;
            RD_LOGD(NO_TRACE_ID, "Replica out {} with lsn {}", boost::uuids::to_string(peer.id_), out_lsn);
        } else if (peer.id_ == replica_in) {
            in_member_found = true;
            in_lsn = peer.replication_idx_;
            RD_LOGD(NO_TRACE_ID, "Replica in {} with lsn {}", boost::uuids::to_string(peer.id_), in_lsn);
        }
    }
    if (!in_member_found) {
        RD_LOGW(NO_TRACE_ID,
                "Checking replace member status, task_id={}, Replica in {} not found in the peers, add_member might "
                "fail, wait for users to retry or rollback the task",
                task_id, boost::uuids::to_string(replica_in));
        return;
    }
    // TODO optimize the condition
    bool catch_up = in_lsn + laggy >= out_lsn;

    if (!catch_up) {
        RD_LOGD(NO_TRACE_ID,
                "Checking replace member status, task_id={},replica_in={} with lsn={}, replica_out={} with lsn={}",
                task_id, boost::uuids::to_string(replica_in), in_lsn, boost::uuids::to_string(replica_out), out_lsn);
        return;
    }

    RD_LOGD(NO_TRACE_ID,
            "Checking replace member status, new member has caught up, task_id={}, replica_in={} with lsn={}, "
            "replica_out={} with "
            "lsn={}",
            task_id, boost::uuids::to_string(replica_in), in_lsn, boost::uuids::to_string(replica_out), out_lsn);

    trace_id_t trace_id = generateRandomTraceId();

    RD_LOGD(trace_id, "Trigger complete_replace_member, task_id={}, replica_in={}, replica_out={}", task_id,
            boost::uuids::to_string(replica_in), boost::uuids::to_string(replica_out));

    replica_member_info out{replica_out, ""};
    replica_member_info in{replica_in, ""};
    auto ret = sisl::async::sync_get(complete_replace_member(task_id, out, in, 0, trace_id));
    if (!ret) {
        RD_LOGE(trace_id, "Failed to complete replace member, next time will retry it, task_id={}, error={}", task_id,
                ret.error());
        return;
    }
    RD_LOGI(trace_id, "Complete replace member, task_id={}, replica_in={}, replica_out={}", task_id,
            boost::uuids::to_string(replica_in), boost::uuids::to_string(replica_out))
}

///////////////////////////////////  Private methods ////////////////////////////////////
void RaftReplDev::cp_flush(CP* cp, cshared< ReplDevCPContext > ctx) {
    if (is_destroyed()) {
        RD_LOGI(NO_TRACE_ID, "Raft repl dev is destroyed, ignore cp flush");
        return;
    }
#ifdef _PRERELEASE
    if (iomgr_flip::instance()->test_flip("raft_repl_dev_skip_cp_flush")) {
        RD_LOGI(NO_TRACE_ID, "Flip is enabled, skip cp flush so restart replays every committed entry");
        return;
    }
#endif

    auto const lsn = ctx->cp_lsn;
    auto const clsn = ctx->compacted_to_lsn;
    auto const dsn = ctx->last_applied_dsn;

    // compact can be triggered manually while no new logs are committed, so both lsn and clsn need to be checked
    if (lsn == m_last_flushed_cp_lsn && clsn == m_last_flushed_compact_lsn) {
        // Not dirtied since last cp flush ignore
        return;
    }

    std::unique_lock lg{m_sb_mtx};
    m_rd_sb->compact_lsn = clsn;
    // dc_lsn is also flushed in flush_durable_commit_lsn()
    // we need to take a max to avoid rolling back.
    m_rd_sb->durable_commit_lsn = std::max(lsn, m_rd_sb->durable_commit_lsn);
    m_rd_sb->checkpoint_lsn = lsn;
    m_rd_sb->last_applied_dsn = dsn;
    m_rd_sb.write();
    m_last_flushed_cp_lsn = lsn;
    m_last_flushed_compact_lsn = clsn;
    RD_LOGD(NO_TRACE_ID, "cp flush in raft repl dev, lsn={}, clsn={}, next_dsn={}, cp string:{}", lsn, clsn,
            m_next_dsn.load(), cp->to_string());
}

cshared< ReplDevCPContext > RaftReplDev::get_cp_ctx(CP* cp) {
    auto const cp_lsn = m_commit_upto_lsn.load();
    auto const clsn = m_compact_lsn.load();
    auto const dsn = m_next_dsn.load();

    RD_LOGD(NO_TRACE_ID, "getting cp_ctx for raft repl dev {}, cp_lsn={}, clsn={}, next_dsn={}, cp string:{}",
            (void*)this, cp_lsn, clsn, dsn, cp->to_string());
    auto dev_ctx = std::make_shared< ReplDevCPContext >();
    dev_ctx->cp_lsn = cp_lsn;
    dev_ctx->compacted_to_lsn = clsn;
    dev_ctx->last_applied_dsn = dsn;
    return dev_ctx;
}

void RaftReplDev::cp_cleanup(CP*) {}

void RaftReplDev::gc_repl_reqs() {
    auto cur_dsn = m_next_dsn.load();
    if (cur_dsn != 0) cur_dsn = cur_dsn - 1;
    // On follower, DSN below cur_dsn should very likely be committed.
    // It is not guaranteed because DSN and LSN are generated separately,
    // DSN in async_alloc_write before pushing data, LSN later when
    // proposing to raft. Two simultaneous write requests on leader can have
    // <LSN=100, DSN=102> and <LSN=101, DSN =101> during the window.
    std::vector< repl_req_ptr_t > expired_rreqs;

    const auto gc_log_freq = HS_DYNAMIC_CONFIG(consensus.gc_repl_reqs_log_frequency);
    // Snapshot the map (rreq is a shared_ptr); boost::concurrent_flat_map holds shard locks during visitation and
    // forbids re-entrant access, and the gc body below touches the map (unlink), so iterate over the snapshot.
    std::vector< std::pair< repl_key, repl_req_ptr_t > > rreq_snapshot;
    rreq_snapshot.reserve(m_repl_key_req_map.size());
    m_repl_key_req_map.visit_all([&rreq_snapshot](auto const& e) { rreq_snapshot.emplace_back(e.first, e.second); });
    auto req_map_size = rreq_snapshot.size();
    // The map is unlikely to change when there is no write, here we use log_every_n to avoid logging too frequently
    RD_LOGI_EVERY_N(unmove(gc_log_freq), NO_TRACE_ID, "m_repl_key_req_map size is {};", req_map_size);
    for (auto& [key, rreq] : rreq_snapshot) {
        // FIXME: Skipping proposer for now, the DSN in proposer increased in proposing stage, not when commit().
        // Need other mechanism.
        if (rreq->is_proposer()) {
            // don't clean up proposer's request
            continue;
        }
        if (rreq->dsn() < cur_dsn && rreq->is_expired()) {
            // The DSN can be out of order, wait till rreq expired.
            RD_LOGD_EVERY_N(
                unmove(gc_log_freq), rreq->traceID(),
                "legacy req with committed DSN, rreq=[{}] , dsn = {}, next_dsn = {}, gap= {}, elapsed_hours {}",
                rreq->to_string(), rreq->dsn(), cur_dsn, cur_dsn - rreq->dsn(),
                get_elapsed_time_sec(rreq->created_time()) / 3600);
            expired_rreqs.push_back(rreq);
        }
    }
    int sm_req_cnt = 0;
    // FIXME: we ensured data written before appending log to log store, in which we add rreq to state_machine
    // and during pre-commit/commit we retrieve rreq from state_machine. Removing requests outside of state
    // machine is risky.
    // Below logs are logging only, can be removed once we get more confidence.
    m_state_machine->iterate_repl_reqs([this, cur_dsn, &sm_req_cnt, gc_log_freq](auto key, auto rreq) {
        sm_req_cnt++;
        if (rreq->is_proposer()) {
            // don't clean up proposer's request
            return;
        }
        if (rreq->is_expired()) {
            RD_LOGD_EVERY_N(unmove(gc_log_freq), rreq->traceID(),
                            "StateMachine: rreq=[{}] is expired, elapsed_hours {};", rreq->to_string(),
                            get_elapsed_time_sec(rreq->created_time()) / 3600);
        }
    });
    RD_LOGT_EVERY_N(unmove(gc_log_freq), NO_TRACE_ID, "state_machine req map size is {};", sm_req_cnt);

    for (auto removing_rreq : expired_rreqs) {
        // once log flushed, the commit progress controlled by raft
        if (removing_rreq->has_state(repl_req_state_t::LOG_FLUSHED)) {
            RD_LOGT_EVERY_N(unmove(gc_log_freq), removing_rreq->traceID(),
                            "Skipping GC rreq [{}] because it is in state machine", removing_rreq->to_string());
            continue;
        }
        // do garbage collection
        // 1. free the allocated blocks
        RD_LOGD(removing_rreq->traceID(), "Removing rreq [{}]", removing_rreq->to_string());
        if (removing_rreq->has_state(repl_req_state_t::BLK_ALLOCATED)) {
            auto blkid = removing_rreq->local_blkid();
            sisl::async::detach_then(
                data_service().async_free_blk(blkid), [this, blkid, removing_rreq](iomgr::io_result const& r) {
                    if (r) {
                        RD_LOGD(removing_rreq->traceID(), "GC rreq: Releasing blkid={} freed successfully",
                                blkid.to_string());
                    } else if (r.error() == std::make_error_condition(std::errc::operation_canceled)) {
                        // The gc reaper thread stops after the data service has been stopped,
                        // leading to a scenario where it attempts to free the blkid while the data service is inactive.
                        // In this case, we ignore the error and simply log a warning.
                        RD_LOGW(removing_rreq->traceID(), "GC rreq: Releasing blkid={} canceled", blkid.to_string());
                    } else {
                        HS_LOG_ASSERT(false,
                                      "[traceID={}] freeing blkid={} upon error failed, potential to cause blk leak",
                                      removing_rreq->traceID(), blkid.to_string());
                    }
                });
        }
        // 2. remove from the m_repl_key_req_map (erase is a no-op if absent)
        m_repl_key_req_map.erase(removing_rreq->rkey());
    }
}

void RaftReplDev::set_log_store_last_durable_lsn(store_lsn_t lsn) { m_data_journal->set_last_durable_lsn(lsn); }

void RaftReplDev::on_log_found(logstore_seq_num_t lsn, log_buffer buf, void* ctx) {
    if (get_stage() == repl_dev_stage_t::UNREADY) {
        RD_LOGI(NO_TRACE_ID, "Raft Channel: repl dev is in UNREADY stage, skip log replay.");
        return;
    }
    auto repl_lsn = to_repl_lsn(lsn);
    if (need_skip_processing(repl_lsn)) {
        RD_LOGI(NO_TRACE_ID,
                "Raft Channel: Log {} is outdated and will be handled by baseline resync. Ignoring replay.", lsn);
        return;
    }

    // apply the log entry if the lsn is between checkpoint lsn and durable commit lsn
    if (repl_lsn <= m_rd_sb->checkpoint_lsn) { return; }

    // 1. Get the log entry and prepare rreq
    auto const lentry = to_nuraft_log_entry(buf);

    // TODO: Handle the case where the log entry is not app_log, example config logs
    if (lentry->get_val_type() != nuraft::log_val_type::app_log) { return; }

    repl_journal_entry* jentry = r_cast< repl_journal_entry* >(lentry->get_buf().data_begin());
    RELEASE_ASSERT_EQ(jentry->major_version, repl_journal_entry::JOURNAL_ENTRY_MAJOR,
                      "Mismatched version of journal entry received from RAFT peer");

    RD_LOGT(jentry->traceID,
            "Raft Channel: Applying Raft log_entry upon recovery: server_id={}, term={}, lsn={}, journal_entry=[{}] ",
            jentry->server_id, lentry->get_term(), repl_lsn, jentry->to_string());

    auto entry_to_hdr = [](repl_journal_entry* jentry) {
        return sisl::blob{uintptr_cast(jentry) + sizeof(repl_journal_entry), jentry->user_header_size};
    };

    auto entry_to_key = [](repl_journal_entry* jentry) {
        return sisl::blob{uintptr_cast(jentry) + sizeof(repl_journal_entry) + jentry->user_header_size,
                          jentry->key_size};
    };

    auto entry_to_val = [](repl_journal_entry* jentry) {
        return sisl::blob{uintptr_cast(jentry) + sizeof(repl_journal_entry) + jentry->user_header_size +
                              jentry->key_size,
                          jentry->value_size};
    };

    repl_key const rkey{
        .server_id = jentry->server_id, .term = lentry->get_term(), .dsn = jentry->dsn, .traceID = jentry->traceID};

    auto const new_req = repl_req_ptr_t(new repl_req_ctx());
    repl_req_ptr_t rreq;
    auto const happened = (jentry->code == journal_type_t::HS_APP_CTRL) ||
        m_repl_key_req_map.try_emplace_or_cvisit(rkey, new_req, [&rreq](auto const& entry) { rreq = entry.second; });
    if (happened) { rreq = new_req; }
    RD_DBG_ASSERT((rreq != nullptr), "Unexpected error in map_repl_key_to_req");
    RD_DBG_ASSERT(happened, "rreq already exists for rkey={}", rkey.to_string());
    uint32_t data_size{0u};

    // If the data is linked and value_size is non-zero, it means blks have been allocated for data.
    // Since the log is flushed after data is written, the data has already been received.
    if ((jentry->code == journal_type_t::HS_DATA_LINKED) && (jentry->value_size > 0)) {
        multi_blk_id entry_blkid;
        entry_blkid.deserialize(entry_to_val(jentry), true /* copy */);
        data_size = entry_blkid.blk_count() * get_blk_size();
        rreq->set_local_blkids({entry_blkid});
        rreq->add_state(repl_req_state_t::BLK_ALLOCATED);
        rreq->add_state(repl_req_state_t::DATA_RECEIVED);
    }

    rreq->set_lsn(repl_lsn);
    // keep lentry in scope for the life cycle of the rreq
    rreq->set_lentry(lentry);
    auto status = init_req_ctx(rreq, rkey, jentry->code, false /* is_proposer */, entry_to_hdr(jentry),
                               entry_to_key(jentry), data_size, m_listener);

    if (status != ReplServiceError::OK) {
        // we need make sure all the logs are replayed successfully, otherwise we may miss some logs
        RELEASE_ASSERT(false, "Initializing rreq failed when replaying log, rkey={}, error={}, trace_id={}",
                       rkey.to_string(), status, jentry->traceID);
    }

    // we load the log from log device, implies log flushed.  We only flush log after data is written to data device.
    rreq->add_state(repl_req_state_t::DATA_WRITTEN);
    rreq->add_state(repl_req_state_t::LOG_RECEIVED);
    rreq->add_state(repl_req_state_t::LOG_FLUSHED);
    RD_LOGD(rreq->traceID(), "Replay log on restart, rreq=[{}]", rreq->to_string());

    // 2. Pre-commit the log entry as in nuraft pre-commit was called once log appended to logstore.
    m_listener->on_pre_commit(rreq->lsn(), rreq->header(), rreq->key(), rreq);

    // LSN above dc_lsn we forgot their states,  they can either
    // a. be committed before, but DC_LSN not yet flushed
    // b. not yet committed,  might be committed or rollback
    if (repl_lsn > m_rd_sb->durable_commit_lsn) {
        // In memory state of these blks is lost. Commit them now to avoid usage of same blk twice.
        commit_blk(rreq);
        // add rreq to state machine, state-machine will decide to commit or rollback this rreq.
        m_state_machine->link_lsn_to_req(rreq, int64_cast(repl_lsn));
        return;
    }

    // 3. Commit the log entry
    handle_commit(rreq, true /* recovery */);
}

void RaftReplDev::create_snp_resync_data(raft_buf_ptr_t& data_out) {
    snp_repl_dev_data msg;
    auto msg_size = sizeof(snp_repl_dev_data);
    msg.dsn = m_next_dsn;
    auto crc = crc32_ieee(init_crc32, reinterpret_cast< const unsigned char* >(&msg), msg_size);
    RD_LOGD(NO_TRACE_ID, "create snapshot resync msg, dsn={}, crc={}", msg.dsn, crc);
    msg.crc = crc;
    data_out = nuraft::buffer::alloc(msg_size);
    std::memcpy(data_out->data_begin(), &msg, msg_size);
}

bool RaftReplDev::save_snp_resync_data(nuraft::buffer& data, nuraft::snapshot& s) {
    auto msg = r_cast< snp_repl_dev_data* >(data.data_begin());
    if (msg->magic_num != HOMESTORE_RESYNC_DATA_MAGIC ||
        msg->protocol_version != HOMESTORE_RESYNC_DATA_PROTOCOL_VERSION_V1) {
        RD_LOGE(NO_TRACE_ID, "Snapshot resync data validation failed, magic={}, version={}", msg->magic_num,
                msg->protocol_version);
        return false;
    }
    auto received_crc = msg->crc;
    RD_LOGD(NO_TRACE_ID, "received snapshot resync msg, dsn={}, crc={}, received crc={}", msg->dsn, msg->crc,
            received_crc);
    // Clear the crc field before verification, because the crc value computed by leader doesn't contain it.
    msg->crc = 0;
    auto computed_crc =
        crc32_ieee(init_crc32, reinterpret_cast< const unsigned char* >(msg), sizeof(snp_repl_dev_data));
    if (received_crc != computed_crc) {
        RD_LOGE(NO_TRACE_ID, "Snapshot resync data crc mismatch, received_crc={}, computed_crc={}", received_crc,
                computed_crc);
        return false;
    }
    {
        // Save last_snapshot_lsn, so that we can skip the replay/commit operation for logs included in baseline resync.
        // The reason is baseline resync will clear existing resources on the upper layer, skipping replay/commit
        // operations can avoid accessing unavailable resources
        std::unique_lock lg{m_sb_mtx};
        m_rd_sb->last_snapshot_lsn = s_cast< repl_lsn_t >(s.get_last_log_idx());
        m_rd_sb.write();
    }
    if (msg->dsn > m_next_dsn) {
        m_next_dsn = msg->dsn;
        RD_LOGD(NO_TRACE_ID, "Update next_dsn from {} to {}", m_next_dsn.load(), msg->dsn);
        return true;
    }
    return true;
}

void RaftReplDev::on_restart() { m_listener->on_restart(); }

bool RaftReplDev::is_resync_mode() {
    int64_t const leader_committed_lsn = raft_server()->get_leader_committed_log_idx();
    int64_t const my_log_idx = raft_server()->get_last_log_idx();
    auto diff = leader_committed_lsn - my_log_idx;
    bool resync_mode = (diff > HS_DYNAMIC_CONFIG(consensus.resync_log_idx_threshold));
    if (resync_mode) {
        RD_LOGD(NO_TRACE_ID, "Raft Channel: Resync mode, leader_committed_lsn={}, my_log_idx={}, diff={}",
                leader_committed_lsn, my_log_idx, diff);
    }
    return resync_mode;
}

void RaftReplDev::report_blk_metrics_if_needed(repl_req_ptr_t rreq) {
    auto chunk_id = rreq->local_blkid().chunk_num();
    auto chunk = hs()->device_mgr()->get_chunk(chunk_id);
    if (chunk->get_blk_usage() >= chunk->get_blk_usage_report_threshold()) {
        auto local_blk_num = rreq->local_blkid().blk_num();
        auto remote_blk_num = rreq->remote_blkid().blkid.blk_num();
        // Focus only on cases where the locally allocated blocks exceed the proposer's allocated blocks,
        // as this indicates that the member might encounter NO_SPACE_LEFT before the proposer.
        auto blk_diff_with_remote = local_blk_num > remote_blk_num ? local_blk_num - remote_blk_num : 0;
        HISTOGRAM_OBSERVE(m_metrics, blk_diff_with_proposer, blk_diff_with_remote);
    }
}

void RaftReplDev::quiesce_reqs() {
    // all the block allocation happens in rreq->init. so after we wait for all the pending req has been initialized we
    // can make sure
    // 1 all the pending reqs has allocated their blocks
    // 2 no new pending reqs will be initialized again.
    m_in_quiescence.store(true, std::memory_order_release);
    RD_LOGD(NO_TRACE_ID, "enter quiescence state, waiting for all the pending req to be initialized");
    while (true) {
        uint64_t pending_req_num = get_pending_init_req_num();
        if (pending_req_num) {
            RD_LOGD(NO_TRACE_ID, "wait for {} pending create_req requests to be completed", pending_req_num);
            std::this_thread::sleep_for(std::chrono::microseconds(1));
        } else
            break;
    }
}

void RaftReplDev::reset_latch_lsn() { m_latch_lsn.store(INT64_MAX); }

void RaftReplDev::resume_accepting_reqs() {
    m_in_quiescence.store(false, std::memory_order_release);
    reset_latch_lsn();
    RD_LOGD(NO_TRACE_ID, "exit quiescence state, resume accepting new requests");
}

void RaftReplDev::clear_chunk_req(chunk_num_t chunk_id) {
    RD_LOGD(NO_TRACE_ID,
            "start cleaning all the in-memory rreqs, which has allocated blk on the emergent chunk={} before handling "
            "no_space_left error",
            chunk_id);
    std::vector< sisl::async::task< iomgr::io_result > > futs;
    // Snapshot first: visit_all holds shard locks and the async continuation below erases from the map.
    std::vector< std::pair< repl_key, repl_req_ptr_t > > rreq_snapshot;
    m_repl_key_req_map.visit_all([&rreq_snapshot](auto const& e) { rreq_snapshot.emplace_back(e.first, e.second); });
    for (auto& [key, rreq] : rreq_snapshot) {
        if (rreq->has_state(repl_req_state_t::BLK_ALLOCATED)) {
            auto blkid = rreq->local_blkid();
            if (chunk_id == blkid.chunk_num()) {
                // only clean the rreqs which has allocated blks on the emergent chunk. blkid/key are passed by value
                // into the coroutine frame so they outlive this loop iteration.
                futs.emplace_back([](RaftReplDev* self, multi_blk_id blkid,
                                     repl_key key) -> sisl::async::task< iomgr::io_result > {
                    auto r = co_await data_service().async_free_blk(blkid);
                    HS_LOG_ASSERT(bool(r), "freeing blkid={} upon error failed, potential to cause blk leak",
                                  blkid.to_string());
                    LOGDEBUGMOD(replication, "[traceID={}] [{}] blkid={} freed successfully for handling no_space_left",
                                NO_TRACE_ID, self->identify_str(), blkid.to_string());
                    self->m_repl_key_req_map.erase(key); // remove from the req map after freeing the blk
                    co_return r;
                }(this, blkid, key));
            }
        }
    }

    // need to wait for the completion before returning
    sisl::async::sync_get(sisl::async::when_all(std::move(futs)));
    // TODO:: handle the error in freeing blk if necessary in the future.
    // for nuobject case, error for freeing blk in the emergent chunk can be ingored
    RD_LOGD(NO_TRACE_ID,
            "all the necessary in-memory rreqs which has allocated blks on the emergent chunk have been cleaned up "
            "successfully, continue to handle no_space_left error.");
}

ReplServiceError RaftReplDev::init_req_ctx(repl_req_ptr_t rreq, repl_key rkey, journal_type_t op_code, bool is_proposer,
                                           sisl::blob const& user_header, sisl::blob const& key, uint32_t data_size,
                                           cshared< repl_dev_listener >& listener) {
    if (!rreq) {
        RD_LOGD(rkey.traceID, "got nullptr for initing req, rkey=[{}]", rkey.to_string());
        return ReplServiceError::CANCELLED;
    }

    init_req_counter counter(m_pending_init_req_num);
    if (is_in_quiescence()) {
        // In quiescence state, reject any new requests.
        RD_LOGD(rkey.traceID, "Rejecting new request in quiescence state, rkey=[{}]", rkey.to_string());
        return ReplServiceError::QUIESCENCE_STATE;
    }

    return rreq->init(rkey, op_code, is_proposer, user_header, key, data_size, m_listener);
}

void RaftReplDev::become_leader_cb() {
    auto current_gate = m_traffic_ready_lsn.load();
    auto new_gate = raft_server()->get_last_log_idx();

    RD_REL_ASSERT(new_gate >= static_cast< uint64_t >(current_gate),
                  "new_gate={} should be equal or larger than current_gate={}!", new_gate, current_gate);

    reset_latch_lsn();
    m_traffic_ready_lsn.store(new_gate);
    // in nuraft, a leader might become a new leader directly, which means it is unnecessary to become a follower before
    // becoming a leader.

    RD_LOGD(NO_TRACE_ID, "become_leader_cb: setting traffic_ready_lsn from {} to {}", current_gate, new_gate);
    m_listener->on_become_leader(m_group_id);
}

bool RaftReplDev::is_ready_for_traffic() const {
    if (is_stopping()) return false;
    auto committed_lsn = m_commit_upto_lsn.load();
    auto gate = m_traffic_ready_lsn.load();
    bool ready = committed_lsn >= gate;
    if (!ready) {
        RD_LOGD(NO_TRACE_ID, "Not yet ready for traffic, committed to {} but gate is {}", committed_lsn, gate);
    }
    return ready;
}

void RaftReplDev::pause_state_machine(size_t timeout) {
    RD_LOGI(NO_TRACE_ID, "Pause state machine for group_id={}", group_id_str());
    raft_server()->pause_state_machine_execution(timeout);
}

bool RaftReplDev::is_state_machine_paused() { return raft_server()->is_state_machine_execution_paused(); }

void RaftReplDev::resume_state_machine() {
    RD_LOGI(NO_TRACE_ID, "Resume state machine execution for group_id={}", group_id_str());
    raft_server()->resume_state_machine_execution();
}

size_t RaftReplDev::get_safe_append_batch_size(const std::vector< nuraft::ptr< nuraft::log_entry > >& entries) {
    bool seen_app_log = false;
    for (size_t i = 0; i < entries.size(); ++i) {
        const auto val_type = entries[i]->get_val_type();
        if (val_type == nuraft::log_val_type::conf && seen_app_log) { return i; }
        if (val_type == nuraft::log_val_type::app_log) { seen_app_log = true; }
    }
    return entries.size();
}

} // namespace homestore
