/*********************************************************************************
 * Modifications Copyright 2017-2019 eBay Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *    https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 *********************************************************************************/
#pragma once

#include <boost/smart_ptr/intrusive_ref_counter.hpp>
#include <boost/intrusive_ptr.hpp>
#include <boost/uuid/nil_generator.hpp>

#include <iomgr/iomgr.hpp>
#include <homestore/replication_service.hpp>
#include <homestore/replication/repl_dev.hpp>
#include <homestore/logstore/log_store.hpp>
#include <homestore/superblk_handler.hpp>

#include "replication/repl_dev/common.h"

namespace homestore {
class CP;

#pragma pack(1)

struct solo_repl_dev_superblk : public repl_dev_superblk {
    // Store the last 2 checkpoint lsn's where
    // last_checkpoint_lsn_2 < last_checkpoint_lsn_1 < checkpoint_lsn
    repl_lsn_t last_checkpoint_lsn_1{-1}; // LSN at last_checkpoint - 1
    repl_lsn_t last_checkpoint_lsn_2{-1}; // LSN at last_checkpoint - 2
};

#pragma pack()

class SoloReplDev : public repl_dev {
private:
    logdev_id_t m_logdev_id;
    std::shared_ptr< home_log_store > m_data_journal{nullptr};
    superblk< solo_repl_dev_superblk > m_rd_sb;
    uuid_t m_group_id;
    std::atomic< logstore_seq_num_t > m_commit_upto{-1};
    std::atomic< bool > m_is_recovered{false};
    std::atomic< bool > m_paused{false};

public:
    SoloReplDev(superblk< solo_repl_dev_superblk >&& rd_sb, bool load_existing);
    virtual ~SoloReplDev() = default;

    virtual status alloc_blks(uint32_t data_size, const blk_alloc_hints& hints,
                              std::vector< multi_blk_id >& out_blkids) override;
    virtual sisl::async::task< iomgr::io_result > async_write(const std::vector< multi_blk_id >& blkids,
                                                              sisl::sg_list const& value, io_batch* batch = nullptr,
                                                              trace_id_t tid = 0) override;
    virtual void async_write_journal(const std::vector< multi_blk_id >& blkids, sisl::blob const& header,
                                     sisl::blob const& key, uint32_t data_size, repl_req_ptr_t ctx,
                                     trace_id_t tid = 0) override;

    void async_alloc_write(sisl::blob const& header, sisl::blob const& key, sisl::sg_list const& value,
                           repl_req_ptr_t ctx, io_batch* batch = nullptr, trace_id_t tid = 0) override;

    sisl::async::task< iomgr::io_result > async_read(multi_blk_id const& bid, sisl::sg_list& sgs, uint32_t size,
                                                     io_batch* batch = nullptr, trace_id_t tid = 0) override;

    sisl::async::task< iomgr::io_result > async_free_blks(int64_t lsn, multi_blk_id const& blkid,
                                                          trace_id_t tid = 0) override;

    async_status become_leader() override { return make_async_error(ReplServiceError::OK); }
    bool is_leader() const override { return true; }
    replica_id_t get_leader_id() const override { return m_group_id; }
    std::vector< peer_info > get_replication_status() const override {
        return std::vector< peer_info >{
            peer_info{.id_ = m_group_id, .replication_idx_ = 0, .last_succ_resp_us_ = 0, .priority_ = 1}};
    }
    std::vector< replica_id_t > get_replication_quorum() override { return std::vector< replica_id_t >{m_group_id}; }
    void reconcile_leader() override {}
    void yield_leadership(bool immediate_yield, replica_id_t candidate) override {}
    bool is_ready_for_traffic() const override { return true; }
    void set_stage(repl_dev_stage_t stage) override {}
    repl_dev_stage_t get_stage() const override { return repl_dev_stage_t::ACTIVE; }
    void purge() override {}

    void pause_state_machine(size_t timeout) override { m_paused.store(true); }

    void resume_state_machine() override { m_paused.store(false); }

    bool is_state_machine_paused() override { return m_paused.load(); }

    std::shared_ptr< snapshot_context > deserialize_snapshot_context(sisl::io_blob_safe& snp_ctx) override {
        return nullptr;
    }

    uuid_t group_id() const override { return m_group_id; }

    void set_custom_rdev_name(std::string const& name) override {
        std::strncpy(m_rd_sb->rdev_name, name.c_str(), m_rd_sb->max_name_len - 1);
        m_rd_sb->rdev_name[m_rd_sb->max_name_len - 1] = '\0';
    }

    repl_lsn_t get_last_commit_lsn() const override { return 0; }
    repl_lsn_t get_last_append_lsn() override { return 0; };
    repl_lsn_t get_log_start_lsn() const override { return 0; }

    uint32_t get_blk_size() const override;
    uint32_t get_custom_commit_quorum() const override { return 0; }

    void quiesce_reqs() override { return; }
    void resume_accepting_reqs() override { return; }

    // clear reqs that has allocated blks on the given chunk.
    void clear_chunk_req(chunk_num_t chunk_id) override { return; }

    void cp_flush(CP* cp);
    void cp_cleanup(CP* cp);

    void destroy();

    // solo repl device truncation is triggered by CP after flushing all the data in its cp_cleanup routine;
    void truncate();

    void trigger_snapshot_creation(repl_lsn_t compact_lsn, bool wait_for_commit) override { return; }
    bool add_data_rpc_service(std::string const& request_name,
                              data_service_request_handler_t const& request_handler) override {
        // not supported yet
        return false;
    }

    NullDataRpcAsyncResult data_request_unidirectional(repl_dest_t const& dest, std::string const& request_name,
                                                       sisl::io_blob_list_t const& cli_buf) override {
        co_return std::unexpected(repl_data_rpc_error_code::NOT_SUPPORTED);
    }

    DataRpcAsyncResult< sisl::GenericClientResponse >
    data_request_bidirectional(repl_dest_t const& dest, std::string const& request_name,
                               sisl::io_blob_list_t const& cli_buf) override {
        co_return std::unexpected(repl_data_rpc_error_code::NOT_SUPPORTED);
    }

private:
    void write_journal(repl_req_ptr_t rreq);
    void on_log_found(logstore_seq_num_t lsn, log_buffer buf, void* ctx);
};

} // namespace homestore
