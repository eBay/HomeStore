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
#include <array>
#include "test_common/raft_repl_test_base.hpp"

class RaftAppendBatchTest : public testing::Test {
protected:
    static std::vector< nuraft::ptr< nuraft::log_entry > >
    make_raft_entries(std::initializer_list< nuraft::log_val_type > types) {
        std::vector< nuraft::ptr< nuraft::log_entry > > entries;
        entries.reserve(types.size());
        for (const auto type : types) {
            entries.emplace_back(
                nuraft::cs_new< nuraft::log_entry >(1, nuraft::buffer::alloc(0), type, 0, false, 0, false));
        }
        return entries;
    }
};

class RaftReplDevTest : public RaftReplDevTestBase {
protected:
    std::vector< uint64_t > leave_uncommitted_proposals_on_leader(uint64_t count);
    void propose_marker_and_wait(uint64_t marker);
    bool has_marker(shared< TestReplicatedDB > const& db, uint64_t marker);

protected:
#ifdef _PRERELEASE
    class AppendBatchTracker {
    public:
        void install() {
            auto* fc = iomgr_flip::client_instance();
            auto dont_care = fc->create_condition("", flip::Operator::DONT_CARE, 0);
            flip::FlipFrequency freq;
            freq.set_count(10);
            freq.set_percent(100);
            fc->inject_callback_flip< void, nuraft::req_msg* >(
                "raft_append_batch_received", std::array< flip::FlipCondition, 1 >{dont_care}, freq,
                std::function< void(nuraft::req_msg*) >([this](nuraft::req_msg* req) { on_batch(req); }));
        }

        void on_batch(nuraft::req_msg* req) {
            std::vector< nuraft::log_val_type > entry_types;
            entry_types.reserve(req->log_entries().size());
            for (const auto& entry : req->log_entries()) {
                entry_types.emplace_back(entry->get_val_type());
            }

            std::unique_lock lk{m_mtx};
            m_batches.emplace_back(std::move(entry_types));
            m_cv.notify_all();
            if (m_batches.size() == 1) {
                m_cv.wait(lk, [&] { return m_release_first_batch; });
            }
        }

        bool wait_for_batch_count(size_t count) {
            std::unique_lock lk{m_mtx};
            return m_cv.wait_for(lk, std::chrono::seconds{30}, [&] { return m_batches.size() >= count; });
        }

        void release_first_batch() {
            std::unique_lock lk{m_mtx};
            m_release_first_batch = true;
            lk.unlock();
            m_cv.notify_all();
        }

        std::vector< std::vector< nuraft::log_val_type > > batches() const {
            std::lock_guard lk{m_mtx};
            return m_batches;
        }

    private:
        mutable std::mutex m_mtx;
        std::condition_variable m_cv;
        bool m_release_first_batch{false};
        std::vector< std::vector< nuraft::log_val_type > > m_batches;
    };
#endif
};

TEST_F(RaftAppendBatchTest, SplitBeforeConfigFollowingAppLog) {
    EXPECT_EQ(RaftReplDev::get_safe_append_batch_size(make_raft_entries(
                  {nuraft::log_val_type::app_log, nuraft::log_val_type::app_log, nuraft::log_val_type::app_log,
                   nuraft::log_val_type::conf, nuraft::log_val_type::app_log, nuraft::log_val_type::conf})),
              3);
    EXPECT_EQ(RaftReplDev::get_safe_append_batch_size(make_raft_entries(
                  {nuraft::log_val_type::conf, nuraft::log_val_type::app_log, nuraft::log_val_type::conf})),
              2);
}

TEST_F(RaftAppendBatchTest, KeepSafeBatch) {
    EXPECT_EQ(RaftReplDev::get_safe_append_batch_size(make_raft_entries(
                  {nuraft::log_val_type::conf, nuraft::log_val_type::app_log, nuraft::log_val_type::app_log})),
              3);
    EXPECT_EQ(RaftReplDev::get_safe_append_batch_size(
                  make_raft_entries({nuraft::log_val_type::app_log, nuraft::log_val_type::app_log})),
              2);
    EXPECT_EQ(RaftReplDev::get_safe_append_batch_size(
                  make_raft_entries({nuraft::log_val_type::conf, nuraft::log_val_type::conf})),
              2);
}

TEST_F(RaftReplDevTest, Write_Duplicated_Data) {
    uint64_t total_writes = 1;
    g_helper->runner().qdepth_ = total_writes;
    g_helper->runner().total_tasks_ = total_writes;
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();
    auto leader_uuid = wait_and_get_leader_id();

    uint64_t id;
    TestReplicatedDB::Key stored_key;
    TestReplicatedDB::Value stored_val;
    if (leader_uuid == g_helper->my_replica_id()) {
        id = (uint64_t)rand() << 32 | rand();
        LOGINFO("going to write data with id={}", id);
        this->write_with_id(id, true /* wait_for_commit */);
        stored_key = dbs_[0]->inmem_db_.cbegin()->first;
        ASSERT_EQ(id, stored_key.id_);
    } else {
        LOGINFO("I am not leader, leader_uuid={} my_uuid={}, do nothing", boost::uuids::to_string(leader_uuid),
                boost::uuids::to_string(g_helper->my_replica_id()));
    }
    wait_for_commits(total_writes);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    /* test duplication
    if duplication found in leader proposal, reject it;
    if duplication found in the followers, skip it.
    */
    // 1. write the same data again on leader, should fail
    if (leader_uuid == g_helper->my_replica_id()) {
        auto err = this->write_with_id(id, true /* wait_for_commit */);
        ASSERT_EQ(ReplServiceError::DATA_DUPLICATED, err);

        // 2. delete it from the db to simulate duplication in followers(skip the duplication check in leader side)
        dbs_[0]->inmem_db_.erase(stored_key);
        LOGINFO("data with id={} has been deleted from db", id);
        err = this->write_with_id(id, true /* wait_for_commit */);
        ASSERT_EQ(ReplServiceError::OK, err);
    }
    if (leader_uuid != g_helper->my_replica_id()) {
        wait_for_commits(total_writes + 1);
        ASSERT_EQ(dbs_[0]->inmem_db_.size(), total_writes);
    }

    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Write_Restart_Write) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();

    LOGINFO("Restart all the homestore replicas");
    g_helper->restart();
    g_helper->sync_for_test_start();

    // Reassign the leader to replica 0, in case restart switched leaders
    this->assign_leader(0);

    LOGINFO("Post restart write the data again on the leader");
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    LOGINFO("Validate all data written (including pre-restart data) by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Propose_On_Leader) {
    g_helper->sync_for_test_start();
    constexpr uint64_t num_entries = 10;
    auto db = pick_one_db();
    run_on_leader(db, [this, db] {
        TestReplicatedDB::app_ctrl_header hdr{.key_id = new_app_ctrl_key()};
        auto const caller = std::this_thread::get_id();
        auto const resumed_on = sisl::async::sync_get([&]() -> sisl::async::task< std::thread::id > {
            auto const r = co_await db->device()->propose(sisl::blob{uintptr_cast(&hdr), sizeof(hdr)});
            EXPECT_TRUE(r.has_value()) << r.error().message();
            co_return std::this_thread::get_id();
        }());
        ASSERT_EQ(resumed_on, caller) << "propose() resumed its awaiter on a NuRaft thread";

        for (uint64_t i{1}; i < num_entries; ++i) {
            auto const r = propose_app_ctrl(new_app_ctrl_key(), db);
            ASSERT_TRUE(r.has_value()) << r.error().message();
        }
    });
    wait_for_app_ctrl_commits(num_entries);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Propose_On_Follower_Not_Leader) {
    if (SISL_OPTIONS["auto_forwarding"].as< bool >()) { GTEST_SKIP() << "Followers forward proposals"; }
    g_helper->sync_for_test_start();
    auto db = pick_one_db();
    if (wait_and_get_leader_id() != g_helper->my_replica_id()) {
        auto const r = propose_app_ctrl(new_app_ctrl_key(), db);
        ASSERT_FALSE(r.has_value());
        ASSERT_EQ(r.error(), make_error_condition(ReplServiceError::NOT_LEADER));
    }
    g_helper->sync_for_verify_start();

    // Commits after anything a follower could have appended, so a count of one proves the followers appended nothing.
    run_on_leader(db, [this, db] { ASSERT_TRUE(propose_app_ctrl(new_app_ctrl_key(), db).has_value()); });
    wait_for_app_ctrl_commits(1);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

// Every proposal from one leader in one term has repl_key{leader, term, dsn=0}, and so does the first data write of a
// new group, so concurrent proposals overlapping that write share its key.
TEST_F(RaftReplDevTest, Propose_Mixed_With_Data_Writes) {
    g_helper->sync_for_test_start();
    constexpr uint64_t num_proposers = 4;
    constexpr uint64_t proposals_per_thread = 5;
    auto db = pick_one_db();
    std::vector< std::thread > proposers;
    run_on_leader(db, [this, db, &proposers] {
        for (uint64_t t{0}; t < num_proposers; ++t) {
            proposers.emplace_back([this, db] {
                for (uint64_t i{0}; i < proposals_per_thread; ++i) {
                    auto const r = propose_app_ctrl(new_app_ctrl_key(), db);
                    EXPECT_TRUE(r.has_value()) << r.error().message();
                }
            });
        }
    });
    this->write_on_leader(SISL_OPTIONS["num_io"].as< uint64_t >(), true /* wait_for_commit */);
    for (auto& t : proposers) {
        t.join();
    }
    wait_for_app_ctrl_commits(num_proposers * proposals_per_thread);

    g_helper->sync_for_verify_start();
    this->validate_data();
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Propose_Restart_Replay) {
    g_helper->sync_for_test_start();
#ifdef _PRERELEASE
    // Keeps every entry above the checkpoint, so the full restart below must replay all of them.
    g_helper->set_basic_flip("raft_repl_dev_skip_cp_flush", std::numeric_limits< int >::max());
#endif
    constexpr uint64_t per_phase = 10;
    auto db = pick_one_db();
    auto propose_n = [this](shared< TestReplicatedDB > db) {
        for (uint64_t i{0}; i < per_phase; ++i) {
            auto const r = propose_app_ctrl(new_app_ctrl_key(), db);
            EXPECT_TRUE(r.has_value()) << r.error().message();
        }
    };

    run_on_leader(db, [&] { propose_n(db); });
    wait_for_app_ctrl_commits(per_phase);
    g_helper->sync_for_verify_start();

    LOGINFO("Restart a follower while the leader keeps proposing, leaving entries in its log it has not committed");
    auto const replicas = SISL_OPTIONS["replicas"].as< uint32_t >();
    uint16_t const follower = (g_helper->member_id(wait_and_get_leader_id()) + 1) % replicas;
    std::thread proposer;
    run_on_leader(db, [&] { proposer = std::thread([&] { propose_n(db); }); });
    this->restart_replica(follower);
    if (proposer.joinable()) { proposer.join(); }
    wait_for_app_ctrl_commits(2 * per_phase);
    verify_app_ctrl_same_on_all_replicas();

    LOGINFO("Restart all replicas; replay must deliver every entry at its original lsn");
    [[maybe_unused]] auto const committed_before_restart = db->app_ctrl_lsns();
    g_helper->restart();
    g_helper->sync_for_test_start();
    this->assign_leader(0);
    run_on_leader(db, [&] { propose_n(db); });
    wait_for_app_ctrl_commits(3 * per_phase);
#ifdef _PRERELEASE
    for (auto const lsn : committed_before_restart) {
        EXPECT_TRUE(db->app_ctrl_delivered_this_boot(lsn)) << "committed lsn=" << lsn << " was not replayed";
    }
    g_helper->remove_flip("raft_repl_dev_skip_cp_flush");
#endif
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

// Leaves several proposals of one term uncommitted in the leader's log, while both followers are down. Returns their
// keys on replica 0; every replica must call it.
std::vector< uint64_t > RaftReplDevTest::leave_uncommitted_proposals_on_leader(uint64_t count) {
    LOGINFO("Shut down both followers so the leader's next proposals cannot commit");
    if (g_helper->replica_num() != 0) { g_helper->shutdown(); }
    g_helper->sync_for_verify_start();

    std::vector< uint64_t > keys;
    if (g_helper->replica_num() == 0) {
        auto rd = pick_one_db()->device();
        for (uint64_t i{0}; i < count; ++i) {
            TestReplicatedDB::app_ctrl_header hdr{.key_id = new_app_ctrl_key()};
            keys.push_back(hdr.key_id);
            // Appended to the leader's log before propose() returns; without a quorum it never completes.
            [[maybe_unused]] auto never_awaited = rd->propose(sisl::blob{uintptr_cast(&hdr), sizeof(hdr)});
        }
        EXPECT_GE(rd->get_last_append_lsn() - rd->get_last_commit_lsn(), int64_cast(count));
    }
    return keys;
}

static constexpr uint64_t max_marker_attempts = 64;

static uint64_t marker_attempt_key(uint64_t marker, uint64_t replica, uint64_t attempt) {
    return marker | (replica << 24) | (attempt << 16);
}

bool RaftReplDevTest::has_marker(shared< TestReplicatedDB > const& db, uint64_t marker) {
    for (uint64_t r{0}; r < SISL_OPTIONS["replicas"].as< uint32_t >(); ++r) {
        for (uint64_t a{0}; a < max_marker_attempts; ++a) {
            if (db->has_app_ctrl_key(marker_attempt_key(marker, r, a))) { return true; }
        }
    }
    return false;
}

// Leadership can move while replicas decide who proposes, so whoever is leader keeps proposing until one attempt
// commits. A failed propose() can still commit later, so every attempt uses its own key.
void RaftReplDevTest::propose_marker_and_wait(uint64_t marker) {
    wait_for_device();
    auto db = pick_one_db();
    test_common::wait_deadline const deadline{"the marker proposal to commit"};
    uint64_t attempt{0};
    while (!has_marker(db, marker)) {
        deadline.check();
        if (db->device()->is_leader() && attempt < max_marker_attempts) {
            [[maybe_unused]] auto const r =
                propose_app_ctrl(marker_attempt_key(marker, g_helper->replica_num(), attempt++), db);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
}

// Uncommitted proposals of one term share repl_key{leader, term, 0}; replaying several of them must not match them to
// each other.
TEST_F(RaftReplDevTest, Propose_Uncommitted_Replay) {
    g_helper->sync_for_test_start();
    this->assign_leader(0);
    auto db = pick_one_db();
    run_on_leader(db, [this, db] { ASSERT_TRUE(propose_app_ctrl(new_app_ctrl_key(), db).has_value()); });
    wait_for_app_ctrl_commits(1);
    g_helper->sync_for_verify_start();

    auto const uncommitted = leave_uncommitted_proposals_on_leader(3);
    if (g_helper->replica_num() == 0) {
        LOGINFO("Restart the leader with its uncommitted proposals still in the log");
        g_helper->restart();
    }
    g_helper->sync_for_verify_start();
    if (g_helper->replica_num() != 0) { g_helper->start(); }
    g_helper->sync_for_test_start();

    // A follower can win the election and overwrite the uncommitted proposals, so each commits or rolls back. Don't
    // force replica 0 back to leader: its peer clients failed while the followers were down, and NuRaft silently drops
    // a follower's leadership request on a failed client.
    wait_for_device(db);
    propose_marker_and_wait((0xFFFFUL << 48) | 1);
    if (g_helper->replica_num() == 0) {
        auto const rolled_back = db->app_ctrl_rolled_back();
        for (auto const key : uncommitted) {
            EXPECT_NE(db->has_app_ctrl_key(key), rolled_back.contains(key))
                << "uncommitted proposal key=" << key << " must either commit or roll back";
        }
    }
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Propose_Rollback) {
    g_helper->sync_for_test_start();
    this->assign_leader(0);
    auto db = pick_one_db();
    run_on_leader(db, [this, db] { ASSERT_TRUE(propose_app_ctrl(new_app_ctrl_key(), db).has_value()); });
    wait_for_app_ctrl_commits(1);
    g_helper->sync_for_verify_start();

    constexpr uint64_t num_uncommitted = 3;
    auto const uncommitted = leave_uncommitted_proposals_on_leader(num_uncommitted);
    if (g_helper->replica_num() == 0) { g_helper->shutdown(); }
    g_helper->sync_for_verify_start();

    LOGINFO("Followers elect a new leader and commit a different entry at the uncommitted proposals' lsns");
    constexpr uint64_t marker = (0xFFFFUL << 48) | 2;
    if (g_helper->replica_num() != 0) {
        g_helper->start();
        propose_marker_and_wait(marker);
    }
    g_helper->sync_for_verify_start();

    if (g_helper->replica_num() == 0) {
        g_helper->start();
        wait_for_device(db);
        test_common::wait_deadline const deadline{"the old leader to catch up with the marker"};
        while (!has_marker(db, marker)) {
            deadline.check();
            std::this_thread::sleep_for(std::chrono::milliseconds{100});
        }
        auto const rolled_back = db->app_ctrl_rolled_back();
        for (auto const key : uncommitted) {
            EXPECT_TRUE(rolled_back.contains(key)) << "uncommitted proposal key=" << key << " was not rolled back";
            EXPECT_FALSE(db->has_app_ctrl_key(key)) << "rolled back proposal key=" << key << " was committed";
        }
    }
    g_helper->sync_for_test_start();
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

#define SKIP_UNLESS_FORWARDING()                                                                                       \
    if (!SISL_OPTIONS["auto_forwarding"].as< bool >()) { GTEST_SKIP() << "Needs --auto_forwarding=true"; }

TEST_F(RaftReplDevTest, Forwarding_Propose_On_Follower) {
    SKIP_UNLESS_FORWARDING();
    g_helper->sync_for_test_start();
    constexpr uint64_t per_follower = 5;
    auto db = pick_one_db();
    if (wait_and_get_leader_id() != g_helper->my_replica_id()) {
        for (uint64_t i{0}; i < per_follower; ++i) {
            auto const r = propose_app_ctrl(new_app_ctrl_key(), db);
            ASSERT_TRUE(r.has_value()) << r.error().message();
        }
    }
    wait_for_app_ctrl_commits((SISL_OPTIONS["replicas"].as< uint32_t >() - 1) * per_follower);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

// The leader's own proposals of this term all have repl_key{leader, term, 0} and each follower's forwarded ones
// {follower, term, 0}, so concurrent proposals from every member collide on keys.
TEST_F(RaftReplDevTest, Forwarding_Concurrent_Leader_And_Follower_Propose) {
    SKIP_UNLESS_FORWARDING();
    g_helper->sync_for_test_start();
    constexpr uint64_t num_threads = 2;
    constexpr uint64_t per_thread = 10;
    auto db = pick_one_db();
    std::vector< std::thread > proposers;
    for (uint64_t t{0}; t < num_threads; ++t) {
        proposers.emplace_back([this, db] {
            for (uint64_t i{0}; i < per_thread; ++i) {
                auto const r = propose_app_ctrl(new_app_ctrl_key(), db);
                EXPECT_TRUE(r.has_value()) << r.error().message();
            }
        });
    }
    for (auto& t : proposers) {
        t.join();
    }
    wait_for_app_ctrl_commits(SISL_OPTIONS["replicas"].as< uint32_t >() * num_threads * per_thread);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Forwarding_Alloc_Write_Rejected) {
    SKIP_UNLESS_FORWARDING();
    g_helper->sync_for_test_start();
    auto db = pick_one_db();
    auto req = intrusive< TestReplicatedDB::expect_error_req >(new TestReplicatedDB::expect_error_req());
    uint64_t hdr{0};
    db->device()->async_alloc_write(sisl::blob{uintptr_cast(&hdr), sizeof(hdr)}, sisl::blob{}, sisl::sg_list{}, req);
    ASSERT_EQ(req->error.load(), ReplServiceError::NOT_IMPLEMENTED);
    g_helper->sync_for_verify_start();

    // Commits after any write that slipped through would have, so no data commit proves none did.
    run_on_leader(db, [this, db] { ASSERT_TRUE(propose_app_ctrl(new_app_ctrl_key(), db).has_value()); });
    wait_for_app_ctrl_commits(1);
    ASSERT_EQ(db->db_commit_count(), 0);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

// Destroy proposes HS_CTRL_DESTROY through propose_to_raft; forwarded, it would destroy the group on the leader.
TEST_F(RaftReplDevTest, Forwarding_Follower_Destroy_Rejected) {
    SKIP_UNLESS_FORWARDING();
    g_helper->sync_for_test_start();
    this->assign_leader(0);
    auto db = pick_one_db();
    if (g_helper->replica_num() == 1) {
        auto const r = sisl::async::sync_get(hs()->repl_service().remove_repl_dev(db->device()->group_id()));
        ASSERT_FALSE(r.has_value());
        ASSERT_EQ(r.error(), make_error_condition(ReplServiceError::NOT_LEADER));
    }
    g_helper->sync_for_verify_start();

    run_on_leader(db, [this, db] { ASSERT_TRUE(propose_app_ctrl(new_app_ctrl_key(), db).has_value()); });
    wait_for_app_ctrl_commits(1);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Forwarding_Follower_Remove_Member_Rejected) {
    SKIP_UNLESS_FORWARDING();
    g_helper->sync_for_test_start();
    this->assign_leader(0);
    auto db = pick_one_db();
    if (g_helper->replica_num() == 1) {
        auto const r = sisl::async::sync_get(hs()->repl_service().remove_member(
            db->device()->group_id(), g_helper->replica_id(2), 0 /* commit_quorum */, false /* wait_and_verify */));
        ASSERT_FALSE(r.has_value());
        ASSERT_EQ(r.error(), make_error_condition(ReplServiceError::RETRY_REQUEST));
    }
    g_helper->sync_for_verify_start();

    // A forwarded removal would already be committed on the leader once the next proposal is.
    run_on_leader(db, [this, db] { ASSERT_TRUE(propose_app_ctrl(new_app_ctrl_key(), db).has_value()); });
    wait_for_app_ctrl_commits(1);
    auto const raft = std::dynamic_pointer_cast< RaftReplDev >(db->device())->raft_server();
    ASSERT_EQ(raft->get_config()->get_servers().size(), SISL_OPTIONS["replicas"].as< uint32_t >());
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Forwarding_Leader_Restart_During_Forward) {
    SKIP_UNLESS_FORWARDING();
    g_helper->sync_for_test_start();
    this->assign_leader(0);
    auto db = pick_one_db();
    g_helper->sync_for_verify_start();

    if (g_helper->replica_num() == 0) {
        g_helper->restart();
    } else {
        // Keeps proposing until one fails, which proves a proposal overlapped the leader being down.
        bool saw_error{false};
        auto const give_up = std::chrono::steady_clock::now() + std::chrono::seconds{120};
        while (!saw_error && (std::chrono::steady_clock::now() < give_up)) {
            TestReplicatedDB::app_ctrl_header hdr{.key_id = new_app_ctrl_key()};
            auto r = std::make_shared< status >();
            auto const completed = sisl::async::sync_wait_for(
                [](shared< repl_dev > rd, TestReplicatedDB::app_ctrl_header hdr,
                   shared< status > out) -> sisl::async::task< void > {
                    *out = co_await rd->propose(sisl::blob{uintptr_cast(&hdr), sizeof(hdr)});
                }(db->device(), hdr, r),
                std::chrono::seconds{30});
            ASSERT_TRUE(completed) << "forwarded propose() did not complete while the leader restarted";
            saw_error = !r->has_value();
        }
        ASSERT_TRUE(saw_error) << "no proposal overlapped the leader restart";
    }
    g_helper->sync_for_test_start();

    // Entries accepted by the restarting leader may be lost, so only the final logs are compared.
    wait_for_device(db);
    this->assign_leader(0);
    propose_marker_and_wait((0xFFFFUL << 48) | 3);
    verify_app_ctrl_same_on_all_replicas();
    g_helper->sync_for_cleanup_start();
}

#ifdef _PRERELEASE
TEST_F(RaftReplDevTest, Follower_Fetch_OnActive_ReplicaGroup) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    if (g_helper->replica_num() != 0) {
        LOGINFO("Set flip to fake fetch data request on data channel");
        g_helper->set_basic_flip("drop_push_data_request");
    }
    this->write_on_leader(100, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();

    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();

    g_helper->sync_for_cleanup_start();
    if (g_helper->replica_num() != 0) { g_helper->remove_flip("drop_push_data_request"); }
}

TEST_F(RaftReplDevTest, Write_With_Diabled_Leader_Push_Data) {
    g_helper->set_basic_flip("disable_leader_push_data", std::numeric_limits< int >::max(), 100);
    LOGINFO("Homestore replica={} setup completed, all the push_data from leader are disabled",
            g_helper->replica_num());
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    this->write_on_leader(20, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();

    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();

    g_helper->sync_for_cleanup_start();
    g_helper->remove_flip("disable_leader_push_data");
}

TEST_F(RaftReplDevTest, Write_With_Handling_No_Space_Left) {
    g_helper->set_basic_flip("simulate_no_space_left", std::numeric_limits< int >::max(), 50);
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    this->write_on_leader(20, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();

    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();

    g_helper->sync_for_cleanup_start();
    g_helper->remove_flip("simulate_no_space_left");
}

#endif

// do some io before restart;
TEST_F(RaftReplDevTest, Follower_Incremental_Resync) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    // step-0: do some IO before restart one member and wait for all writes to be completed
    this->write_on_leader(20, true /* wait for commit on all */);

    // step-1: Modify the settings to force multiple fetch batches
    uint32_t prev_max{2 * 1024 * 1024};

    LOGINFO("Set the max fetch to be fairly small to force multiple batches")
    HS_SETTINGS_FACTORY().modifiable_settings([&prev_max](auto& s) {
        prev_max = s.consensus.data_fetch_max_size_kb;
        s.consensus.data_fetch_max_size_kb = SISL_OPTIONS["block_size"].as< uint32_t >() * 2; // Make it max 2 blocks
    });
    HS_SETTINGS_FACTORY().save();

    // step-2: restart one non-leader replica
    this->restart_replica(1, 10 /* shutdown_delay_sec */);

    // step-3 before replica-1 started, issue I/O so that replica-1 is lagging behind and get resynced
    this->write_on_leader(SISL_OPTIONS["num_io"].as< uint64_t >(), true /* wait for commit on all*/);

    // step-4 validate for all the data writes
    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();

    // step-5: Set the settings back and save. This is needed (if we ever give a --config in the test)
    LOGINFO("Set the max fetch back to previous value={}", prev_max);
    HS_SETTINGS_FACTORY().modifiable_settings([prev_max](auto& s) {
        s.consensus.data_fetch_max_size_kb = prev_max; //
    });
    HS_SETTINGS_FACTORY().save();

    g_helper->sync_for_cleanup_start();
}

#ifdef _PRERELEASE
TEST_F(RaftReplDevTest, Follower_Reject_Append) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    if (g_helper->replica_num() != 0) {
        LOGINFO("Set flip to fake reject append entries in both data and raft channels. We slow down data channel "
                "occassionally so that raft channel reject can be hit");
        g_helper->set_basic_flip("fake_reject_append_data_channel", 5, 10);
        g_helper->set_basic_flip("fake_reject_append_raft_channel", 10, 100);
        g_helper->set_delay_flip("slow_down_data_channel", 10000ull, 10, 10);
    }

    LOGINFO("Write to leader and then wait for all the commits on all replica despite drop/slow_down");
    this->write_on_leader(SISL_OPTIONS["num_io"].as< uint64_t >(), true /* wait_for_all_commits */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();

    if (g_helper->replica_num() != 0) {
        g_helper->remove_flip("fake_reject_append_data_channel");
        g_helper->remove_flip("fake_reject_append_raft_channel");
        g_helper->remove_flip("slow_down_data_channel");
    }
}

TEST_F(RaftReplDevTest, Follower_Retry_Mixed_App_And_Config_Batch) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    constexpr uint16_t target_follower{2};
    constexpr uint64_t bootstrap_config_lsn{3};
    constexpr uint64_t first_key{1000001};
    constexpr uint64_t expected_app_log_count{4};
    auto db = pick_one_db();
    auto local_rdev = std::dynamic_pointer_cast< RaftReplDev >(db->device());
    ASSERT_NE(local_rdev, nullptr);

    LOGINFO("Step 1: Wait for target follower={} to commit bootstrap config through lsn={}", target_follower,
            bootstrap_config_lsn);
    if (g_helper->replica_num() == target_follower) {
        ASSERT_TRUE(local_rdev->wait_and_check(
            [&] { return local_rdev->raft_server()->get_committed_log_idx() >= bootstrap_config_lsn; }, 60000));
        LOGINFO("Target follower={} committed bootstrap config", target_follower);
    }

    g_helper->runner().qdepth_ = 1;
    g_helper->runner().total_tasks_ = 1;
    AppendBatchTracker batch_tracker;

    LOGINFO("Step 2: Install append tracking and rejection flips on target follower={}", target_follower);
    if (g_helper->replica_num() == target_follower) {
        batch_tracker.install();
        g_helper->set_basic_flip("fake_reject_append_raft_channel", 1, 100);
    }

    // Ensure the flips are installed before the leader appends the entries below.
    g_helper->sync_for_verify_start();

    LOGINFO("Step 3: Build the A,A,A,C,A,C log sequence on the leader");
    run_on_leader(db, [&] {
        auto leader_rdev = std::dynamic_pointer_cast< RaftReplDev >(db->device());
        ASSERT_NE(leader_rdev, nullptr);

        ASSERT_EQ(write_with_id(first_key), ReplServiceError::OK);
        ASSERT_EQ(write_with_id(first_key + 1), ReplServiceError::OK);
        ASSERT_EQ(write_with_id(first_key + 2), ReplServiceError::OK);
        ASSERT_EQ(leader_rdev->set_priority(g_helper->replica_id(target_follower), 2), ReplServiceError::OK);
        ASSERT_EQ(write_with_id(first_key + 3), ReplServiceError::OK);
        ASSERT_EQ(leader_rdev->set_priority(g_helper->replica_id(target_follower), 1), ReplServiceError::OK);
    });

    bool first_batch_received{true};
    if (g_helper->replica_num() == target_follower) { first_batch_received = batch_tracker.wait_for_batch_count(1); }

    // The first request stays in-flight until the leader has built the complete A,A,A,C,A,C log sequence.
    g_helper->sync_for_cleanup_start();

    LOGINFO("Step 4: Release the first rejected batch and allow the follower retries");
    if (g_helper->replica_num() == target_follower) {
        batch_tracker.release_first_batch();
        ASSERT_TRUE(first_batch_received);
    }

    LOGINFO("Step 5: Wait for app-log commits and verify the follower retry batches");
    wait_for_commits(expected_app_log_count);

    if (g_helper->replica_num() == target_follower) {
        const bool all_batches_received = batch_tracker.wait_for_batch_count(6);
        g_helper->remove_flip("raft_append_batch_received");
        g_helper->remove_flip("fake_reject_append_raft_channel");
        ASSERT_TRUE(all_batches_received);
        LOGINFO("Target follower={} received all expected retry batches", target_follower);

        using enum nuraft::log_val_type;
        const std::vector< std::vector< nuraft::log_val_type > > expected_retry_batches{
            {app_log, app_log, app_log, conf, app_log, conf},
            {app_log, app_log, app_log},
            {conf, app_log, conf},
            {conf, app_log},
            {conf},
        };
        const auto received_batches = batch_tracker.batches();
        ASSERT_EQ(received_batches.size(), expected_retry_batches.size() + 1);
        const std::vector< std::vector< nuraft::log_val_type > > actual_retry_batches{received_batches.cbegin() + 1,
                                                                                      received_batches.cend()};
        EXPECT_EQ(actual_retry_batches, expected_retry_batches);
    }

    g_helper->sync_for_test_start();
}
#endif

TEST_F(RaftReplDevTest, Resync_From_Non_Originator) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    // Step 1: Fill up entries on all replicas
    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    this->write_on_leader(entries_per_attempt, true /* wait for commit on all */);

    // Step 2: Restart replica-2 (follower) with a very long delay so that it is lagging behind
    this->restart_replica(2, 10 /* shutdown_delay_sec */);

    // Step 3: While one follower is down, insert more entries on remaining replicas
    LOGINFO("After one follower is shutdown, insert more entries");
    this->write_on_leader(entries_per_attempt, true /* no need to wait for commit */);

    // Step 4: Switch to a new leader (replica-1)  and then add more entries
    LOGINFO("Switch to a new leader and insert more entries");
    this->assign_leader(1); // Assign replica-1 as new leader
    this->write_on_leader(entries_per_attempt, true /* no need to wait for commit */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Leader_Restart) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    // Step 1: Fill up entries on all replicas
    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    this->write_on_leader(entries_per_attempt, true /* wait for commit on all replicas */);
    std::this_thread::sleep_for(std::chrono::seconds(3));

    // Step 2: Restart replica-0 (Leader) with a very long delay so that it is lagging behind
    LOGINFO("Restart leader");
    this->restart_replica(0, 15 /* shutdown_delay_sec */);
    std::this_thread::sleep_for(std::chrono::seconds(3));

    // Step 3: While the original leader is down, write entries into the new leader
    LOGINFO("After original leader is shutdown, insert more entries into the new leader");
    this->write_on_leader(entries_per_attempt, true /* wait for commit on all replicas */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

#ifdef _PRERELEASE
TEST_F(RaftReplDevTest, Drop_Raft_Entry_Switch_Leader) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    LOGINFO("Aim of this test is to drop raft entry and ensure that they are retried. In addition, we drop raft entry  "
            "and we also switch leader to ensure that the dropped entry is retried by the new leader");

    if (g_helper->replica_num() == 2) {
        LOGINFO("Set flip to fake drop append entries in raft channel of replica=2");
        g_helper->set_basic_flip("fake_drop_append_raft_channel", 2, 75);
    }

    uint64_t exp_entries = SISL_OPTIONS["num_io"].as< uint64_t >();
    if (g_helper->replica_num() == 0) { this->write_on_leader(exp_entries, true); }
    LOGINFO(
        "Even after drop on replica=2, lets validate that data written is synced on all members (after retry to 2)");
    this->wait_for_all_commits();

    if (g_helper->replica_num() == 2) {
        LOGINFO("Set flip to fake drop append entries in raft channel of replica=2 again");
        g_helper->set_basic_flip("fake_drop_append_raft_channel", 1, 100);
    } else {
        g_helper->sync_dataset_size(1);
        if (g_helper->replica_num() == 0) { this->write_on_leader(exp_entries, true); }

        exp_entries += 1;
        this->wait_for_all_commits();
    }

    if (g_helper->replica_num() == 2) { g_helper->remove_flip("fake_drop_append_raft_channel"); }
}
#endif

//
// This test case should be run in long running mode to see the effect of snapshot and compaction
// Example:
// ./bin/test_raft_repl_dev --gtest_filter=*Snapshot_and_Compact* --log_mods replication:debug --num_io=999999
// --snapshot_distance=200 --num_raft_logs_resv=20000 --res_mgr_audit_timer_ms=120000
//
TEST_F(RaftReplDevTest, Snapshot_and_Compact) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit on all replicas */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, RemoveReplDev) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());

    // Step 1: Create 2 more repldevs
    LOGINFO("Create 2 more ReplDevs");
    for (uint32_t i{0}; i < 2; ++i) {
        auto db = std::make_shared< TestReplicatedDB >();
        g_helper->register_listener(db);
        this->dbs_.emplace_back(std::move(db));
    }
    g_helper->sync_for_test_start();

    // Step 2: While IO is ongoing, we remove one of the repl_dev
    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    LOGINFO("Inserting {} entries on the leader and concurrently remove that repl_dev while IO is ongoing",
            entries_per_attempt);
    this->write_on_leader(entries_per_attempt, false /* wait for commit on all */, dbs_.back());
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    this->remove_db(dbs_.back(), true /* wait_for_removal */);
    std::this_thread::sleep_for(std::chrono::seconds(2));
    LOGINFO("After remove db replica={} num_db={}", g_helper->replica_num(), dbs_.size());

    // Step 3: Shutdown one of the follower and remove another repl_dev, once the follower is up, it should remove the
    // repl_dev and proceed
    LOGINFO("Shutdown one of the followers (replica=1) and then remove dbs on other members. Expect replica=1 to "
            "remove after it is up");
    this->restart_replica(1, 15 /* shutdown_delay_sec */);
    LOGINFO("After restart replica={} num_db={}", g_helper->replica_num(), dbs_.size());

    // Since leader and follower 2 left the cluster, follower 1 is the only member in the raft group and need at least
    // 2 members to start leader election. In this case follower 1 can't be removed and goes to zombie state for this
    // repl dev.
    if (g_helper->replica_num() == 1) {
        // Skip deleting this group during teardown.
        LOGINFO("Set zombie on group={}", dbs_.back()->device()->group_id());
        dbs_.back()->set_zombie();
    } else {
        this->remove_db(dbs_.back(), true /* wait_for_removal */);
        LOGINFO("Remove last replica={} num_db={}", g_helper->replica_num(), dbs_.size());
    }

    if (g_helper->replica_num() == 0) {
        // Leader sleeps here because follower-1 needs some time to find the leader after restart.
        // TODO: add a sync machanism instead of sleep to make sure follower-1 can find the leader. we should make sure
        // leader exit until other follower exit.
        std::this_thread::sleep_for(std::chrono::seconds(40));
    }

    // TODO: Once generic crash flip/test_infra is available, use flip to crash during removal and restart them to
    // see if records are being removed
    g_helper->sync_for_cleanup_start();
}

#ifdef _PRERELEASE
// Garbage collect the replication requests
// 0. Simulate data push is dropped so that fetch data can be triggered (if both data and raft channel received, we
// won't have timeout rreqs).
TEST_F(RaftReplDevTest, GCReplReqs) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    uint32_t prev_timeout_sec{0};
    LOGINFO("Set the repl_req_timout_sec to be fairly small to force GC to kick in");
    HS_SETTINGS_FACTORY().modifiable_settings([&prev_timeout_sec](auto& s) {
        prev_timeout_sec = s.consensus.repl_req_timeout_sec;
        s.consensus.repl_req_timeout_sec = 5;
    });
    HS_SETTINGS_FACTORY().save();

    if (g_helper->replica_num() != 0) {
        LOGINFO("Set flip to fake fetch data request on data channel");
        g_helper->set_basic_flip("drop_push_data_request");
    }

    this->write_on_leader(100 /* num_entries */, true /* wait_for_commit */);
    std::this_thread::sleep_for(std::chrono::seconds(2));

    // Step 2: Restart replica-0 (Leader)
    this->restart_replica(0, 10);
    std::this_thread::sleep_for(std::chrono::seconds(2));

    LOGINFO("After original leader is shutdown, insert more entries into the new leader");
    this->write_on_leader(100, true /* wait for commit on all replicas */);

    g_helper->sync_for_verify_start();

    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();

    // step-5: Set the settings back and save. This is needed (if we ever give a --config in the test)
    LOGINFO("Set the repl_req_timeout back to previous value={}", prev_timeout_sec);
    HS_SETTINGS_FACTORY().modifiable_settings(
        [prev_timeout_sec](auto& s) { s.consensus.repl_req_timeout_sec = prev_timeout_sec; });
    HS_SETTINGS_FACTORY().save();

    g_helper->sync_for_cleanup_start();

    if (g_helper->replica_num() != 0) { g_helper->remove_flip("drop_push_data_request"); }
}
#endif

TEST_F(RaftReplDevTest, BaselineTest) {
    // Testing the baseline resync where leader creates snapshot and truncate entries.
    // To simulate that write 50 entries to leader. Shutdown follower 1.
    // Write to leader again to create num_io entries which follower 1 doesnt have.
    // This is the baseline data. Truncate and snapshot on leader. Wait for commit for leader
    // and follower 2. Write to leader again 50 entries after snapshot to create entries
    // for incremental resync. We can create snapshot manually or triggered by raft.
    // Verify all nodes got entries.
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    // Write some entries on leader.
    uint64_t entries_per_attempt = 50;

    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    // Shutdown replica 1.
    LOGINFO("Shutdown replica 1");
    this->shutdown_replica(1);

    // Write lot of entries on leader.
    entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    if (g_helper->replica_num() == 0 || g_helper->replica_num() == 2) {
        this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

        // Wait for commmit on leader and follower 2
        this->wait_for_all_commits();
        LOGINFO("Got all commits for replica 0 and 2");

        if (g_helper->replica_num() == 0) {
            // Leader does manual snapshot and truncate
            LOGINFO("Leader create snapshot and truncate");
            this->create_snapshot();
            // this->truncate(0);
        }
    }

    // Wait till all writes are down and snapshot is created.
    g_helper->sync_for_verify_start();

    // Start replica 1 after this.
    LOGINFO("Start replica 1");
    this->start_replica(1);
    g_helper->sync_for_test_start();

    // Write on leader to have some entries for increment resync.
    entries_per_attempt = 50;
    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);
    g_helper->sync_for_verify_start();

    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
    LOGINFO("BaselineTest done");
}

TEST_F(RaftReplDevTest, LargeDataWrite) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    // TODO: Increase the data size (e.g., to 16MB) for testing.
    // For now, use 4MB to ensure the test passes since there are issues with larger IO sizes on the uring drive.
    uint64_t entries_per_attempt = 50;
    uint64_t data_size = 4 * 1024 * 1024;
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */, nullptr, &data_size);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, PriorityLeaderElection) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();
    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    if (g_helper->replica_num() == 0) {
        auto leader = this->wait_and_get_leader_id();
        ASSERT_EQ(leader, g_helper->my_replica_id());
    }
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();

    LOGINFO("Restart leader");
    if (g_helper->replica_num() == 0) { g_helper->restart_homestore(); }
    g_helper->sync_for_test_start();

    LOGINFO("Validate leader switched");
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    auto leader = this->wait_and_get_leader_id();
    if (g_helper->replica_num() == 0) { ASSERT_NE(leader, g_helper->my_replica_id()); }
    g_helper->sync_for_verify_start();

    if (leader == g_helper->my_replica_id()) {
        LOGINFO("Resign and trigger a priority leader election");
        // resign and trigger a priority leader election
        g_helper->restart_homestore();
    }
    g_helper->sync_for_test_start();

    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    leader = this->wait_and_get_leader_id();
    LOGINFO("Validate leader switched back to initial replica");
    if (g_helper->replica_num() == 0) { ASSERT_EQ(leader, g_helper->my_replica_id()); }
    g_helper->sync_for_verify_start();

    LOGINFO("Post restart write the data again on the leader");
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    LOGINFO("Validate all data written (including pre-restart data) by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, ComputePriority) {
    g_helper->sync_for_test_start();
    auto& raftService = dynamic_cast< RaftReplService& >(hs()->repl_service());

    HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) { s.consensus.max_wait_rounds_of_priority_election = 0; });
    HS_SETTINGS_FACTORY().save();
    ASSERT_EQ(raftService.compute_raft_follower_priority(), raft_leader_priority);

    for (auto i = 1; i <= int(raft_priority_election_round_upper_limit); i++) {
        HS_SETTINGS_FACTORY().modifiable_settings(
            [i](auto& s) { s.consensus.max_wait_rounds_of_priority_election = i; });
        HS_SETTINGS_FACTORY().save();
        auto follower_priority = raftService.compute_raft_follower_priority();
        // Simulate nuraft algorithm
        auto decayed_priority = raft_leader_priority;
        for (auto j = 1; j <= i; j++) {
            int gap = std::max((int)10, decayed_priority / 5);
            decayed_priority = std::max(1, decayed_priority - gap);
        }
        LOGINFO("Follower priority={} decayed_priority={}", follower_priority, decayed_priority);
        ASSERT_TRUE(follower_priority >= decayed_priority);
    }
    // Set back to default value
    HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) { s.consensus.max_wait_rounds_of_priority_election = 2; });
    HS_SETTINGS_FACTORY().save();
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, RaftLogTruncationTest) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    auto pre_raft_logstore_reserve_threshold = 0;
    HS_SETTINGS_FACTORY().modifiable_settings([&pre_raft_logstore_reserve_threshold](auto& s) {
        pre_raft_logstore_reserve_threshold = s.resource_limits.raft_logstore_reserve_threshold;
        s.resource_limits.raft_logstore_reserve_threshold = 200;
    });
    HS_SETTINGS_FACTORY().save();

    uint64_t entries_per_attempt = 100;
    uint64_t total_entires = 0;

    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);
    total_entires += entries_per_attempt;
    // wait for commmit on all members
    this->wait_for_commits(total_entires);
    test_common::HSTestHelper::trigger_cp(true /* wait */);
    g_helper->sync_for_verify_start();

    // trigger snapshot to update log truncation upper limit
    // sleep 1s to ensure the new truncation upper limit is updated
    this->create_snapshot();
    std::this_thread::sleep_for(std::chrono::seconds{1});
    ASSERT_GT(this->get_truncation_upper_limit(), 0);
    LOGINFO("After 100 entries written, truncation upper limit became {}", this->get_truncation_upper_limit());

    // shutdown replica 1.
    LOGINFO("Shutdown replica 1");
    this->shutdown_replica(1);

    // write another 100 entries on leader.
    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    if (g_helper->replica_num() == 0 || g_helper->replica_num() == 2) {
        this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);
        // Wait for commmit on leader and follower 2
        this->wait_for_all_commits();
        LOGINFO("Got all commits for replica 0 and 2");
        test_common::HSTestHelper::trigger_cp(true /* wait */);
        LOGINFO("Trigger cp after writing 100 entries for replica 0 and 2");
    }
    total_entires += entries_per_attempt;

    // trigger snapshot and check the truncation upper limit on leader
    // it should not larger than 200 because replica 1 is shutdown
    if (g_helper->replica_num() == 0) {
        this->create_snapshot();
        std::this_thread::sleep_for(std::chrono::seconds{1});
        ASSERT_LT(this->get_truncation_upper_limit(), 200);
        LOGINFO("After another 100 entries written, truncation upper limit {}", this->get_truncation_upper_limit());
    }

    g_helper->sync_for_test_start();

    // start replica 1 after this.
    LOGINFO("Start replica 1");
    this->start_replica(1);

    // write on leader to have some entries saved in raft log store.
    entries_per_attempt = 50;
    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);
    total_entires += entries_per_attempt;

    // wait till all writes are down.
    this->wait_for_commits(total_entires);
    test_common::HSTestHelper::trigger_cp(true /* wait */);
    g_helper->sync_for_verify_start();

    // trigger snapshot and check the truncation upper limit
    // it should no less than 250 on because all replicas has committed upto 250
    this->create_snapshot();
    std::this_thread::sleep_for(std::chrono::seconds{1});
    ASSERT_GE(this->get_truncation_upper_limit(), 250);
    LOGINFO("After another 50 entries written, truncation upper limit became {}", this->get_truncation_upper_limit());

    // wait all members sync and test raft_logstore_reserve_threshold limitation
    g_helper->sync_for_test_start();

    // shutdown replica1 again
    LOGINFO("Shutdown replica 1 again");
    this->shutdown_replica(1);

    // write another 300 entries on leader to test one member lagged too much
    entries_per_attempt = 300;
    LOGINFO("Write on leader num_entries={}", entries_per_attempt);
    if (g_helper->replica_num() == 0 || g_helper->replica_num() == 2) {
        this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);
        // Wait for commmit on leader and follower 2
        this->wait_for_all_commits();
        LOGINFO("Got all commits for replica 0 and 2");
        test_common::HSTestHelper::trigger_cp(true /* wait */);
        LOGINFO("Trigger cp after writing 300 entries for replica 0 and 2");
    }
    total_entires += entries_per_attempt;

    // trigger snapshot and check the truncation upper limit on leader
    // this time leader will use its commit_idx - resource_limits.raft_logstore_reserve_threshold >= 550 - 200 = 350
    if (g_helper->replica_num() == 0) {
        this->create_snapshot();
        std::this_thread::sleep_for(std::chrono::seconds{1});
        ASSERT_GE(this->get_truncation_upper_limit(), 350);
        ASSERT_LT(this->get_truncation_upper_limit(), 550);
        LOGINFO("After another 300 entries written, truncation upper limit {}", this->get_truncation_upper_limit());
    }
    g_helper->sync_for_verify_start();

    // start replica1 again, wait for replica1 catch up
    LOGINFO("Start replica 1 again");
    this->start_replica(1);
    g_helper->sync_for_test_start();
    this->wait_for_commits(total_entires);
    g_helper->sync_for_verify_start();

    // validate all data written so far by reading them
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();

    // set the settings back and save.
    LOGINFO("Set the raft_logstore_reserve_threshold back to previous value={}", pre_raft_logstore_reserve_threshold);
    HS_SETTINGS_FACTORY().modifiable_settings([pre_raft_logstore_reserve_threshold](auto& s) {
        s.resource_limits.raft_logstore_reserve_threshold = pre_raft_logstore_reserve_threshold;
    });
    HS_SETTINGS_FACTORY().save();

    g_helper->sync_for_cleanup_start();
    LOGINFO("RaftLogTruncationTest done");
}

#if 0
TEST_F(RaftReplDevTest, WriteWithSSL) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    // Enable SSL for the repl_dev
    LOGINFO("Setup SSL for the repl_dev");
    static const std::string test_data_dir = "test_data";
    static const std::string cert_file = "/tmp/cert.pem";
    static const std::string key_file = "/tmp/key.pem";

    std::filesystem::copy(fmt::format("{}/cert.pem", test_data_dir), cert_file,
                          std::filesystem::copy_options::overwrite_existing);
    std::filesystem::copy(fmt::format("{}/key.pem", test_data_dir), key_file,
                          std::filesystem::copy_options::overwrite_existing);

    std::string prev_ssl_ca_file = "";
    HS_SETTINGS_FACTORY().modifiable_settings([&prev_ssl_ca_file](auto& s) {
        prev_ssl_ca_file = s.consensus.ssl_ca_file;
        s.consensus.ssl_ca_file = "/tmp/cert.pem";
    });
    HS_SETTINGS_FACTORY().save();

    // init sisl info
    ioenvironment.set_ssl_certs(cert_file, key_file);
    g_helper->sync_for_verify_start();

    LOGINFO("Restart all the replicas with SSL enabled");
    g_helper->restart();
    g_helper->sync_for_test_start();

    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();

    // Set the settings back and save.
    LOGINFO("Set the ssl_ca_file back to previous value={}", prev_ssl_ca_file);
    HS_SETTINGS_FACTORY().modifiable_settings(
        [prev_ssl_ca_file](auto& s) { s.consensus.ssl_ca_file = prev_ssl_ca_file; });
    HS_SETTINGS_FACTORY().save();
}
#endif

TEST_F(RaftReplDevTest, ReconcileLeader) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();
    uint64_t entries_per_attempt = SISL_OPTIONS["num_io"].as< uint64_t >();
    if (g_helper->replica_num() == 0) {
        auto leader = this->wait_and_get_leader_id();
        ASSERT_EQ(leader, g_helper->my_replica_id());
        LOGINFO("Initial leader is replica={}", leader);
    }
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit */);

    g_helper->sync_for_verify_start();
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();

    LOGINFO("Yield leader");
    auto expected_leader_num = 1;
    auto expected_leader = g_helper->replica_id(expected_leader_num);
    if (g_helper->replica_num() == 0) { this->yield_leadership(dbs_[0], false, expected_leader); }
    g_helper->sync_for_verify_start();
    LOGINFO("Validate leader switched");
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    auto leader = this->wait_and_get_leader_id();
    ASSERT_EQ(leader, expected_leader);

    g_helper->sync_for_test_start();
    LOGINFO("Trigger reconcile leader on follower, expected no change")
    if (g_helper->replica_num() == 2) { this->reconcile_leader(dbs_[0]); }
    g_helper->sync_for_verify_start();
    LOGINFO("Validate leader unchanged");
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    leader = this->wait_and_get_leader_id();
    ASSERT_EQ(leader, expected_leader);

    g_helper->sync_for_test_start();
    if (g_helper->replica_num() == 0) {
        LOGINFO("Request leadership on replica=0");
        this->reconcile_leader(dbs_[0]);
    }
    g_helper->sync_for_verify_start();
    std::this_thread::sleep_for(std::chrono::milliseconds{1000});
    leader = this->wait_and_get_leader_id();
    LOGINFO("Validate leader switched back to initial replica");
    if (g_helper->replica_num() == 0) { ASSERT_EQ(leader, g_helper->my_replica_id()); }
    g_helper->sync_for_cleanup_start();

    LOGINFO("Yield leader again");
    if (g_helper->replica_num() == 0) { this->yield_leadership(dbs_[0], false, expected_leader); }
    g_helper->sync_for_verify_start();
    LOGINFO("Validate leader switched");
    std::this_thread::sleep_for(std::chrono::milliseconds{500});
    leader = this->wait_and_get_leader_id();
    ASSERT_EQ(leader, expected_leader);
    g_helper->sync_for_test_start();

    if (g_helper->my_replica_id() == leader) {
        LOGINFO("Yield leadership on replica={}", g_helper->replica_num());
        this->reconcile_leader(dbs_[0]);
    }
    g_helper->sync_for_verify_start();
    std::this_thread::sleep_for(std::chrono::milliseconds{1000});
    leader = this->wait_and_get_leader_id();
    LOGINFO("Validate leader switched back to initial replica, leader={}", leader);
    if (g_helper->replica_num() == 0) { ASSERT_EQ(leader, g_helper->my_replica_id()); }
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, NuraftStateTransition) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();
    // Get the RaftReplDev instance
    auto repl_dev = std::dynamic_pointer_cast< RaftReplDev >(dbs_[0]->device());
    ASSERT_NE(repl_dev, nullptr);
    LOGINFO("Step 0: Got RaftReplDev instance for group_id={}", repl_dev->group_id_str());

    // Step 1: Manually set legacy "state" field (JSON object format) to simulate old version data
    LOGINFO("Step 1: Setting legacy JSON object format state");
    auto& js = *(repl_dev->m_raft_config_sb);
    // Clear any existing nuraft_state to ensure we test legacy format
    if (js.contains("nuraft_state")) { js.erase("nuraft_state"); }
    // Set legacy state
    js["state"] =
        nlohmann::json{{"term", 100}, {"voted_for", 5}, {"election_timer_allowed", true}, {"catching_up", false}};
    repl_dev->m_raft_config_sb.write();
    LOGINFO("Step 1: Written legacy state - term=100, voted_for=5, election_timer_allowed=true, catching_up=false");

    // Step 2: Read old state from legacy format
    g_helper->sync_for_verify_start();
    LOGINFO("Step 2: Reading state from legacy JSON object format");
    auto old_state = repl_dev->read_state();
    ASSERT_NE(old_state, nullptr);
    ASSERT_EQ(old_state->get_term(), 100);
    ASSERT_EQ(old_state->get_voted_for(), 5);
    ASSERT_EQ(old_state->is_election_timer_allowed(), true);
    ASSERT_EQ(old_state->is_catching_up(), false);
    // receiving_snapshot should be false (not in legacy format)
    ASSERT_EQ(old_state->is_receiving_snapshot(), false);
    LOGINFO("Step 2: Successfully read legacy state - term={}, voted_for={}, election_timer_allowed={}, "
            "catching_up={}, receiving_snapshot={}",
            old_state->get_term(), old_state->get_voted_for(), old_state->is_election_timer_allowed(),
            old_state->is_catching_up(), old_state->is_receiving_snapshot());

    // Step 3: Update state and save in new binary format
    g_helper->sync_for_test_start();
    LOGINFO("Step 3: Updating state values and saving in binary format");
    old_state->set_term(150);
    old_state->set_voted_for(10);
    old_state->allow_election_timer(false);
    old_state->set_catching_up(true);
    old_state->set_receiving_snapshot(true); // new field
    LOGINFO("Step 3: Saving new state - term=150, voted_for=10, election_timer_allowed=false, "
            "catching_up=true, receiving_snapshot=true");
    repl_dev->save_state(*old_state);

    // Step 4: Verify fields in JSON superblock
    LOGINFO("Step 4: Verifying JSON superblock fields");
    g_helper->sync_for_verify_start();
    js = *(repl_dev->m_raft_config_sb);
    ASSERT_TRUE(js.contains("nuraft_state"));
    ASSERT_TRUE(js["nuraft_state"].is_array());
    LOGINFO("Step 4: Confirmed 'nuraft_state' field exists and is array (size={} bytes)", js["nuraft_state"].size());

    // Verify legacy "state" field is empty (not removed, but set to null/empty for rollback compatibility)
    ASSERT_TRUE(js["state"].empty() || js["state"].is_null());
    LOGINFO("Step 4: Confirmed legacy 'state' field is empty/null for rollback compatibility");

    // Step 5: Read back and verify new state from binary format
    LOGINFO("Step 5: Reading back state from binary format (nuraft_state field)");
    auto new_state = repl_dev->read_state();
    ASSERT_NE(new_state, nullptr);
    ASSERT_EQ(new_state->get_term(), 150);
    ASSERT_EQ(new_state->get_voted_for(), 10);
    ASSERT_EQ(new_state->is_election_timer_allowed(), false);
    ASSERT_EQ(new_state->is_catching_up(), true);
    ASSERT_EQ(new_state->is_receiving_snapshot(), true);
    LOGINFO("Step 5: Successfully read new state - term={}, voted_for={}, election_timer_allowed={}, "
            "catching_up={}, receiving_snapshot={}",
            new_state->get_term(), new_state->get_voted_for(), new_state->is_election_timer_allowed(),
            new_state->is_catching_up(), new_state->is_receiving_snapshot());
    g_helper->sync_for_cleanup_start();
}

TEST_F(RaftReplDevTest, Schedule_Snapshot_Creation) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    uint64_t entries_per_attempt = 100;
    this->write_on_leader(entries_per_attempt, true /* wait_for_commit on all replicas */);

    g_helper->sync_for_verify_start();
    // we check snapshot creation on follower1
    if (g_helper->replica_num() == 1) {
        auto repl_dev = std::dynamic_pointer_cast< RaftReplDev >(dbs_[0]->device());
        auto group_id = repl_dev->group_id();
        auto current_truncation_upper_limit = repl_dev->m_truncation_upper_limit.load();
        LOGINFO("group={} current_truncation_upper_limit={}", dbs_.back()->device()->group_id(),
                current_truncation_upper_limit);
        ASSERT_EQ(current_truncation_upper_limit, 0);
        LOGINFO("Trigger scheduled snapshot creation on follower1");
        repl_dev->trigger_snapshot_creation(10, false /* wait_for_commit */);
        std::this_thread::sleep_for(std::chrono::seconds{1});
        current_truncation_upper_limit = repl_dev->m_truncation_upper_limit.load();
        LOGINFO("After scheduled snapshot creation, group={} current_truncation_upper_limit={}", group_id,
                current_truncation_upper_limit);
        ASSERT_EQ(current_truncation_upper_limit, 10);
        LOGINFO("Re-schedule snapshot creation on follower1 with lower compact lsn");
        repl_dev->trigger_snapshot_creation(5, false /* wait_for_commit */);
        std::this_thread::sleep_for(std::chrono::seconds{1});
        current_truncation_upper_limit = repl_dev->m_truncation_upper_limit.load();
        LOGINFO("After re-scheduled snapshot creation, group={} current_truncation_upper_limit={}", group_id,
                current_truncation_upper_limit);
        ASSERT_EQ(current_truncation_upper_limit, 10);
        LOGINFO("Re-schedule snapshot creation on follower1 with higher compact lsn");
        auto current_commit_idx = repl_dev->get_last_commit_lsn();
        repl_dev->trigger_snapshot_creation(10000, false /* wait_for_commit */);
        std::this_thread::sleep_for(std::chrono::seconds{1});
        current_truncation_upper_limit = repl_dev->m_truncation_upper_limit.load();
        LOGINFO(
            "After re-scheduled snapshot creation, group={} current_truncation_upper_limit={}, current_commit_idx={}",
            group_id, current_truncation_upper_limit, current_commit_idx);
        ASSERT_EQ(current_truncation_upper_limit, current_commit_idx);
    }
    this->validate_data();
    LOGINFO("Validate all data written so far by reading them");
    g_helper->sync_for_cleanup_start();
}

// A follower whose log is current asks for the leader's snapshot (request_snapshot()): it denies appends from then on.
// The leader commits more with the other follower and takes a snapshot, which covers the follower's log and is above
// its commit; the follower installs it and takes appends again. The leader refuses to ask.
TEST_F(RaftReplDevTest, Request_Snapshot) {
    LOGINFO("Homestore replica={} setup completed", g_helper->replica_num());
    g_helper->sync_for_test_start();

    this->write_on_leader(100, true /* wait_for_commit on all replicas */);
    uint64_t applied = 0;
    if (g_helper->replica_num() == 0) {
        auto repl_dev = std::dynamic_pointer_cast< RaftReplDev >(dbs_[0]->device());
        ASSERT_TRUE(repl_dev->is_leader());
        EXPECT_FALSE(repl_dev->request_snapshot()) << "the leader has nothing to ask for";
    }
    if (g_helper->replica_num() == 1) {
        auto repl_dev = std::dynamic_pointer_cast< RaftReplDev >(dbs_[0]->device());
        applied = dbs_[0]->snapshots_applied();
        EXPECT_FALSE(repl_dev->is_receiving_snapshot());
        ASSERT_TRUE(repl_dev->request_snapshot());
        EXPECT_TRUE(repl_dev->is_receiving_snapshot());
        EXPECT_TRUE(repl_dev->request_snapshot()) << "asked already";
    }

    g_helper->sync_for_verify_start(); // replica 1 asked: its log and commit stay where they are
    if (g_helper->replica_num() == 0) {
        // nuraft sends a snapshot that covers the member's log, and the member installs only one above its commit:
        // one taken after more entries committed, here with replica 2.
        auto repl_dev = std::dynamic_pointer_cast< RaftReplDev >(dbs_[0]->device());
        auto const frozen = repl_dev->get_last_commit_lsn();
        this->write_on_leader(10, true /* wait for its own commits */);
        ASSERT_GT(repl_dev->get_last_commit_lsn(), frozen);
        repl_dev->trigger_snapshot_creation(-1, false /* wait_for_commit */); // the snapshot replica 1 gets
        ASSERT_NE(dbs_[0]->last_snapshot(), nullptr);
    }
    if (g_helper->replica_num() == 1) {
        auto repl_dev = std::dynamic_pointer_cast< RaftReplDev >(dbs_[0]->device());
        test_common::wait_deadline const deadline{"the requested snapshot"};
        while (dbs_[0]->snapshots_applied() == applied || repl_dev->raft_server()->is_receiving_snapshot()) {
            deadline.check(fmt::format("applied={} receiving={}", dbs_[0]->snapshots_applied(),
                                       repl_dev->raft_server()->is_receiving_snapshot()));
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        EXPECT_FALSE(repl_dev->is_receiving_snapshot());
        LOGINFO("Replica 1 installed the snapshot it asked for");
    }
    // Appends flow to it again.
    this->write_on_leader(50, true /* wait_for_commit on all replicas */);
    LOGINFO("Validate all data written so far by reading them");
    this->validate_data();
    g_helper->sync_for_cleanup_start();
}

int main(int argc, char* argv[]) {
    int parsed_argc = argc;
    char** orig_argv = argv;

    // Save the args for replica use
    std::vector< std::string > args;
    for (int i = 0; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }

    ::testing::InitGoogleTest(&parsed_argc, argv);

    SISL_OPTIONS_LOAD(parsed_argc, argv, logging, config, test_raft_repl_dev, iomgr, test_common_setup,
                      test_repl_common_setup);

    //
    // Entire test suite assumes that once a replica takes over as leader, it stays until it is explicitly yielded.
    // Otherwise it is very hard to control or accurately test behavior. Hence we forcibly override the
    // leadership_expiry time.
    //
    HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) {
        s.consensus.leadership_expiry_ms = -1; // -1 means never expires;
        s.generic.repl_dev_cleanup_interval_sec = 1;

        // Disable implicit flush and timer.
        s.logstore.flush_threshold_size = 0;
        s.logstore.flush_timer_frequency_us = 0;

        // Snapshot and truncation tests needs num reserved to be 0 and distance 10.
        s.consensus.num_reserved_log_items = 0;
        s.resource_limits.resource_audit_timer_ms = 0;

        // only reset when user specified the value for test;
        if (SISL_OPTIONS.count("snapshot_distance")) {
            s.consensus.snapshot_freq_distance = SISL_OPTIONS["snapshot_distance"].as< uint32_t >();
        }
        if (SISL_OPTIONS.count("num_raft_logs_resv")) {
            s.resource_limits.raft_logstore_reserve_threshold = SISL_OPTIONS["num_raft_logs_resv"].as< uint32_t >();
        }
        if (SISL_OPTIONS.count("res_mgr_audit_timer_ms")) {
            s.resource_limits.resource_audit_timer_ms = SISL_OPTIONS["res_mgr_audit_timer_ms"].as< uint32_t >();
        }
    });
    HS_SETTINGS_FACTORY().save();

    g_helper = std::make_unique< test_common::HSReplTestHelper >("test_raft_repl_dev", args, orig_argv);
    // No spare replica's are created. Test cases in this file expects fixed number of replica's.
    g_helper->setup(SISL_OPTIONS["replicas"].as< uint32_t >());

    auto ret = RUN_ALL_TESTS();
    g_helper->teardown();
    g_helper.reset();

    std::string str;
    sisl::ObjCounterRegistry::foreach ([&str](const std::string& name, int64_t created, int64_t alive) {
        fmt::format_to(std::back_inserter(str), "{}: created={} alive={}\n", name, created, alive);
    });
    LOGINFO("Object Life Counter\n:{}", str);

    return ret;
}
