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
/*
 * Homestore Replication testing binaries shared common definitions, apis and data structures
 */

#pragma once
#include "raft_repl_test_base.hpp"

#include <mutex>
#include <condition_variable>
#include <array>
#include <map>
#include <set>
#include <boost/process.hpp>
#include <boost/asio.hpp>
#include <boost/interprocess/shared_memory_object.hpp>
#include <boost/interprocess/mapped_region.hpp>
#include <boost/interprocess/sync/interprocess_mutex.hpp>
#include <boost/interprocess/sync/interprocess_condition.hpp>
#include <boost/date_time/posix_time/posix_time_types.hpp>
#include <boost/uuid/string_generator.hpp>

#include <sisl/logging/logging.h>
#include <sisl/options/options.h>
#include <sisl/settings/settings.hpp>
#include <fmt/ranges.h> // fmt::join (fmt 11+ split ranges/join out of the core header)
#include <sisl/grpc/rpc_client.hpp>
#include "test_common/homestore_test_common.hpp"

#include <replication/service/raft_repl_service.h>

SISL_OPTION_GROUP(test_repl_common_setup,
                  (replicas, "", "replicas", "Total number of replicas",
                   ::cxxopts::value< uint32_t >()->default_value("3"), "number"),
                  (spare_replicas, "", "spare_replicas", "Additional number of spare replicas not part of repldev",
                   ::cxxopts::value< uint32_t >()->default_value("1"), "number"),
                  (base_port, "", "base_port", "Port number of first replica",
                   ::cxxopts::value< uint16_t >()->default_value("4000"), "number"),
                  (replica_num, "", "replica_num",
                   "Internal replica num (used to launch multi process) - don't override",
                   ::cxxopts::value< uint16_t >()->default_value("0"), "number"),
                  (replica_dev_list, "", "replica_dev_list", "Device list for all replicas",
                   ::cxxopts::value< std::vector< std::string > >(), "path [...]"),
                  (wait_timeout_sec, "", "wait_timeout_sec",
                   "Max seconds a replica waits on the others (barriers, leader, commits, group destroy); 0 = forever",
                   ::cxxopts::value< uint32_t >()->default_value("600"), "seconds"),
                  (auto_forwarding, "", "auto_forwarding", "the test application asks for auto forwarding",
                   ::cxxopts::value< bool >()->default_value("false"), "true or false"));

using namespace homestore;
namespace bip = boost::interprocess;

namespace test_common {

ENUM(ipc_packet_op_t, uint32_t, WAKE_UP = 0, CLEAN_EXIT = 1, UNCLEAN_EXIT = 2, PEER_GOING_DOWN = 3);
ENUM(repl_test_phase_t, uint32_t, REGISTER, MEMBER_START, TEST_RUN, VALIDATE, CLEANUP);

// Bounds the harness's waits on other replicas. If a peer crashes or a group never converges, the waiting replica fails
// with a description of what it was waiting for, instead of hanging until the CI job is killed. --wait_timeout_sec=0
// waits forever (e.g. for long manual runs).
class wait_deadline {
public:
    explicit wait_deadline(std::string what) :
            what_{std::move(what)},
            timeout_sec_{SISL_OPTIONS["wait_timeout_sec"].as< uint32_t >()},
            start_{std::chrono::steady_clock::now()} {}

    // Call on every iteration of the wait loop; state describes what this replica sees right now.
    void check(std::string const& state = {}) const {
        if ((timeout_sec_ == 0) || (std::chrono::steady_clock::now() - start_ < std::chrono::seconds{timeout_sec_})) {
            return;
        }
        RELEASE_ASSERT(false, "Timed out after {}s waiting for {}{}{}", timeout_sec_, what_, state.empty() ? "" : ": ",
                       state);
    }

private:
    std::string what_;
    uint32_t timeout_sec_;
    std::chrono::steady_clock::time_point start_;
};

class HSReplTestHelper : public HSTestHelper {
protected:
    struct IPCData {
        bip::interprocess_mutex mtx_;
        bip::interprocess_condition cv_;
        bip::interprocess_mutex exec_mtx_;

        repl_test_phase_t phase_{repl_test_phase_t::REGISTER};
        uint64_t generation_{0}; // number of completed barriers
        uint32_t registered_count_{0};
        uint32_t test_start_count_{0};
        uint32_t verify_start_count_{0};
        uint32_t cleanup_start_count_{0};
        uint64_t test_dataset_size_{0};
        std::array< uint64_t, 16 > replica_values_{};

        void sync_for_member_start(uint32_t num_members = 0) {
            sync_for(registered_count_, repl_test_phase_t::MEMBER_START, num_members);
        }
        void sync_for_test_start(uint32_t num_members = 0) {
            sync_for(test_start_count_, repl_test_phase_t::TEST_RUN, num_members);
        }
        void sync_for_verify_start(uint32_t num_members = 0) {
            sync_for(verify_start_count_, repl_test_phase_t::VALIDATE, num_members);
        }
        void sync_for_cleanup_start(uint32_t num_members = 0) {
            sync_for(cleanup_start_count_, repl_test_phase_t::CLEANUP, num_members);
        }

    private:
        void sync_for(uint32_t& count, repl_test_phase_t new_phase, uint32_t max_count = 0) {
            if (max_count == 0) { max_count = SISL_OPTIONS["replicas"].as< uint32_t >(); }
            std::unique_lock< bip::interprocess_mutex > lg(mtx_);
            // Wait for this barrier to complete, not for phase_: consecutive barriers can share a phase (e.g. several
            // register_listener() calls in a row), and a replica must not pass one because the previous barrier already
            // set that phase. Only the last arriver resets count, so a slow waker can't wipe out an early arrival at
            // the next barrier.
            auto const my_generation = generation_;
            if (++count == max_count) {
                count = 0;
                phase_ = new_phase;
                ++generation_;
                cv_.notify_all();
            } else {
                auto const reached = [this, my_generation]() { return (generation_ != my_generation); };
                auto const timeout_sec = SISL_OPTIONS["wait_timeout_sec"].as< uint32_t >();
                if (timeout_sec == 0) {
                    cv_.wait(lg, reached);
                } else if (!cv_.timed_wait(lg,
                                           boost::posix_time::microsec_clock::universal_time() +
                                               boost::posix_time::seconds(timeout_sec),
                                           reached)) {
                    auto const arrived = count;
                    // The mutex lives in shared memory and isn't robust: release it before failing, so the other
                    // replicas can still time out instead of blocking on it forever.
                    lg.unlock();
                    RELEASE_ASSERT(false,
                                   "Timed out after {}s at the barrier for phase={}: only {} of {} replicas arrived",
                                   timeout_sec, enum_name(new_phase), arrived, max_count);
                }
            }
        }
    };

public:
    class TestReplApplication : public repl_application {
    private:
        HSReplTestHelper& helper_;

    public:
        TestReplApplication(HSReplTestHelper& h) : helper_{h} {}
        virtual ~TestReplApplication() = default;

        homestore::repl_impl_type get_impl_type() const override { return homestore::repl_impl_type::server_side; }
        bool need_timeline_consistency() const { return false; }
        bool need_auto_forwarding() const override { return SISL_OPTIONS["auto_forwarding"].as< bool >(); }

        std::shared_ptr< homestore::repl_dev_listener >
        create_repl_dev_listener(homestore::group_id_t group_id) override {
            return helper_.get_listener(group_id);
        }
        void destroy_repl_dev_listener(homestore::group_id_t) override {}

        void on_repl_devs_init_completed() { LOGINFO("Repl dev init completed CB called"); }

        std::pair< std::string, uint16_t > lookup_peer(homestore::replica_id_t replica_id) const override {
            uint16_t port;
            if (auto it = helper_.members_.find(replica_id); it != helper_.members_.end()) {
                port = SISL_OPTIONS["base_port"].as< uint16_t >() + it->second;
            } else {
                RELEASE_ASSERT(false, "Gotten lookup_peer call for a non member");
            }

            return std::make_pair(std::string("localhost"), port);
        }

        homestore::replica_id_t get_my_repl_id() const override { return helper_.my_replica_id_; }
        uint32_t get_my_repl_svc_port() const override {
            return SISL_OPTIONS["base_port"].as< uint16_t >() + helper_.replica_num_;
        }
    };

public:
    friend class TestReplApplication;

    HSReplTestHelper(std::string const& name, std::vector< std::string > const& args, char** argv) :
            name_{name}, args_{args}, argv_{argv} {}

    void setup(uint32_t num_replicas) {
        num_replicas_ = num_replicas;
        replica_num_ = SISL_OPTIONS["replica_num"].as< uint16_t >();

        sisl::logging::SetLogger(name_ + std::string("_replica_") + std::to_string(replica_num_));
        sisl::logging::SetLogPattern("[%D %T%z] [%^%L%$] [%n] [%t] %v");

        boost::uuids::string_generator gen;
        for (uint32_t i{0}; i < num_replicas; ++i) {
            auto replica_id = gen(fmt::format("{:04}", i) + std::string("0123456789abcdef0123456789ab"));
            up_members_.insert(i);
            if (i == replica_num_) { my_replica_id_ = replica_id; }
            members_.insert(std::pair(replica_id, i));
        }

        // example:
        // --num_replicas 3 --replica_dev_list replica_0_dev_1, replica_0_dev_2, replica_0_dev_3, replica_1_dev_1,
        // replica_1_dev_2, replica_1_dev_3, replica_2_dev_1, replica_2_dev_2, replica_2_dev_3    // every replica 2
        // devs;
        // --num_replicas 3 --replica_dev_list replica_0_dev_1, replica_1_dev_1, replica_2_dev_1  // <<< every
        // replica has 1 dev;
        std::vector< std::string > dev_list_all;
        std::vector< std::vector< std::string > > rdev_list(num_replicas);
        if (SISL_OPTIONS.count("replica_dev_list")) {
            dev_list_all = SISL_OPTIONS["replica_dev_list"].as< std::vector< std::string > >();
            RELEASE_ASSERT(dev_list_all.size() % num_replicas == 0,
                           "Number of replica devices should be times of number replicas");
            LOGINFO("Device list from input={}", fmt::join(dev_list_all, ","));
            uint32_t num_devs_per_replica = dev_list_all.size() / num_replicas;
            for (uint32_t i{0}; i < num_replicas; ++i) {
                for (uint32_t j{0}; j < num_devs_per_replica; ++j) {
                    rdev_list[i].push_back(dev_list_all[i * num_devs_per_replica + j]);
                }
            }
            for (auto const& dev : rdev_list[replica_num_]) {
                dev_list_.emplace_back(dev, homestore::HSDevType::Data);
            }
        }

        if (replica_num_ == 0) {
            // Erase previous shmem and create a new shmem with IPCData structure
            bip::shared_memory_object::remove("raft_repl_test_shmem");

            // kill the previous processes using the port
            for (uint32_t i = 0; i < num_replicas; ++i)
                check_and_kill(SISL_OPTIONS["base_port"].as< uint16_t >() + i);

            shm_ = std::make_unique< bip::shared_memory_object >(bip::create_only, "raft_repl_test_shmem",
                                                                 bip::read_write);
            shm_->truncate(sizeof(IPCData));
            region_ = std::make_unique< bip::mapped_region >(*shm_, bip::read_write);
            ipc_data_ = new (region_->get_address()) IPCData;

            for (uint32_t i{1}; i < num_replicas; ++i) {
                LOGINFO("Spawning Homestore replica={} instance", i);

                std::string cmd_line;
                fmt::format_to(std::back_inserter(cmd_line), "{} --replica_num {}", args_[0], i);
                for (int j{1}; j < (int)args_.size(); ++j) {
                    fmt::format_to(std::back_inserter(cmd_line), " {}", args_[j]);
                }
                boost::process::child c(boost::process::cmd = cmd_line, proc_grp_);
                c.detach();
            }
        } else {
            shm_ =
                std::make_unique< bip::shared_memory_object >(bip::open_only, "raft_repl_test_shmem", bip::read_write);
            region_ = std::make_unique< bip::mapped_region >(*shm_, bip::read_write);
            ipc_data_ = static_cast< IPCData* >(region_->get_address());
        }

        LOGINFO("Starting Homestore replica={}", replica_num_);
        start_homestore(
            name_ + std::to_string(replica_num_),
            {{HS_SERVICE::META, {.size_pct = 5.0}},
             {HS_SERVICE::REPLICATION,
              {.size_pct = 70.0,
               // for now , we only support append blk allocator for replication service
               // TODO: let raft_repl_dev supports other blk allocator type after we support deserializing multiple
               // multiblkid from log entry, see
               // https://github.com/eBay/home_store/pull/756/files#diff-c9fac27171101b8113ad29c31e1f4f34bcd0eba5c284a3709e6369da935e1827R89
               .blkalloc_type = blk_allocator_type_t::append,
               .repl_app = std::make_unique< TestReplApplication >(*this)}},
             {HS_SERVICE::LOG, {.size_pct = 20.0}}},
            nullptr /*hs_before_svc_start_cb*/, dev_list_);
    }

    void teardown() {
        LOGINFO("Stopping Homestore replica={}", replica_num_);
        // sisl::GrpcAsyncClientWorker::shutdown_all();
        // don't remove device if it is real drive;
        shutdown_homestore(dev_list_.empty() /* cleanup */);
        sisl::GrpcAsyncClientWorker::shutdown_all();
    }

    void reset_setup() {
        teardown();
        setup(num_replicas_);
    }

    void restart(uint32_t shutdown_delay_secs = 5u) {
        m_token.params(HS_SERVICE::REPLICATION).repl_app = std::make_unique< TestReplApplication >(*this);
        restart_homestore(shutdown_delay_secs);
    }

    void restart_one_by_one() {
        exclusive_replica([this]() {
            LOGINFO("Restarting Homestore replica={}", replica_num_);
            m_token.params(HS_SERVICE::REPLICATION).repl_app = std::make_unique< TestReplApplication >(*this);
            restart_homestore(5u /* shutdown_delay_secs */);
        });
    }

    void shutdown() { shutdown_homestore(false /* cleanup */); }

    void start() {
        m_token.params(HS_SERVICE::REPLICATION).repl_app = std::make_unique< TestReplApplication >(*this);
        start_homestore();
    }

    void reinit_repl_app() {
        m_token.params(HS_SERVICE::REPLICATION).repl_app = std::make_unique< TestReplApplication >(*this);
    }

    uint16_t replica_num() const { return replica_num_; }
    homestore::replica_id_t my_replica_id() const { return my_replica_id_; }
    homestore::replica_id_t replica_id(uint16_t member_id) const {
        auto it = std::find_if(members_.begin(), members_.end(),
                               [member_id](auto const& p) { return p.second == member_id; });
        if (it != members_.end()) { return it->first; }
        return boost::uuids::nil_uuid();
    }

    uint16_t member_id(homestore::replica_id_t replica_id) const {
        auto it = members_.find(replica_id);
        if (it != members_.end()) { return it->second; }
        return members_.size();
    }

    Runner& runner() { return io_runner_; }

    void register_listener(std::shared_ptr< repl_dev_listener > listener) {
        if (replica_num_ != 0) { pending_listeners_.emplace_back(std::move(listener)); }

        // Every launched process registers its listener here, spare replicas included.
        ipc_data_->sync_for_member_start(num_replicas_);

        if (replica_num_ == 0) {
            std::set< homestore::replica_id_t > members;
            // By default we create repl dev with number of members equal to replicas argument.
            // We dont add spare replica's to the group by default.
            for (auto& m : members_) {
                if (m.second < SISL_OPTIONS["replicas"].as< uint32_t >()) { members.insert(m.first); }
            }

            group_id_t repl_group_id = hs_utils::gen_random_uuid();
            {
                std::unique_lock lg(groups_mtx_);
                repl_groups_.insert({repl_group_id, std::move(listener)});
            }

            auto v = sisl::async::sync_get(hs()->repl_service().create_repl_dev(repl_group_id, members));
            ASSERT_EQ(v.has_value(), true)
                << "Error in creating repl dev for group_id=" << boost::uuids::to_string(repl_group_id).c_str()
                << ", err=" << v.error().message();
            auto& raftService = dynamic_cast< RaftReplService& >(hs()->repl_service());
            auto follower_priority = raftService.compute_raft_follower_priority();
            auto repl_dev = v.value();
            ASSERT_EQ(my_replica_id_, repl_dev->get_leader_id());
            auto peer_info = repl_dev->get_replication_status();
            for (auto pinfo : peer_info) {
                LOGINFO("Replica={} has priority={}", boost::uuids::to_string(pinfo.id_), pinfo.priority_);
                if (pinfo.id_ == my_replica_id_) {
                    ASSERT_EQ(raft_leader_priority, pinfo.priority_);
                } else {
                    ASSERT_EQ(follower_priority, pinfo.priority_);
                }
            }
        }
    }

    std::shared_ptr< repl_dev_listener > get_listener(homestore::group_id_t group_id) {
        std::unique_lock lg(groups_mtx_);

        auto it = repl_groups_.find(group_id);
        if ((it != repl_groups_.end()) && (it->second != nullptr)) { return it->second; }

        RELEASE_ASSERT(!pending_listeners_.empty(),
                       "Looking for listener for group_id, but register_listener was not called");

        auto listener = std::move(pending_listeners_[0]);
        repl_groups_.insert(std::pair(group_id, listener));
        pending_listeners_.erase(pending_listeners_.begin());
        LOGINFO("Got listener for group_id={} replica={}", boost::uuids::to_string(group_id), replica_num_);
        return listener;
    }

    void unregister_listener(homestore::group_id_t group_id) {
        {
            std::unique_lock lg(groups_mtx_);
            repl_groups_.erase(group_id);
        }
    }

    void add_listener(std::shared_ptr< repl_dev_listener > listener) {
        std::unique_lock lg(groups_mtx_);
        pending_listeners_.emplace_back(listener);
    }

    size_t num_listeners() const {
        std::unique_lock lg(groups_mtx_);
        return repl_groups_.size();
    }

    void sync_for_test_start(uint32_t num_members = 0) { ipc_data_->sync_for_test_start(num_members); }
    void sync_for_verify_start(uint32_t num_members = 0) { ipc_data_->sync_for_verify_start(num_members); }
    void sync_for_cleanup_start(uint32_t num_members = 0) { ipc_data_->sync_for_cleanup_start(num_members); }
    void sync_dataset_size(uint64_t dataset_size) { ipc_data_->test_dataset_size_ = dataset_size; }
    uint64_t dataset_size() const { return ipc_data_->test_dataset_size_; }
    void publish_value(uint64_t value) {
        RELEASE_ASSERT_LT(replica_num_, ipc_data_->replica_values_.size(), "Too many replicas to publish values");
        ipc_data_->replica_values_[replica_num_] = value;
    }
    uint64_t published_value(uint16_t replica) const { return ipc_data_->replica_values_.at(replica); }

    void exclusive_replica(std::function< void() > const& f) {
        std::unique_lock< bip::interprocess_mutex > lg(ipc_data_->exec_mtx_);
        f();
    }

    void check_and_kill(int port) {
        std::string command = "lsof -t -i:" + std::to_string(port);
        if (system(command.c_str())) {
            std::cout << "Port " << port << " is not in use." << std::endl;
        } else {
            std::cout << "Port " << port << " is in use. Trying to kill the process..." << std::endl;
            command += " | xargs kill -9";
            int result = system(command.c_str());
            if (result == 0) {
                std::cout << "Killed the process using port " << port << std::endl;
            } else {
                std::cout << "Failed to kill the process." << std::endl;
            }
        }
    }

private:
    uint16_t replica_num_;
    std::string name_;
    std::vector< std::string > args_;
    char** argv_;
    uint32_t num_replicas_;

    std::vector< homestore::dev_info > dev_list_;

    boost::process::group proc_grp_;
    std::unique_ptr< bip::shared_memory_object > shm_;
    std::unique_ptr< bip::mapped_region > region_;

    std::mutex groups_mtx_;
    std::condition_variable group_created_cv_;
    std::map< homestore::group_id_t, std::shared_ptr< homestore::repl_dev_listener > > repl_groups_;
    std::vector< std::shared_ptr< homestore::repl_dev_listener > > pending_listeners_; // pending to join raft group
    std::map< homestore::replica_id_t, uint32_t > members_;
    std::set< uint32_t > up_members_;
    homestore::replica_id_t my_replica_id_;

    std::mutex wakeup_mtx_;
    uint32_t wokenup_replicas_{0};
    std::condition_variable wakeup_cv_;

    IPCData* ipc_data_;

    Runner io_runner_;
};
} // namespace test_common
