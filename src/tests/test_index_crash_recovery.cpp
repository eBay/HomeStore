/*********************************************************************************
 * Modifications Copyright 2017-2019 eBay Inc.
 *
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
#include <gtest/gtest.h>
#include <boost/uuid/random_generator.hpp>

#include <set>
#include <vector>
#include <sisl/utility/enum.hpp>
#include "common/homestore_config.hpp"
#include "common/resource_mgr.hpp"
#include "blkalloc/blk_allocator.h"
#include "device/chunk.h"
#include "device/virtual_dev.hpp"
#include "test_common/homestore_test_common.hpp"
#include "test_common/range_scheduler.hpp"
#include "btree_helpers/btree_test_helper.hpp"
#include "btree_helpers/btree_test_kvs.hpp"
#include "btree_helpers/btree_decls.h"

using namespace homestore;

SISL_LOGGING_INIT(HOMESTORE_LOG_MODS)
SISL_OPTIONS_ENABLE(logging, test_index_crash_recovery, iomgr, test_common_setup)
SISL_LOGGING_DECL(test_index_crash_recovery)

// TODO Add tests to do write,remove after recovery.
// TODO Test with var len key with io mgr page size is 512.

SISL_OPTION_GROUP(
    test_index_crash_recovery,
    (num_iters, "", "num_iters", "number of iterations for rand ops",
     ::cxxopts::value< uint32_t >()->default_value("500"), "number"),
    (num_entries, "", "num_entries", "number of entries to test with",
     ::cxxopts::value< uint32_t >()->default_value("5000"), "number"),
    (run_time, "", "run_time", "run time for io", ::cxxopts::value< uint32_t >()->default_value("360000"), "seconds"),
    (num_rounds, "", "num_rounds", "number of rounds to test with",
     ::cxxopts::value< uint32_t >()->default_value("100"), "number"),
    (num_entries_per_rounds, "", "num_entries_per_rounds", "number of entries per rounds",
     ::cxxopts::value< uint32_t >()->default_value("40"), "number"),
    (max_keys_in_node, "", "max_keys_in_node", "max_keys_in_node", ::cxxopts::value< uint32_t >()->default_value("20"),
     ""),
    (min_keys_in_node, "", "min_keys_in_node", "min_keys_in_node", ::cxxopts::value< uint32_t >()->default_value("6"),
     ""),
    (max_merge_level, "", "max_merge_level", "max merge level", ::cxxopts::value< uint8_t >()->default_value("1"), ""),
    (disable_merge, "", "disable_merge", "disable_merge", ::cxxopts::value< bool >()->default_value("0"), ""),
    (operation_list, "", "operation_list", "operation list instead of default created following by percentage",
     ::cxxopts::value< std::vector< std::string > >(), "operations [...]"),
    (preload_size, "", "preload_size", "number of entries to preload tree with",
     ::cxxopts::value< uint32_t >()->default_value("1000"), "number"),
    (init_device, "", "init_device", "init device", ::cxxopts::value< bool >()->default_value("1"), ""),
    (load_from_file, "", "load_from_file", "load from file", ::cxxopts::value< bool >()->default_value("0"), ""),
    (save_to_file, "", "save_to_file", "save to file", ::cxxopts::value< bool >()->default_value("0"), ""),
    (cleanup_after_shutdown, "", "cleanup_after_shutdown", "cleanup after shutdown",
     ::cxxopts::value< bool >()->default_value("1"), ""),
    (print_keys_verbose_logging, "", "print_keys_verbose_logging", "print_keys_verbose_logging",
     ::cxxopts::value< bool >()->default_value("0"), ""),
    (seed, "", "seed", "random engine seed, use random if not defined",
     ::cxxopts::value< uint64_t >()->default_value("0"), "number"))

void log_obj_life_counter() {
    std::string str;
    sisl::ObjCounterRegistry::foreach ([&str](const std::string& name, int64_t created, int64_t alive) {
        fmt::format_to(std::back_inserter(str), "{}: created={} alive={}\n", name, created, alive);
    });
    LOGINFO("Object Life Counter\n:{}", str);
}

#define print_keys_logging(msg)                                                                                        \
    if (SISL_OPTIONS.count("print_keys_verbose_logging")) { this->print_keys(msg); }

enum class OperationType {
    Put,
    Remove,
};

using Operation = std::pair< uint64_t, OperationType >;
using OperationList = std::vector< Operation >;

class SequenceGenerator {
public:
    SequenceGenerator(int putFreq, int removeFreq, uint64_t start_range, uint64_t end_range) :
            putFreq_(putFreq), removeFreq_(removeFreq), start_range_(start_range), end_range_(end_range) {
        keyDist_ = std::uniform_int_distribution<>(start_range_, end_range_);
        updateOperationTypeDistribution();
    }

    void setPutFrequency(int putFreq) {
        putFreq_ = putFreq;
        updateOperationTypeDistribution();
    }

    void setRemoveFrequency(int removeFreq) {
        removeFreq_ = removeFreq;
        updateOperationTypeDistribution();
    }

    void setRange(uint64_t start_range, uint64_t end_range) {
        start_range_ = start_range;
        end_range_ = end_range;
        keyDist_ = std::uniform_int_distribution<>(start_range_, end_range_);
    }

    void fillRange(uint64_t start, uint64_t end) {
        for (uint64_t i = start; i <= end; ++i) {
            keyStates[i] = true;
        }
    }

    OperationList generateOperations(size_t numOperations, bool reset = false) {
        std::vector< Operation > operations;
        if (reset) { this->reset(); }
        if (putFreq_ == 100 && end_range_ - start_range_ + 1 - in_use_key_cnt_.load() < numOperations) {
            LOGDEBUG("All keys are in use, skipping operation generation. end_range_ {} start_range_ {} "
                     "in_use_key_cnt_ {}, numOperations {}",
                     end_range_, start_range_, in_use_key_cnt_.load(), numOperations);
            return operations;
        }
        if (removeFreq_ == 100 && in_use_key_cnt_.load() < numOperations) {
            LOGDEBUG("Not enough keys are in use, skipping operation generation. in_use_key_cnt_ {} numOperations {}",
                     in_use_key_cnt_.load(), numOperations);
            return operations;
        }

        while (operations.size() < numOperations) {
            uint32_t key = keyDist_(g_re);
            auto [it, inserted] = keyStates.try_emplace(key, false);
            auto& inUse = it->second;

            OperationType operation = static_cast< OperationType >(opTypeDist_(g_re));

            if (operation == OperationType::Put && !inUse) {
                operations.emplace_back(key, OperationType::Put);
                inUse = true;
                in_use_key_cnt_.fetch_add(1);
            } else if (operation == OperationType::Remove && inUse) {
                operations.emplace_back(key, OperationType::Remove);
                inUse = false;
                in_use_key_cnt_.fetch_sub(1);
            }
        }

        return operations;
    }

    __attribute__((noinline)) std::string showKeyState(uint64_t key) const {
        auto it = keyStates.find(key);
        if (it != keyStates.end()) { return it->second ? "Put" : "Remove"; }
        return "Not in keyStates";
    }

    __attribute__((noinline)) static OperationList inspect(const OperationList& operations, uint64_t key) {
        OperationList occurrences;
        for (size_t i = 0; i < operations.size(); ++i) {
            const auto& [opKey, opType] = operations[i];
            if (opKey == key) { occurrences.emplace_back(i, opType); }
        }
        return occurrences;
    }

    __attribute__((noinline)) static std::string printOperations(const OperationList& operations) {
        std::ostringstream oss;
        auto count = 1;
        for (const auto& [key, opType] : operations) {
            std::string opTypeStr = (opType == OperationType::Put) ? "Put" : "Remove";
            oss << count++ << "- {" << key << ", " << opTypeStr << "}\n";
        }
        return oss.str();
    }

    __attribute__((noinline)) static std::string printKeysOccurrences(const OperationList& operations) {
        std::set< uint64_t > keys = collectUniqueKeys(operations);
        std::ostringstream oss;
        for (auto key : keys) {
            auto keyOccurrences = inspect(operations, key);
            oss << "Occurrences of key " << key << ":\n";
            for (const auto& [index, operation] : keyOccurrences) {
                std::string opTypeStr = (operation == OperationType::Put) ? "Put" : "Remove";
                oss << "Index: " << index << ", Operation: " << opTypeStr << "\n";
            }
        }
        return oss.str();
    }

    __attribute__((noinline)) static std::string printKeyOccurrences(const OperationList& operations, uint64_t key) {
        std::ostringstream oss;
        auto keyOccurrences = inspect(operations, key);
        oss << "Occurrences of key " << key << ":\n";
        for (const auto& [index, operation] : keyOccurrences) {
            std::string opTypeStr = (operation == OperationType::Put) ? "Put" : "Remove";
            oss << "Index: " << index << ", Operation: " << opTypeStr << "\n";
        }
        return oss.str();
    }

    static std::set< uint64_t > collectUniqueKeys(const OperationList& operations) {
        std::set< uint64_t > keys;
        for (const auto& [key, _] : operations) {
            keys.insert(key);
        }
        return keys;
    }
    static void save_to_file(std::string filename, const OperationList& operations) {
        std::ofstream file(filename);
        if (file.is_open()) {
            for (const auto& [key, opType] : operations) {
                file << key << " " << static_cast< int >(opType) << "\n";
            }
            file.close();
        }
    }

    static OperationList load_from_file(std::string filename) {
        std::ifstream file(filename);
        OperationList operations;
        if (file.is_open()) {
            std::string line;
            while (std::getline(file, line)) {
                std::istringstream iss(line);
                uint64_t key;
                int opType;
                iss >> key >> opType;
                operations.emplace_back(key, static_cast< OperationType >(opType));
            }
            file.close();
        }
        return operations;
    }

    void reset() { keyStates.clear(); }

private:
    int putFreq_;
    int removeFreq_;
    uint64_t start_range_;
    uint64_t end_range_;
    std::uniform_int_distribution<> keyDist_;
    std::discrete_distribution<> opTypeDist_;
    std::map< uint64_t, bool > keyStates;
    std::atomic< uint64_t > in_use_key_cnt_{0};

    void updateOperationTypeDistribution() {
        opTypeDist_ =
            std::discrete_distribution<>({static_cast< double >(putFreq_), static_cast< double >(removeFreq_)});
    }
};

#ifdef _PRERELEASE

struct long_running_crash_options {
    uint32_t put_freq;
    std::vector< std::string > put_flips{};
    std::vector< std::string > remove_flips{};
    uint32_t num_entries{SISL_OPTIONS["num_entries"].as< uint32_t >()};
    uint32_t preload_size{SISL_OPTIONS["preload_size"].as< uint32_t >()};
    uint32_t rounds{SISL_OPTIONS["num_rounds"].as< uint32_t >()};
    uint32_t num_entries_per_rounds{SISL_OPTIONS["num_entries_per_rounds"].as< uint32_t >()};
    bool load_mode{SISL_OPTIONS.count("load_from_file") > 0};
    bool save_mode{SISL_OPTIONS.count("save_to_file") > 0};
};

template < typename TestType >
struct IndexCrashTest : public test_common::HSTestHelper, BtreeTestHelper< TestType >, public ::testing::Test {
    using T = TestType;
    using K = typename TestType::KeyType;
    using V = typename TestType::ValueType;
    class TestIndexServiceCallbacks : public IndexServiceCallbacks {
    public:
        TestIndexServiceCallbacks(IndexCrashTest* test) : m_test(test) {}

        std::shared_ptr< IndexTableBase > on_index_table_found(superblk< index_table_sb >&& sb) override {
            LOGINFO("Index table recovered, root bnode_id {} uuid {} ordinal {} version {}",
                    static_cast< uint64_t >(sb->root_node), boost::uuids::to_string(sb->uuid), sb->ordinal,
                    sb->root_link_version);

            m_test->m_cfg = BtreeConfig(hs()->index_service().node_size());
            m_test->m_cfg.m_leaf_node_type = T::leaf_node_type;
            m_test->m_cfg.m_int_node_type = T::interior_node_type;
            m_test->m_cfg.m_max_keys_in_node = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();
            m_test->m_cfg.m_min_keys_in_node = SISL_OPTIONS["min_keys_in_node"].as< uint32_t >();
            m_test->m_bt = std::make_shared< typename T::BtreeType >(std::move(sb), m_test->m_cfg);
            return m_test->m_bt;
        }

    private:
        IndexCrashTest* m_test;
    };

    IndexCrashTest() : testing::Test() { this->m_is_multi_threaded = true; }

    void SetUp() override {
        // Set the cp_timer_us to very high value to avoid any automatic checkpointing.
        HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) {
            s.generic.cache_max_throttle_cnt = 10000;
            s.generic.cp_timer_us = 0x8000000000000000;
            s.resource_limits.dirty_buf_percent = 100;
            HS_SETTINGS_FACTORY().save();
        });

        this->start_homestore(
            "test_index_crash_recovery",
            {{HS_SERVICE::META, {.size_pct = 10.0}},
             {HS_SERVICE::INDEX, {.size_pct = 70.0, .index_svc_cbs = new TestIndexServiceCallbacks(this)}}},
            nullptr, {}, SISL_OPTIONS["init_device"].as< bool >());

        this->m_cfg = BtreeConfig(hs()->index_service().node_size());
        this->m_cfg.m_max_keys_in_node = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();
        this->m_cfg.m_min_keys_in_node = SISL_OPTIONS["min_keys_in_node"].as< uint32_t >();
        LOGINFO("Node size {}, max_keys_in_node {}, min_keys_in_node {}", this->m_cfg.node_size(),
                this->m_cfg.m_max_keys_in_node, this->m_cfg.m_min_keys_in_node);
        auto uuid = boost::uuids::random_generator()();
        auto parent_uuid = boost::uuids::random_generator()();

        homestore::hs()->resource_mgr().reset_dirty_buf_qd();

        // Create index table and attach to index service.
        BtreeTestHelper< TestType >::SetUp();
        if (this->m_bt == nullptr || SISL_OPTIONS["init_device"].as< bool >()) {
            this->m_bt = std::make_shared< typename T::BtreeType >(uuid, parent_uuid, 0, this->m_cfg);
            auto num_keys = this->m_bt->count_keys(this->m_bt->root_node_id());
            //            LOGINFO("Creating new index table with uuid {} - init_device:{:s} bt: {} root id {}, num of
            //            keys {}",  boost::uuids::to_string(uuid), SISL_OPTIONS["init_device"].as< bool >(),
            //            this->m_bt, this->m_bt->root_node_id(), num_keys);
            LOGINFO("Creating new index table with uuid {} - root id {}, num of keys {}", boost::uuids::to_string(uuid),
                    this->m_bt->root_node_id(), num_keys);

        } else {
            populate_shadow_map();
        }

        hs()->index_service().add_index_table(this->m_bt);
        LOGINFO("Added index table to index service with uuid {} - total tables in the system is currently {}",
                boost::uuids::to_string(uuid), hs()->index_service().num_tables());
    }

    void populate_shadow_map() {
        LOGINFO("Populating shadow map");
        this->m_shadow_map.load(m_shadow_filename);
        auto num_keys = this->m_bt->count_keys(this->m_bt->root_node_id());
        LOGINFO("Shadow map size {} - btree keys {} - root id {}", this->m_shadow_map.size(), num_keys,
                this->m_bt->root_node_id());
        ASSERT_EQ(this->m_shadow_map.size(), num_keys) << "shadow map size and tree size mismatch";
        this->get_all();
    }

    void reset_btree() {
        LOGINFO("Destroying index btree with uuid {} root id {}", boost::uuids::to_string(this->m_bt->uuid()),
                this->m_bt->root_node_id());
        hs()->index_service().remove_index_table(this->m_bt);
        sisl::async::sync_get(this->m_bt->destroy());
        this->trigger_cp(true);
        ASSERT_EQ(hs()->index_service().num_tables(), 0) << "After destroying the index table, some table still exists";

        auto uuid = boost::uuids::random_generator()();
        auto parent_uuid = boost::uuids::random_generator()();
        this->m_bt = std::make_shared< typename T::BtreeType >(uuid, parent_uuid, 0, this->m_cfg);
        hs()->index_service().add_index_table(this->m_bt);
        auto num_keys = this->m_bt->count_keys(this->m_bt->root_node_id());
        this->m_shadow_map.range_erase(0, SISL_OPTIONS["num_entries"].as< uint32_t >() - 1);
        this->m_shadow_map.save(m_shadow_filename);
        LOGINFO("Reset btree with uuid {} - erase shadow map {}", boost::uuids::to_string(uuid), m_shadow_filename);
    }

    void destroy_btree() {
        hs()->index_service().remove_index_table(this->m_bt);
        sisl::async::sync_get(this->m_bt->destroy());
        this->trigger_cp(true);
        this->m_shadow_map.range_erase(0, SISL_OPTIONS["num_entries"].as< uint32_t >() - 1);
        this->m_shadow_map.save(m_shadow_filename);
        LOGINFO("destroy btree - erase shadow map {}", m_shadow_filename);
    }

    // Install a brand-new empty btree (without destroying the old one first).
    // Used after recovery to replace a stale/destroyed m_bt so TearDown() is safe.
    void install_fresh_btree(uint32_t erase_up_to_key = 0) {
        auto uuid = boost::uuids::random_generator()();
        auto parent_uuid = boost::uuids::random_generator()();
        this->m_bt = std::make_shared< typename T::BtreeType >(uuid, parent_uuid, 0, this->m_cfg);
        hs()->index_service().add_index_table(this->m_bt);
        if (erase_up_to_key > 0) { this->m_shadow_map.range_erase(0, erase_up_to_key - 1); }
        this->m_shadow_map.save(m_shadow_filename);
        LOGINFO("Installed fresh btree with uuid {}", boost::uuids::to_string(uuid));
    }

    void restart_homestore(uint32_t shutdown_delay_sec = 3) override {
        this->params(HS_SERVICE::INDEX).index_svc_cbs = new TestIndexServiceCallbacks(this);
        LOGINFO("\n\n\n\n\n\n shutdown homestore for index service Test\n\n\n\n\n");
        test_common::HSTestHelper::restart_homestore(shutdown_delay_sec);
    }

    void reapply_after_crash() {
        ShadowMap< K, V > snapshot_map{this->m_shadow_map.max_keys()};
        snapshot_map.load(m_shadow_filename);
        // LOGINFO("\tSnapshot before crash\n{}", snapshot_map.to_string());
        auto diff = this->m_shadow_map.diff(snapshot_map);

        // visualize tree after crash
        // std::string recovered_tree_filename = "tree_after_crash_" + to_string(rand() % 100) + ".dot";
        // this->visualize_keys(recovered_tree_filename);
        // LOGINFO(" tree after recovered stored in {}", recovered_tree_filename);

        std::string dif_str = "Keys[";
        for (const auto& [k, _] : diff) {
            dif_str += fmt::format("{} ", k.key());
        }
        dif_str += "]";
        LOGINFO("Diff between shadow map and snapshot map\n{}\n", dif_str);

        for (const auto& [k, addition] : diff) {
            // this->print_keys(fmt::format("reapply: before inserting key {}", k.key()));
            //  this->visualize_keys(recovered_tree_filename);
            if (addition) {
                LOGDEBUG("Reapply: Inserting key {}", k.key());
                this->force_upsert(k.key());
            } else {
                LOGDEBUG("Reapply: Removing key {}", k.key());
                this->remove_one(k.key(), false);
            }
        }
        trigger_cp(true);
        this->m_shadow_map.save(m_shadow_filename);
    }

    void reapply_after_crash(OperationList& operations) {
        for (const auto& [key, opType] : operations) {
            switch (opType) {
            case OperationType::Put:
                LOGDEBUG("Reapply: Inserting key {}", key);
                this->force_upsert(key);
                break;
            case OperationType::Remove:
                LOGDEBUG("Reapply: Removing key {}", key);
                this->remove_one(key, false);
                break;
            }
        }
        trigger_cp(true);
    }

    void TearDown() override {
        bool cleanup = SISL_OPTIONS["cleanup_after_shutdown"].as< bool >();
        LOGINFO("cleanup the dump map and index data? {}", cleanup);
        if (!cleanup) {
            this->m_shadow_map.save(m_shadow_filename);
        } else {
            if (std::filesystem::remove(m_shadow_filename)) {
                LOGINFO("File {} removed successfully", m_shadow_filename);
            } else {
                LOGINFO("Error: failed to remove {}", m_shadow_filename);
            }
        }
        LOGINFO("Teardown with Root bnode_id {} tree size: {}", this->m_bt->root_node_id(), this->tree_key_count());
        BtreeTestHelper< TestType >::TearDown();
        this->shutdown_homestore(false);
    }

    void crash_and_recover(uint32_t s_key, uint32_t e_key) {
        // this->print_keys("Btree prior to CP and susbsequent simulated crash: ");
        trigger_cp(false);
        this->wait_for_crash_recovery(true);
        // this->visualize_keys("tree_after_crash_" + std::to_string(s_key) + "_" + std::to_string(e_key) + ".dot");

        // this->print_keys("Post crash and recovery, btree structure: ");
        this->reapply_after_crash();

        // this->print_keys("Post reapply, btree structure: ");

        this->get_all();
        LOGINFO("Expect to have [{},{}) in tree and it is actually{} ", s_key, e_key, tree_key_count());
        ASSERT_EQ(this->m_shadow_map.size(), this->tree_key_count()) << "shadow map size and tree size mismatch";
    }

    void sanity_check(OperationList& operations) const {
        std::set< uint64_t > new_keys;
        std::transform(operations.begin(), operations.end(), std::inserter(new_keys, new_keys.end()),
                       [](const Operation& operation) { return operation.first; });
        uint32_t count = 0;
        this->m_shadow_map.foreach ([this, new_keys, &count](K key, V value) {
            // discard the new keys to check
            if (new_keys.find(key.key()) != new_keys.end()) { return; }
            count++;
            auto copy_key = std::make_unique< K >();
            *copy_key = key;
            auto out_v = std::make_unique< V >();
            auto req = BtreeSingleGetRequest{copy_key.get(), out_v.get()};
            req.enable_route_tracing();
            const auto ret = this->m_bt->get(req);
            if (ret != btree_status_t::success) {
                this->print_keys(fmt::format("Sanity check: key {}", key.key()));
                this->dump_to_file("sanity_fail.txt");
            }
            ASSERT_EQ(ret, btree_status_t::success) << "Missing key " << key << " in btree but present in shadow map";
        });
        LOGINFO("Sanity check passed for {} keys!", count);
    }

    void crash_and_recover_common(OperationList& operations, std::string filename = "") {
        print_keys_logging("Btree prior to CP and susbsequent simulated crash: ");
        LOGINFO("Before Crash: {} keys in shadow map and it is actually {} keys in tree - operations size {}",
                this->m_shadow_map.size(), tree_key_count(), operations.size());

        if (!filename.empty()) {
            std::string b_filename = filename + "_before_crash.dot";
            LOGINFO("Visualize the tree before crash file {}", b_filename);
            this->visualize_keys(b_filename);
        }

        print_keys_logging("Before crash");
        trigger_cp(false);
        LOGINFO("waiting for crash to recover");
        this->wait_for_crash_recovery(true);

        if (!filename.empty()) {
            std::string rec_filename = filename + "_after_recovery.dot";
            LOGINFO("Visualize the tree file after recovery : {}", rec_filename);
            this->visualize_keys(rec_filename);
        }
        print_keys_logging("Post crash and recovery, btree structure: ");
        sanity_check(operations);
        //        Added to the index service right after recovery. Not needed here
        //        test_common::HSTestHelper::trigger_cp(true);
        LOGINFO("Before Reapply: {} keys in shadow map and actually {} in trees operation size {}",
                this->m_shadow_map.size(), tree_key_count(), operations.size());
        this->reapply_after_crash(operations);
        if (!filename.empty()) {
            std::string re_filename = filename + "_after_reapply.dot";
            LOGINFO("Visualize the tree after reapply {}", re_filename);
            this->visualize_keys(re_filename);
        }
        print_keys_logging("Post reapply, btree structure: ");

        this->get_all();
        LOGINFO("After reapply: {} keys in shadow map and actually {} in tress", this->m_shadow_map.size(),
                tree_key_count());
        ASSERT_EQ(this->m_shadow_map.size(), this->m_bt->count_keys(this->m_bt->root_node_id()))
            << "shadow map size and tree size mismatch";
    }

    void crash_and_recover(std::string& flip, OperationList& operations, std::string filename = "") {
        this->remove_flip(flip);
        this->crash_and_recover_common(operations, filename);
    }

    void crash_and_recover(std::vector< std::string >& flips, OperationList& operations, std::string filename = "") {
        for (auto const& flip : flips) {
            this->remove_flip(flip);
        }
        this->crash_and_recover_common(operations, filename);
    }

    uint32_t tree_key_count() { return this->m_bt->count_keys(this->m_bt->root_node_id()); }

    void long_running_crash(long_running_crash_options const& crash_test_options) {
        // set putFreq 100 for the initial load
        SequenceGenerator generator(100 /*putFreq*/, 0 /* removeFreq*/, 0 /*start_range*/,
                                    crash_test_options.num_entries - 1 /*end_range*/);

        std::vector< std::string > flips;
        OperationList operations;
        auto m_start_time = Clock::now();
        auto time_to_stop = [this, m_start_time]() { return (get_elapsed_time_sec(m_start_time) > this->m_run_time); };
        double elapsed_time, progress_percent, last_progress_time = 0;
        bool renew_btree_after_crash = false;
        auto cur_put_flip_idx = 0;
        auto cur_remove_flip_idx = 0;
        std::uniform_int_distribution<> dis(1, 100);
        int flip_percentage = 90; // Set the desired percentage here
        bool normal_execution = true;
        bool clean_shutdown = true;
        // if it is safe then delete all previous save files
        if (crash_test_options.save_mode) {
            std::filesystem::remove_all("/tmp/operations_*.txt");
            std::filesystem::remove_all("/tmp/flips_history.txt");
        }
        // init tree
        LOGINFO("Step 0: Fill up the tree with {} entries", crash_test_options.preload_size);
        if (crash_test_options.load_mode) {
            operations = SequenceGenerator::load_from_file(fmt::format("/tmp/operations_0.txt"));
        } else {
            operations = generator.generateOperations(crash_test_options.preload_size, true /* reset */);
            if (crash_test_options.save_mode) {
                SequenceGenerator::save_to_file(fmt::format("/tmp/operations_0.txt"), operations);
            }
        }

        LOGDEBUG("Lets before crash print operations\n{}", SequenceGenerator::printOperations(operations));
        uint32_t num_keys{0};

        for (auto [k, _] : operations) {
            this->put(k, btree_put_type::INSERT, true /* expect_success */);
            num_keys++;
        }

        generator.setPutFrequency(crash_test_options.put_freq);
        generator.setRemoveFrequency(100 - crash_test_options.put_freq);

        // Trigger the cp to make sure middle part is successful
        LOGINFO("Step 0-1: Flush all the entries so far");
        test_common::HSTestHelper::trigger_cp(true);
        this->get_all();
        this->m_shadow_map.save(this->m_shadow_filename);
        print_keys_logging("reapply: after preload");
        this->visualize_keys("tree_after_preload.dot");

        for (uint32_t round = 1; round <= crash_test_options.rounds && !time_to_stop(); round++) {
            LOGINFO("\n\n\n\n\n\nRound {} of {}\n\n\n\n\n\n", round, crash_test_options.rounds);
            bool print_time = false;
            elapsed_time = get_elapsed_time_sec(m_start_time);
            print_keys_logging(fmt::format("Round {}: before crash", round));

            if (crash_test_options.load_mode) {
                operations = SequenceGenerator::load_from_file(fmt::format("/tmp/operations_{}.txt", round));
            } else {
                operations = generator.generateOperations(crash_test_options.num_entries_per_rounds,
                                                          renew_btree_after_crash /* reset */);
                if (crash_test_options.save_mode) {
                    SequenceGenerator::save_to_file(fmt::format("/tmp/operations_{}.txt", round), operations);
                }
            }
            if (operations.empty()) {
                LOGDEBUG("No operations generated, skipping round {}", round);
                continue;
            }

            flips.clear();
            if (crash_test_options.load_mode) {
                std::ifstream file("/tmp/flips_history.txt");
                std::string line;
                bool found = false;
                for (uint32_t i = 0; i < round && std::getline(file, line); i++) {
                    if (i == round - 1) {
                        found = true;
                        break;
                    }
                }
                if (found && !line.empty()) {
                    if (line == "normal") {
                        normal_execution = true;
                    } else {
                        normal_execution = false;
                        std::istringstream iss(line);
                        std::string flip;
                        while (iss >> flip) {
                            flips.emplace_back(flip);
                        }
                        auto log_str = fmt::format("Step 1-{}: Set flag", round);
                        for (auto const& f : flips) {
                            log_str += fmt::format(" {}", f);
                            this->set_basic_flip(f, 1, 100);
                        }
                        LOGINFO("{}", log_str);
                    }
                }
                file.close();
            } else {
                if (dis(g_re) <= flip_percentage) {
                    if (!crash_test_options.put_flips.empty()) {
                        flips.emplace_back(
                            crash_test_options.put_flips[cur_put_flip_idx++ % crash_test_options.put_flips.size()]);
                    }
                    if (!crash_test_options.remove_flips.empty()) {
                        flips.emplace_back(crash_test_options.remove_flips[cur_remove_flip_idx++ %
                                                                           crash_test_options.remove_flips.size()]);
                    }
                    auto log_str = fmt::format("Step 1-{}: Set flag", round);
                    for (auto const& f : flips) {
                        log_str += fmt::format(" {}", f);
                        this->set_basic_flip(f, 1, 100);
                    }
                    LOGINFO("{}", log_str);
                    normal_execution = false;
                } else {
                    normal_execution = true;
                    LOGINFO("Step 1-{}: No flip set", round);
                }
                if (crash_test_options.save_mode) {
                    // save the filp name to a file for later use
                    std::ofstream file("/tmp/flips_history.txt", std::ios::app);
                    if (file.is_open()) {
                        std::string out_line{"normal"};
                        if (!normal_execution) {
                            out_line = flips[0];
                            for (size_t i = 1; i < flips.size(); i++) {
                                out_line += " " + flips[i];
                            }
                        }
                        file << out_line << "\n";
                    }
                    file.close();
                }
            }

            LOGDEBUG("Lets before crash print operations\n{}", SequenceGenerator::printOperations(operations));

            for (auto [k, op] : operations) {
                if (op == OperationType::Remove) {
                    if (num_keys < 1) {
                        // remove flips and continue
                        for (auto const& flip : flips) {
                            this->remove_flip(flip);
                        }
                        continue;
                    }
                    LOGDEBUG("Removing key {}", k);
                    this->remove_one(k, true /* expect_success */);
                    num_keys--;
                } else {
                    if (num_keys >= crash_test_options.num_entries) {
                        // remove flips and continue
                        for (auto const& flip : flips) {
                            this->remove_flip(flip);
                        }
                        continue;
                    }
                    LOGDEBUG("Inserting key {}", k);
                    this->put(k, btree_put_type::INSERT, true /* expect_success */);
                    num_keys++;
                }
                if (!time_to_stop()) {
                    static bool print_alert = false;
                    if (print_alert) {
                        LOGINFO("It is time to stop but let's finish this round and then stop!");
                        print_alert = false;
                    }
                }
            }
            if (normal_execution) {
                if (clean_shutdown) {
                    this->m_shadow_map.save(this->m_shadow_filename);
                    this->restart_homestore();
                } else {
                    test_common::HSTestHelper::trigger_cp(true);
                    this->get_all();
                }
            } else {
                // remove the flips so that they do not get triggered erroneously
                this->crash_and_recover(flips, operations, fmt::format("long_tree_{}", round));
            }
            if (elapsed_time - last_progress_time > 30) {
                last_progress_time = elapsed_time;
                print_time = true;
            }
            if (print_time) {
                LOGINFO(
                    "\n\n\n\t\t\tProgress: {} rounds of total {} ({:.2f}%) completed - Elapsed time: {:.0f} seconds of "
                    "total {} ({:.2f}%) - {} keys of maximum {} keys ({:.2f}%) inserted\n\n\n",
                    round, crash_test_options.rounds, round * 100.0 / crash_test_options.rounds, elapsed_time,
                    this->m_run_time, elapsed_time * 100.0 / this->m_run_time, this->tree_key_count(),
                    crash_test_options.num_entries, this->tree_key_count() * 100.0 / crash_test_options.num_entries);
            }
            print_keys_logging(fmt::format("reapply: after round {}", round));
            if (renew_btree_after_crash) { this->reset_btree(); };
        }
        this->destroy_btree();
        log_obj_life_counter();
    }

protected:
    const std::string m_shadow_filename = "/tmp/shadow_map_index_recovery.txt";
};

// Crash recovery can test one simple btree, since focus is not on btree test itself, but index recovery
using BtreeTypes = testing::Types< FixedLenBtree, PrefixIntervalBtree >;
TYPED_TEST_SUITE(IndexCrashTest, BtreeTypes);

TYPED_TEST(IndexCrashTest, CrashBeforeFirstCp) {
    this->m_shadow_map.range_erase(0, SISL_OPTIONS["num_entries"].as< uint32_t >() - 1);
    this->m_shadow_map.save(this->m_shadow_filename);
    // Simulate the crash even before first cp
    this->set_basic_flip("crash_flush_on_root");

    auto ops = this->build_op_list({"put:100"});
    this->multi_op_execute(ops, true /* skip_preload */);

    // Trigger a cp, which should induce the crash and wait for hs to recover
    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);

    // Post crash, load the shadow_map into a new instance and compute the diff. Redo the operation
    this->reapply_after_crash();
}

TYPED_TEST(IndexCrashTest, SplitOnLeftEdge) {
    this->m_shadow_map.range_erase(0, SISL_OPTIONS["num_entries"].as< uint32_t >() - 1);
    this->m_shadow_map.save(this->m_shadow_filename);
    // Insert into 4 phases, first fill up the last part, since we need to test split on left edge
    LOGINFO("Step 1: Fill up the last quarter of the tree");
    auto const num_entries = SISL_OPTIONS["num_entries"].as< uint32_t >();
    for (auto k = num_entries * 3 / 4; k < num_entries; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }

    // Trigger the cp to make sure middle part is successful
    LOGINFO("Step 2: Flush all the entries so far");
    test_common::HSTestHelper::trigger_cp(true);
    this->get_all();
    this->m_shadow_map.save(this->m_shadow_filename);

    // Now fill the entries from first and the leftmost child will always split, with crash flip set during flush phase
    LOGINFO("Step 3: Fill the 3rd quarter of the tree, to make sure left child is split and we crash on flush of the "
            "new child");
    this->set_basic_flip("crash_flush_on_split_at_right_child");
    for (auto k = num_entries / 2; k < num_entries * 3 / 4; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    LOGINFO("Step 4: Crash and reapply the missing entries to tree");
    this->crash_and_recover(num_entries / 2, num_entries);

    LOGINFO("Step 5: Fill the 2nd quarter of the tree, to make sure left child is split and we crash on flush of the "
            "left child");
    this->set_basic_flip("crash_flush_on_split_at_left_child");
    this->visualize_keys("tree_before_insert.dot");
    for (auto k = num_entries / 4; k < num_entries / 2; ++k) {
        // LOGINFO("inserting key {}", k);
        // this->visualize_keys("tree_before_" + to_string(k) + ".dot");
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    this->visualize_keys("tree_before_crash.dot");
    this->dump_to_file("tree_before_crash.dot");
    LOGINFO("Step 6: Simulate crash and then recover, reapply keys to tree");
    this->crash_and_recover(num_entries / 4, num_entries);

    LOGINFO("Step 7: Fill the 1st quarter of the tree, to make sure left child is split and we crash on flush of the "
            "parent node");
    this->set_basic_flip("crash_flush_on_split_at_parent");
    for (auto k = 0u; k < num_entries / 4; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    LOGINFO("Step 8: Post crash we reapply the missing entries to tree");
    this->crash_and_recover(0, num_entries);
    LOGINFO("Step 9: Query all entries and validate with pagination of 80 entries");
    this->query_all_paginate(80);
}

TYPED_TEST(IndexCrashTest, SplitCrash1) {
    // Define the lambda function
    auto const num_entries = SISL_OPTIONS["num_entries"].as< uint32_t >();
    SequenceGenerator generator(100 /*putFreq*/, 0 /* removeFreq*/, 0 /*start_range*/, num_entries - 1 /*end_range*/);
    vector< std::string > flips = {"crash_flush_on_split_at_parent", "crash_flush_on_split_at_left_child",
                                   "crash_flush_on_split_at_right_child"};
    OperationList operations;
    bool renew_btree_after_crash = true;
    for (size_t i = 0; i < flips.size(); ++i) {
        LOGINFO("Step 1-{}: Set flag {}", i + 1, flips[i]);
        this->set_basic_flip(flips[i]);
        operations = generator.generateOperations(num_entries - 1, renew_btree_after_crash /* reset */);
        //        LOGINFO("Batch {} Operations:\n {} \n ", i + 1, generator.printOperations(operations));
        //        LOGINFO("Detailed Key Occurrences for Batch {}:\n {} \n ", i + 1,
        //        generator.printKeyOccurrences(operations));
        for (auto [k, _] : operations) {
            //          LOGINFO("\t\t\t\t\t\t\t\t\t\t\t\t\tupserting entry {}", k);
            this->put(k, btree_put_type::INSERT, true /* expect_success */);
        }
        this->crash_and_recover(flips[i], operations, fmt::format("recover_tree_crash_{}.dot", i + 1));
        if (renew_btree_after_crash) { this->reset_btree(); };
    }
}

// Scenario: first root split (depth 0 → 1), crash while writing the SB (meta_buf).
//
// Setup: insert max_keys/2 keys and checkpoint to establish a durable leaf root (depth=0).
// Then insert more keys until the first root split fires (depth becomes 1), with
// "crash_flush_on_meta" armed so that the crash fires the moment the SB write begins.
//
// Disk state at crash:
//   - new_root_buf is durable (Fix 2 pre-flush wrote it before the normal DAG flush).
//   - old_root (the modified leaf) is durable in split state.
//   - SB still names the old_root as root.
//
// Expected recovery (Fix 2): the journal identifies new_root_buf as the intended root,
// persisted_root_was_committed() confirms old_root was written, so new_root_buf is
// promoted.  After recovery depth == 1 and all keys are intact.
TYPED_TEST(IndexCrashTest, CrashAtMetaBufOnFirstRootSplit) {
    const uint32_t max_keys = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();
    const uint32_t durable_key_count = max_keys / 2;

    for (uint32_t k = 0; k < durable_key_count; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    test_common::HSTestHelper::trigger_cp(true);
    this->m_shadow_map.save(this->m_shadow_filename);
    auto const durable_root = this->m_bt->root_node_id();
    ASSERT_EQ(this->m_bt->get_btree_depth(), 0);

    this->set_basic_flip("crash_flush_on_meta");
    uint32_t next_key = durable_key_count;
    while (this->m_bt->get_btree_depth() == 0) {
        this->put(next_key++, btree_put_type::INSERT, true /* expect_success */);
    }
    ASSERT_NE(this->m_bt->root_node_id(), durable_root);
    ASSERT_EQ(this->m_bt->get_btree_depth(), 1);
    ASSERT_TRUE(hs()->crash_simulator().will_crash());

    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);

    ASSERT_EQ(this->m_bt->get_btree_depth(), 1);
    this->reapply_after_crash();
    this->get_all();
}

// Scenario: first root split (depth 0 → 1), crash after old_root is flushed but before
// new_root_buf is written.
//
// Setup: same as CrashAtMetaBufOnFirstRootSplit, but "crash_flush_on_root" fires when
// the new_root_buf write begins, so old_root reaches disk in its split state while
// new_root_buf has not yet been written.
//
// Disk state at crash:
//   - old_root is durable with edge_info=EMPTY and next_bnode=child_node2 (split state).
//   - new_root_buf has NOT been written (Fix 2 pre-flush was interrupted).
//   - SB still names old_root.
//
// Expected recovery: Fix 2 pre-flush guarantees new_root_buf is written before old_root
// reaches disk (Fix 2 barrier), so new_root_buf must be durable.  Recovery identifies
// it via the journal and promotes it.  After recovery depth == 1 and all keys are intact.
TYPED_TEST(IndexCrashTest, CrashAfterOldRootFlushOnFirstRootSplit) {
    const uint32_t max_keys = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();
    const uint32_t durable_key_count = max_keys / 2;

    for (uint32_t k = 0; k < durable_key_count; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    test_common::HSTestHelper::trigger_cp(true);
    this->m_shadow_map.save(this->m_shadow_filename);
    auto const durable_root = this->m_bt->root_node_id();
    ASSERT_EQ(this->m_bt->get_btree_depth(), 0);

    this->set_basic_flip("crash_flush_on_root");
    uint32_t next_key = durable_key_count;
    while (this->m_bt->get_btree_depth() == 0) {
        this->put(next_key++, btree_put_type::INSERT, true /* expect_success */);
    }
    ASSERT_NE(this->m_bt->root_node_id(), durable_root);
    ASSERT_EQ(this->m_bt->get_btree_depth(), 1);
    ASSERT_TRUE(hs()->crash_simulator().will_crash());

    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);

    ASSERT_EQ(this->m_bt->get_btree_depth(), 1);
    this->reapply_after_crash();
    this->get_all();
}

// Scenario: first root split (depth 0 → 1), crash during Fix 2's pre-flush barrier
// before any node of the split reaches disk.
//
// Setup: same initial state (durable leaf root at depth=0), but "crash_during_root_preflush"
// fires inside the async pre-flush writes, before the normal DAG flush starts.
// crash_simulator.set_will_crash(true) is called explicitly because this flip fires
// before the CP engine's own crash point.
//
// Disk state at crash:
//   - Neither new_root_buf nor old_root has been written in the crashed CP.
//   - The tree on disk is still in the pre-split consistent state (depth=0, old leaf root intact).
//   - SB still names the original durable leaf root.
//
// Expected recovery: because old_root was never written in split state,
// persisted_root_was_committed() returns false, new_root_buf is discarded, and the tree
// reverts to its last fully consistent checkpoint.  After recovery root_node_id equals
// durable_root and depth == 0.  reapply_after_crash re-inserts all post-CP keys.
TYPED_TEST(IndexCrashTest, CrashDuringRootPreflushOnFirstRootSplit) {
    const uint32_t max_keys = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();
    const uint32_t durable_key_count = max_keys / 2;

    for (uint32_t k = 0; k < durable_key_count; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    test_common::HSTestHelper::trigger_cp(true);
    this->m_shadow_map.save(this->m_shadow_filename);
    auto const durable_root = this->m_bt->root_node_id();
    ASSERT_EQ(this->m_bt->get_btree_depth(), 0);

    this->set_basic_flip("crash_during_root_preflush");
    hs()->crash_simulator().set_will_crash(true);
    uint32_t next_key = durable_key_count;
    while (this->m_bt->get_btree_depth() == 0) {
        this->put(next_key++, btree_put_type::INSERT, true /* expect_success */);
    }
    ASSERT_NE(this->m_bt->root_node_id(), durable_root);
    ASSERT_EQ(this->m_bt->get_btree_depth(), 1);
    ASSERT_TRUE(hs()->crash_simulator().will_crash());

    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);

    ASSERT_EQ(this->m_bt->root_node_id(), durable_root);
    ASSERT_EQ(this->m_bt->get_btree_depth(), 0);
    this->reapply_after_crash();
    this->get_all();
}

// Scenario: second (or higher) root split (depth N → N+1), crash while writing the SB.
//
// Setup: insert max_keys+1 keys and checkpoint to establish a durable level-1 root.
// Then insert max_keys*max_keys more keys to trigger one or more additional root splits,
// with "crash_flush_on_meta" armed so the crash fires when the SB write begins.
//
// Disk state at crash:
//   - new_root_buf (and any intermediate new roots) are durable via Fix 2 pre-flush.
//   - old_root (level-1 internal node) is durable in split state.
//   - SB still names the level-1 old_root.
//
// Expected recovery: same Fix 2 path as the first-split cases, but exercised on a
// multi-level tree to confirm that the journal-based root promotion works regardless of
// tree height.  After recovery depth > persisted_depth and all keys are intact.
TYPED_TEST(IndexCrashTest, CrashAtMetaBufOnSecondRootSplit) {
    const uint32_t max_keys = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();

    // Establish a durable level-1 root before triggering the crash-sensitive level-1 -> level-2 split.
    for (uint32_t k = 0; k <= max_keys; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    test_common::HSTestHelper::trigger_cp(true);
    this->m_shadow_map.save(this->m_shadow_filename);
    auto const persisted_root = this->m_bt->root_node_id();
    auto const persisted_depth = this->m_bt->get_btree_depth();

    this->set_basic_flip("crash_flush_on_meta");
    const uint32_t phase2_count = max_keys * max_keys;
    for (uint32_t k = max_keys + 1; k <= max_keys + phase2_count; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    ASSERT_NE(this->m_bt->root_node_id(), persisted_root);
    ASSERT_GT(this->m_bt->get_btree_depth(), persisted_depth);
    ASSERT_TRUE(hs()->crash_simulator().will_crash());

    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);

    ASSERT_GT(this->m_bt->get_btree_depth(), persisted_depth);
    this->reapply_after_crash();
    this->get_all();
}

// Scenario: second (or higher) root split, crash after old_root is flushed but before
// new_root_buf is written; then crash a second time without a recovery CP to prove
// that replaying the same journal and re-promoting the same root is idempotent.
//
// Setup: establish a durable level-1 root, then arm both "crash_flush_on_root" and
// "skip_cp_after_index_root_recovery".  The first flip causes the crash after old_root
// hits disk; the second flip suppresses the forced recovery CP so the original journal
// remains on disk unchanged after the first recovery.
//
// Disk state at first crash:
//   - old_root is durable in split state; new_root_buf is durable (Fix 2 pre-flush).
//   - SB still names old_root.
//
// First recovery: Fix 2 promotes new_root_buf; depth > persisted_depth.
//
// Second crash (immediate, no recovery CP written):
//   - The journal on disk still records the same root-change.
//   - new_root_buf is already the in-memory root, and its blkid is already in the SB
//     (written by set_root_from_committed_buf during the first recovery).
//
// Second recovery: the journal candidate is re-evaluated; set_root_from_committed_buf
// detects the SB already names new_root_buf and is a no-op.  This verifies that
// promoting an already-promoted root does not corrupt the tree.
// After both recoveries depth > persisted_depth and all keys are intact.
TYPED_TEST(IndexCrashTest, CrashAfterOldRootFlushOnSecondRootSplit) {
    const uint32_t max_keys = SISL_OPTIONS["max_keys_in_node"].as< uint32_t >();

    for (uint32_t k = 0; k <= max_keys; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    test_common::HSTestHelper::trigger_cp(true);
    this->m_shadow_map.save(this->m_shadow_filename);
    auto const persisted_root = this->m_bt->root_node_id();
    auto const persisted_depth = this->m_bt->get_btree_depth();

    this->set_basic_flip("crash_flush_on_root");
    this->set_basic_flip("skip_cp_after_index_root_recovery");
    const uint32_t phase2_count = max_keys * max_keys;
    for (uint32_t k = max_keys + 1; k <= max_keys + phase2_count; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    ASSERT_NE(this->m_bt->root_node_id(), persisted_root);
    ASSERT_GT(this->m_bt->get_btree_depth(), persisted_depth);
    ASSERT_TRUE(hs()->crash_simulator().will_crash());

    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);
    ASSERT_GT(this->m_bt->get_btree_depth(), persisted_depth);

    // The recovery CP was deliberately skipped, so the original journal is still current. Crash and wait sequentially
    // to prove replaying the already-published candidate is idempotent.
    hs()->crash_simulator().set_will_crash(true);
    hs()->crash_simulator().crash();
    this->wait_for_crash_recovery(true);
    ASSERT_GT(this->m_bt->get_btree_depth(), persisted_depth);
    this->reapply_after_crash();
    this->get_all();
}

TYPED_TEST(IndexCrashTest, long_running_put_crash) {
    long_running_crash_options crash_test_options{
        .put_freq = 100,
        .put_flips = {"crash_flush_on_split_at_parent", "crash_flush_on_split_at_left_child",
                      "crash_flush_on_split_at_right_child"},
    };
    this->long_running_crash(crash_test_options);
}

TYPED_TEST(IndexCrashTest, long_running_remove_crash) {
    long_running_crash_options crash_test_options{
        .put_freq = 0,
        .remove_flips = {"crash_flush_on_merge_at_parent", "crash_flush_on_merge_at_left_child"
                         /*, "crash_flush_on_freed_child"*/},
        .preload_size = SISL_OPTIONS["num_entries"].as< uint32_t >(),
    };
    this->long_running_crash(crash_test_options);
}

TYPED_TEST(IndexCrashTest, long_running_put_remove_crash) {
    long_running_crash_options crash_test_options{
        .put_freq = 50,
        .put_flips = {"crash_flush_on_split_at_parent", "crash_flush_on_split_at_left_child",
                      "crash_flush_on_split_at_right_child"},
        .remove_flips = {"crash_flush_on_merge_at_parent", "crash_flush_on_merge_at_left_child"
                         /*, "crash_flush_on_freed_child"*/},
    };
    this->long_running_crash(crash_test_options);
}

// Basic reverse and forward order remove with different flip points
TYPED_TEST(IndexCrashTest, MergeRemoveBasic) {
    vector< std::string > flip_points = {
        "crash_flush_on_merge_at_parent",
        "crash_flush_on_merge_at_left_child",
        "crash_flush_on_freed_child",
    };

    for (size_t i = 0; i < flip_points.size(); ++i) {
        this->reset_btree();

        auto& flip_point = flip_points[i];
        LOGINFO("=== Testing flip point: {} - {} ===", i + 1, flip_point);

        // Populate some keys [1,num_entries) and trigger cp to persist
        LOGINFO("Step {}-0: Populate some keys and flush", i + 1);
        auto const num_entries = SISL_OPTIONS["num_entries"].as< uint32_t >();
        for (auto k = 0u; k < num_entries; ++k) {
            this->put(k, btree_put_type::INSERT, true /* expect_success */);
        }
        test_common::HSTestHelper::trigger_cp(true);
        this->m_shadow_map.save(this->m_shadow_filename);

        // Split keys into batches and remove the last one in reverse order
        LOGINFO("\n\n\n\n\n\n\n\n\n\n\n\n\n\nStep {}-1: Set crash flag {}", i + 1, flip_point);
        int batch_num = 4;
        {
            int n = batch_num;
            auto r = num_entries * n / batch_num - 1;
            auto l = num_entries * (n - 1) / batch_num;
            OperationList ops;
            for (auto k = r; k >= l; --k) {
                ops.emplace_back(k, OperationType::Remove);
            }
            LOGINFO("Step {}-1-1: Remove keys in batch {}/{} ({} to {})", i + 1, n, batch_num, r, l);
            this->print_keys(fmt::format("Print before Step {}-1-1: Remove keys in batch {}/{} ({} to {})", i + 1, n,
                                         batch_num, r, l));
            this->set_basic_flip(flip_point);
            for (auto [k, _] : ops) {
                this->remove_one(k, true);
            }
            LOGINFO("Step {}-1-2: Trigger cp to crash", i + 1);
            this->crash_and_recover(flip_point, ops);
        }
        this->print_keys(fmt::format("Print after recover Step {}1--3: flip {}", i + 1, flip_point));

        // Remove the next batch of keys in forward order
        LOGINFO("\n\n\n\n\n\n\n\n\n\n\n\n\n\nStep {}-2: Set crash flag {}", i + 1, flip_point);
        {
            int n = batch_num - 1;
            auto r = num_entries * n / batch_num - 1;
            auto l = num_entries * (n - 1) / batch_num;
            OperationList ops;
            for (auto k = l; k <= r; ++k) {
                ops.emplace_back(k, OperationType::Remove);
            }
            LOGINFO("Step {}-2-1: Remove keys in batch {}/{} ({} to {})", i + 1, n, batch_num, l, r);
            this->print_keys(fmt::format("Print before Step {}-2-1: Remove keys in batch {}/{} ({} to {})", i + 1, n,
                                         batch_num, l, r));
            this->set_basic_flip(flip_point);
            for (auto [k, _] : ops) {
                this->remove_one(k, true);
            }
            LOGINFO("Step {}-2-2: Trigger cp to crash", i + 1);
            this->crash_and_recover(flip_point, ops);
        }
        this->print_keys(fmt::format("Print after recover Step {}-2-3: flip {}", i + 1, flip_point));

        // Remove the next batch of keys in random order
        LOGINFO("\n\n\n\n\n\n\n\n\n\n\n\n\n\nStep {}-3: Set crash flag {}", i + 1, flip_point);
        {
            int n = batch_num - 2;
            auto r = num_entries * n / batch_num - 1;
            auto l = num_entries * (n - 1) / batch_num;
            SequenceGenerator generator(0, 100, l, r);
            generator.fillRange(l, r);
            OperationList ops = generator.generateOperations(r - l + 1, false);

            LOGINFO("Step {}-3-1: Remove keys in batch {}/{} ({} to {})", i + 1, n, batch_num, l, r);

            this->set_basic_flip(flip_point);
            for (auto [k, _] : ops) {
                this->remove_one(k, true);
            }
            this->print_keys(fmt::format("Print before Step {}-3: Remove keys in batch {}/{} ({} to {})", i + 1, n,
                                         batch_num, l, r));

            LOGINFO("Step {}-3-2: Trigger cp to crash", i + 1);
            this->crash_and_recover(flip_point, ops);
        }
        this->print_keys(fmt::format("Print after recover Step {}-3-3: flip {}", i + 1, flip_point));

        // Remove the next batch of keys in random order
        LOGINFO("\n\n\n\n\n\n\n\n\n\n\n\n\n\nStep {}-4: Set crash flag {} Remove another batch in ascending order",
                i + 1, flip_point);
        {
            int n = batch_num - 3;
            auto r = num_entries * n / batch_num - 1;
            auto l = num_entries * (n - 1) / batch_num;
            SequenceGenerator generator(0, 100, l, r);
            generator.fillRange(l, r);
            OperationList ops = generator.generateOperations(r - l + 1, false);

            LOGINFO("Step {}-4-1: Remove keys in batch {}/{} ({} to {})", i + 1, n, batch_num, l, r);
            this->print_keys(fmt::format("Print before Step {}-4-1: Remove keys in batch {}/{} ({} to {})", i + 1, n,
                                         batch_num, l, r));
            this->set_basic_flip(flip_point);
            for (auto [k, _] : ops) {
                this->remove_one(k, true);
            }
            LOGINFO("Step {}-4-2: Trigger cp to crash", i + 1);
            this->crash_and_recover(flip_point, ops);
        }
        this->print_keys(fmt::format("Print after recover Step {}-4-3: flip {}", i + 1, flip_point));

        test_common::HSTestHelper::trigger_cp(true);
        this->get_all();
    }
}

// Regression test for the bug: when an index table is destroyed concurrently with a CP flush,
// the txn_journal (written at the START of the flush) can contain entries for the destroyed
// table's ordinal while the table's meta superblock is already gone.  On recovery the journal
// is replayed but the table cannot be found in m_ordinal_index_map, causing
// repair_index_node / sanity_check to assert.
//
// Sequence that triggers the bug:
//  1. Build a multi-level tree and flush a baseline CP.
//  2. Set a crash flip so the next CP crashes mid-flush (after writing the journal).
//  3. Insert more keys → splits happen → transact_bufs is called → txn_journal entry added
//     for this table's ordinal AND m_crash_flag_on is set on the split parent buf.
//  4. Destroy the table: meta superblock removed from disk, but the dirty split bufs
//     (with m_crash_flag_on) remain in the CP dirty list.
//  5. Trigger CP → journal written to disk → do_flush_one_buf hits the flagged buf → crash.
//  6. Recovery: journal has entries for the destroyed table → without fix: assert/abort.
//              With fix: skip gracefully.
TYPED_TEST(IndexCrashTest, DestroyTableWithPendingCpCrash) {
    // Use a small fixed preload to avoid triggering unrelated block-allocator issues
    // that surface when inserting hundreds of consecutive right-edge keys into a
    // fully-flushed large tree.  With max_keys_in_node=20 and 100 preloaded keys
    // we get 5 full leaf nodes; inserting 20 more triggers 1-2 leaf splits which is
    // enough to (a) populate a txn_journal entry and (b) mark a parent buffer for crash.
    static constexpr uint32_t preload_size = 100;
    static constexpr uint32_t extra_keys = 20;

    // Step 1: Build a small tree and flush a clean baseline CP.
    LOGINFO("Step 1: Preload {} keys and flush baseline CP", preload_size);
    for (auto k = 0u; k < preload_size; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }
    test_common::HSTestHelper::trigger_cp(true);
    this->m_shadow_map.save(this->m_shadow_filename);

    // Step 2: Set the crash flip BEFORE the operations that will cause splits.
    // When a split occurs, transact_bufs checks this flip and sets m_crash_flag_on on
    // the parent buf.  The actual crash fires later when the CP flushes that buf.
    LOGINFO("Step 2: Set crash flip on split-at-parent");
    this->set_basic_flip("crash_flush_on_split_at_parent");

    // Step 3: Insert extra keys to cause splits and populate the txn_journal.
    // The rightmost leaf is full after the preload, so the first new key triggers a
    // split → transact_bufs is called → crash flip fires once → m_crash_flag_on set
    // on the parent buf; subsequent splits (if any) accumulate more journal entries
    // but no additional crash flags (flip fires only once, count=1).
    LOGINFO("Step 3: Insert {} extra keys to cause splits (txn_journal populated)", extra_keys);
    for (auto k = preload_size; k < preload_size + extra_keys; ++k) {
        this->put(k, btree_put_type::INSERT, true /* expect_success */);
    }

    // Step 4: Destroy the table.  m_sb.destroy() removes the meta superblock from disk.
    // The dirty split bufs (including the one with m_crash_flag_on) remain in the CP
    // dirty list because free_buf only marks m_node_freed — it does not touch the list.
    LOGINFO("Step 4: Destroy index table — meta superblock removed from disk");
    hs()->index_service().remove_index_table(this->m_bt);
    sisl::async::sync_get(this->m_bt->destroy());

    // Step 5: Trigger the CP (do not wait).  async_cp_flush will:
    //   (a) write the txn_journal to disk (entries include the destroyed table's ordinal),
    //   (b) start flushing nodes, hit the buf with m_crash_flag_on → simulated crash.
    // A CP that started on its own after Step 3 may already have flushed the flagged buf and begun the simulated
    // crash. A CP triggered now would then fail against the shutting-down homestore and abort the test, so only
    // trigger one if the crash hasn't started yet; Step 6 waits for the recovery either way.
    LOGINFO("Step 5: Trigger CP (crash expected after journal is written)");
    if (!hs()->crash_simulator().is_crashed()) { test_common::HSTestHelper::trigger_cp(false /* no wait */); }

    // Step 6: Wait for the simulated crash and homestore recovery.
    //   Without fix : repair_index_node / sanity_check asserts → process aborts (SIGABRT).
    //   With fix    : missing table is skipped gracefully and recovery completes normally.
    LOGINFO("Step 6: Waiting for crash-recovery");
    this->wait_for_crash_recovery(true /* check_will_crash */);
    LOGINFO("Step 6: Recovery succeeded without aborting — destroyed table was handled gracefully");

    // Step 7: Install a fresh empty btree so that the shared TearDown() can safely call
    // root_node_id() and tree_key_count() without hitting the stale destroyed btree.
    LOGINFO("Step 7: Installing a fresh empty btree for teardown");
    this->install_fresh_btree(preload_size + extra_keys);
    test_common::HSTestHelper::trigger_cp(true);
}

TYPED_TEST(IndexCrashTest, MetricsTest) {
    const auto num_entries = SISL_OPTIONS["num_entries"].as< uint32_t >();
    std::vector< uint32_t > vec(num_entries);
    iota(vec.begin(), vec.end(), 0);
    std::random_device rd;
    std::mt19937 g(rd());
    std::shuffle(vec.begin(), vec.end(), g);
    for (auto key : vec) {
        this->put(key, btree_put_type::INSERT, true /* expect_success */);
    }
    print_keys_logging("After populating");

    auto log_btree_metrics = [this](std::string prompt) {
        auto metrics = this->m_bt->get_metrics_in_json().dump(1, '\t');
        LOGDEBUG("metrics: \n{}", metrics);
        auto metrics_json = this->m_bt->get_metrics_in_json();
        auto bt_cnts = this->m_bt->get_num_nodes();
        auto bt_d = this->m_bt->get_btree_depth();
        auto com_cnts = this->m_bt->compute_node_count();
        auto com_d = this->m_bt->compute_btree_depth();
        auto [int_cnt, leaf_cnt, depth] = this->get_btree_metrics(metrics_json);

        LOGDEBUG("\n{}:\nmetrics  (interior, leaf, height):\ncompute ({}, {}, {})\nbtree   ({}, {}, {})\nmetrics ({}, "
                 "{}, {})",
                 prompt, com_cnts.first, com_cnts.second, com_d, bt_cnts.first, bt_cnts.second, bt_d, int_cnt, leaf_cnt,
                 depth);
        ASSERT_EQ(bt_cnts.first, com_cnts.first) << "btree interior count doesn't match the actual node counts";
        ASSERT_EQ(bt_cnts.first, int_cnt) << "btree interior count doesn't match the metrics node counts";
        ASSERT_EQ(bt_cnts.second, com_cnts.second) << "btree leaf count doesn't match the actual node counts";
        ASSERT_EQ(bt_cnts.second, leaf_cnt) << "btree leaf count doesn't match the metrics node counts";
        ASSERT_EQ(bt_d, com_d) << "btree depth doesn't match the actual btee depth";
        ASSERT_EQ(bt_d, depth) << "btree depth doesn't match the metrics depth report";
    };
    log_btree_metrics("node count before CP");

    test_common::HSTestHelper::trigger_cp(true);
    log_btree_metrics("node count after CP");

    this->m_shadow_map.save(this->m_shadow_filename);
    this->restart_homestore();
    print_keys_logging("After restart");
    log_btree_metrics("node count after restart");
    std::string flip = "crash_flush_on_merge_at_parent";
    for (auto key : vec) {
        this->remove_one(key, true);
    }
    this->trigger_cp(false);
    this->wait_for_crash_recovery(true);
    log_btree_metrics("node count after crash recovery");
    print_keys_logging("after removing all keys");
}

//
// TYPED_TEST(IndexCrashTest, MergeCrash1) {
//     auto const num_entries = SISL_OPTIONS["num_entries"].as<uint32_t>();
//     vector<std::string> flips = {
//         "crash_flush_on_merge_at_parent", "crash_flush_on_merge_at_left_child",
//     };
//     SequenceGenerator generator(0 /*putFreq*/, 100 /* removeFreq*/, 0 /*start_range*/, num_entries - 1
//     /*end_range*/); OperationList operations; for (size_t i = 0; i < flips.size(); ++i) {
//         this->reset_btree();
//         LOGINFO("Step {}-1: Init btree", i + 1);
//         for (auto k = 0u; k < num_entries; ++k) {
//             this->put(k, btree_put_type::INSERT, true /* expect_success */);
//         }
//         test_common::HSTestHelper::trigger_cp(true);
//         this->print_keys("Inited tree");
//
//         LOGINFO("Step {}-2: Set flag {}", i + 1, flips[i]);
//         this->set_basic_flip(flips[i], 1, 10);
//         generator.reset();
//         generator.fillRange(0, num_entries - 1);
//
//         // Randomly remove some keys
//         std::random_device rd;
//         std::mt19937 gen(rd());
//         std::uniform_int_distribution<> dis(num_entries / 4, num_entries / 2);
//         auto num_keys_to_remove = dis(gen);
//         LOGINFO("Removing {} keys before crash", num_keys_to_remove);
//         operations = generator.generateOperations(num_keys_to_remove, false /* reset */);
//         for (auto [k, _]: operations) {
//             LOGINFO("Removing key {}", k);
//             this->remove_one(k, true);
//         }
//
//         LOGINFO("Step {}-3: Simulate crash and recover", i + 1);
//         this->crash_and_recover(operations, fmt::format("recover_tree_crash_{}.dot", i + 1));
//     }
// }
//
// TYPED_TEST(IndexCrashTest, MergeManualCrash) {
//     std::vector<std::string> flip_points = {
//         "crash_flush_on_merge_at_parent",
//         "crash_flush_on_merge_at_left_child",
//     };
//
//     constexpr uint32_t num_entries = 28; // with max=5 & min=3
//
//     auto initTree = [this, num_entries]() {
//         for (auto k = 0u; k < num_entries; ++k) {
//             this->put(k, btree_put_type::INSERT, true /* expect_success */);
//         }
//         test_common::HSTestHelper::trigger_cp(true);
//         this->m_shadow_map.save(this->m_shadow_filename);
//     };
//
//     std::vector<OperationList> removing_scenarios = {
//         {
//             {27, OperationType::Remove},
//             {26, OperationType::Remove},
//             {25, OperationType::Remove},
//             {24, OperationType::Remove},
//             {23, OperationType::Remove},
//             {22, OperationType::Remove},
//         }, // Merge 2 rightmost leaf nodes in 1 action
//         {
//             {27, OperationType::Remove},
//             {26, OperationType::Remove},
//             {25, OperationType::Remove},
//             {24, OperationType::Remove},
//             {23, OperationType::Remove},
//             {20, OperationType::Remove},
//             {19, OperationType::Remove},
//         }, // Merge 3 rightmost leaf nodes in 1 action
//         {
//             {27, OperationType::Remove},
//             {26, OperationType::Remove},
//             {25, OperationType::Remove},
//             {24, OperationType::Remove},
//             {23, OperationType::Remove},
//             {22, OperationType::Remove},
//             {21, OperationType::Remove},
//             {20, OperationType::Remove},
//             {19, OperationType::Remove},
//         }, // Merge 3 rightmost leaf nodes in 2 actions
//         {
//             {23, OperationType::Remove},
//             {22, OperationType::Remove},
//             {11, OperationType::Remove},
//             {10, OperationType::Remove},
//             {13, OperationType::Remove},
//         }, // Merge from level=0 then level=1
//         // {
//         //     {16, OperationType::Remove},
//         // }, // Merge from level=1 then level=0 - need to set min=4
//     };
//
//     for (int i = 0; i < static_cast<int>(removing_scenarios.size()); i++) {
//         auto scenario = removing_scenarios[i];
//         auto s_idx = i + 1;
//         LOGINFO("\n\tTesting scenario {}", s_idx);
//         for (int j = 0; j < static_cast<int>(flip_points.size()); j++) {
//             const auto &flip_point = flip_points[j];
//             auto f_idx = j + 1;
//             LOGINFO("\n\t\t\t\tTesting flip point: {}", flip_point);
//
//             LOGINFO("Step {}-{}-1: Populate keys and flush", s_idx, f_idx);
//             initTree();
//             this->visualize_keys(fmt::format("tree_init.{}_{}.dot", s_idx, f_idx));
//
//             LOGINFO("Step {}-{}-2: Set crash flag, remove keys in reverse order", s_idx, f_idx);
//             this->set_basic_flip(flip_point);
//             for (auto k: scenario) {
//                 LOGINFO("Removing entry {}", k.first);
//                 this->remove_one(k.first);
//             }
//             this->visualize_keys(fmt::format("tree_before_first_crash.{}_{}.dot", s_idx, f_idx));
//             this->remove_flip(flip_point);
//
//             LOGINFO("Step {}-{}-3: Trigger cp to crash", s_idx, f_idx);
//             this->crash_and_recover(scenario);
//             test_common::HSTestHelper::trigger_cp(true);
//             this->get_all();
//
//             this->reset_btree();
//             test_common::HSTestHelper::trigger_cp(true);
//         }
//     }
// }

// ============================================================================
// Regression test for SDSTOR-21880:
//   MetaIndexBuffer blkid ({0,0,0,0}) collision in buf_map during recovery
//   when two BTree tables both have a root split in the same CP.
//
// Root cause: all MetaIndexBuffer objects use blk_id{} (zero) as their blkid.
// buf_map is keyed by blk_id, so the MetaBuf for ordinal=1 hits the already-
// inserted MetaBuf for ordinal=0.  The child node for ordinal=1 gets linked to
// the wrong MetaBuf (ordinal=0), and the sanity check in
// IndexCPContext::recover() fires: up_buffer->m_index_ordinal(0) !=
// bufferPtr->m_index_ordinal(1) → HS_REL_ASSERT → crash.
// ============================================================================
struct IndexCrashTestTwoTables : public test_common::HSTestHelper,
                                 BtreeTestHelper< FixedLenBtree >,
                                 public ::testing::Test {
    using T = FixedLenBtree;
    using K = T::KeyType;
    using V = T::ValueType;
    using BtType = T::BtreeType;

    std::shared_ptr< BtType > m_bt2;

    // During recovery each table's superblk triggers on_index_table_found.
    // We route by ordinal: 0 → m_bt, 1 → m_bt2.
    class TestIndexServiceCallbacks : public IndexServiceCallbacks {
    public:
        TestIndexServiceCallbacks(IndexCrashTestTwoTables* test) : m_test(test) {}

        std::shared_ptr< IndexTableBase > on_index_table_found(superblk< index_table_sb >&& sb) override {
            LOGINFO("Index table recovered ordinal={} uuid={}", sb->ordinal, boost::uuids::to_string(sb->uuid));
            m_test->m_cfg = BtreeConfig(hs()->index_service().node_size());
            m_test->m_cfg.m_leaf_node_type = T::leaf_node_type;
            m_test->m_cfg.m_int_node_type = T::interior_node_type;
            m_test->m_cfg.m_max_keys_in_node = 5;
            m_test->m_cfg.m_min_keys_in_node = 2;
            if (sb->ordinal == 0) {
                m_test->m_bt = std::make_shared< BtType >(std::move(sb), m_test->m_cfg);
                return m_test->m_bt;
            } else {
                m_test->m_bt2 = std::make_shared< BtType >(std::move(sb), m_test->m_cfg);
                return m_test->m_bt2;
            }
        }

    private:
        IndexCrashTestTwoTables* m_test;
    };

    IndexCrashTestTwoTables() : testing::Test() { this->m_is_multi_threaded = false; }

    void SetUp() override {
        HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) {
            s.generic.cache_max_throttle_cnt = 10000;
            s.generic.cp_timer_us = 0x8000000000000000; // disable auto CP
            s.resource_limits.dirty_buf_percent = 100;
            HS_SETTINGS_FACTORY().save();
        });

        this->start_homestore(
            "test_index_crash_recovery",
            {{HS_SERVICE::META, {.size_pct = 10.0}},
             {HS_SERVICE::INDEX, {.size_pct = 70.0, .index_svc_cbs = new TestIndexServiceCallbacks(this)}}},
            nullptr, {}, true /* init_device */);

        this->m_cfg = BtreeConfig(hs()->index_service().node_size());
        this->m_cfg.m_leaf_node_type = T::leaf_node_type;
        this->m_cfg.m_int_node_type = T::interior_node_type;
        this->m_cfg.m_max_keys_in_node = 5;
        this->m_cfg.m_min_keys_in_node = 2;

        BtreeTestHelper< FixedLenBtree >::SetUp();

        // Create table 0 (ordinal=0)
        auto uuid1 = boost::uuids::random_generator()();
        auto parent_uuid1 = boost::uuids::random_generator()();
        this->m_bt = std::make_shared< BtType >(uuid1, parent_uuid1, 0, this->m_cfg);
        hs()->index_service().add_index_table(this->m_bt);

        // Create table 1 (ordinal=1)
        auto uuid2 = boost::uuids::random_generator()();
        auto parent_uuid2 = boost::uuids::random_generator()();
        this->m_bt2 = std::make_shared< BtType >(uuid2, parent_uuid2, 0, this->m_cfg);
        hs()->index_service().add_index_table(this->m_bt2);

        LOGINFO("SetUp: created {} index tables", hs()->index_service().num_tables());
    }

    void restart_homestore(uint32_t shutdown_delay_sec = 3) override {
        this->params(HS_SERVICE::INDEX).index_svc_cbs = new TestIndexServiceCallbacks(this);
        test_common::HSTestHelper::restart_homestore(shutdown_delay_sec);
    }

    void TearDown() override {
        BtreeTestHelper< FixedLenBtree >::TearDown();
        this->shutdown_homestore(false);
    }

    // Insert sequential keys directly into a given BTree (no shadow map tracking)
    void insert_into(std::shared_ptr< BtType >& bt, uint32_t start, uint32_t end) {
        for (uint32_t k = start; k < end; ++k) {
            K key{k};
            V value{V::generate_rand()};
            auto sreq = BtreeSinglePutRequest{&key, &value, btree_put_type::INSERT};
            auto ret = bt->put(sreq);
            ASSERT_EQ(ret, btree_status_t::success) << "insert key=" << k << " failed";
        }
    }
};

TEST_F(IndexCrashTestTwoTables, MultiTableMetaBufOrdinalCollisionOnRecovery) {
    // With max_keys_in_node=5, inserting 6+ entries into a single-node BTree
    // forces a root split where MetaIndexBuffer becomes the DAG parent.
    // Both tables must split in the SAME CP so the txn_journal contains:
    //   rec0: ordinal=0, parent=meta@{0,0,0,0}, ...
    //   rec1: ordinal=1, parent=meta@{0,0,0,0}, ...
    // On recovery, buf_map[{0,0,0,0}] is shared → ordinal mismatch → crash.
    const uint32_t n = 10; // well above max_keys_in_node=5; forces root split

    // crash_flush_on_root fires inside transact_bufs() when parent_buf->is_meta_buf()
    // (i.e., during a root split).  It marks child_buf with a crash flag and calls
    // set_will_crash(true); the actual crash fires when that buffer is later flushed
    // by the CP.  The flip is one-shot so it fires on table 0's root split; table 1's
    // root split records still land in the txn_journal in the same CP epoch.
    LOGINFO("Step 1: Set crash_flush_on_root flip (must precede inserts)");
    this->set_basic_flip("crash_flush_on_root");

    LOGINFO("Step 2: Insert {} entries into table 0 (root split fires the flip)", n);
    insert_into(this->m_bt, 0, n);

    LOGINFO("Step 3: Insert {} entries into table 1 (root split, flip already consumed)", n);
    insert_into(this->m_bt2, 1000, 1000 + n);

    // Both tables' root-split records are now in the txn_journal (same CP epoch).
    // Trigger CP: journal is persisted first, then buffer flush crashes on child_buf.
    LOGINFO("Step 4: Trigger CP (will crash during buffer flush)");
    test_common::HSTestHelper::trigger_cp(false);

    // Wait for crash + HS restart.  If the bug is present, recovery will
    // HS_REL_ASSERT inside IndexCPContext::sanityCheck() and abort the process.
    // If the bug is fixed, recovery succeeds and we reach the assertion below.
    LOGINFO("Step 5: Waiting for crash recovery");
    this->wait_for_crash_recovery(true);

    LOGINFO("Step 6: Recovery succeeded - bug is fixed (SDSTOR-21880)");
    ASSERT_EQ(hs()->index_service().num_tables(), 2) << "Both tables should be recovered";
}

// Regression reproducer for the recovery ordering bug where a node that is
// created and freed in the crashed CP is put into deleted_bufs even though its
// blkid was never persisted in the allocator bitmap.
//
// This test does not add or depend on any new test flip. It uses the existing
// crash_flush_on_split_at_parent flip only to stop the CP after the index journal
// is persisted. The first current-CP split is immediately merged away so that
// its newly allocated blkid is also freed in the same CP; because that allocation
// is the first one after the clean baseline CP, the blkid is small and appears
// near the head of fixed_blk_allocator::m_free_blk_q after restart. The later
// split storm creates enough child links for recovery repair to allocate parent
// repair nodes normally; when repair reuses that small created+freed blkid,
// deleted_bufs later frees the live repair node. Subsequent normal inserts then
// either crash in IndexWBCache::alloc_buf() at the duplicate cache insert assert,
// or corrupt a shared-blkid btree node and crash during validation/use.
struct IndexCrashCreatedFreedReuseTest : public test_common::HSTestHelper,
                                         BtreeTestHelper< FixedLenBtree >,
                                         public ::testing::Test {
    using T = FixedLenBtree;
    using K = T::KeyType;
    using V = T::ValueType;

    struct InspectableIndexTable : public T::BtreeType {
        InspectableIndexTable(uuid_t uuid, uuid_t parent_uuid, uint32_t user_sb_size, BtreeConfig const& cfg,
                              bool* flush_recovery_free_list, std::set< bnodeid_t >* recovery_freed_node_ids) :
                T::BtreeType{uuid, parent_uuid, user_sb_size, cfg},
                m_flush_recovery_free_list{flush_recovery_free_list},
                m_recovery_freed_node_ids{recovery_freed_node_ids} {}

        InspectableIndexTable(superblk< index_table_sb >&& sb, BtreeConfig const& cfg, bool* flush_recovery_free_list,
                              std::set< bnodeid_t >* recovery_freed_node_ids) :
                T::BtreeType{std::move(sb), cfg},
                m_flush_recovery_free_list{flush_recovery_free_list},
                m_recovery_freed_node_ids{recovery_freed_node_ids} {}

        void recovery_completed() override {
            T::BtreeType::recovery_completed();
            if (m_flush_recovery_free_list && *m_flush_recovery_free_list) {
                auto cpg = hs()->cp_mgr().cp_guard();
                auto* cp_ctx = s_cast< VDevCPContext* >(cpg.context(cp_consumer_t::INDEX_SVC));
                if (m_recovery_freed_node_ids) {
                    cp_ctx->m_free_blkid_list.foreach_entry(
                        [this](blk_id bid) { m_recovery_freed_node_ids->insert(bid.to_integer()); });
                }
                auto const root_blk = blk_id{this->root_node_id()};
                auto* chunk = hs()->device_mgr()->get_chunk_mutable(root_blk.chunk_num());
                RELEASE_ASSERT(chunk != nullptr, "Index chunk not found for root blkid {}", root_blk.to_string());
                auto* vdev = hs()->device_mgr()->get_vdev_mutable(chunk->vdev_id());
                RELEASE_ASSERT(vdev != nullptr, "Index vdev not found for root blkid {}", root_blk.to_string());
                vdev->cp_flush(cp_ctx);
                *m_flush_recovery_free_list = false;
            }
        }

        std::set< bnodeid_t > collect_node_ids() const {
            std::set< bnodeid_t > ids;
            collect_node_ids_recurse(this->root_node_id(), ids);
            return ids;
        }

    private:
        void collect_node_ids_recurse(bnodeid_t node_id, std::set< bnodeid_t >& ids) const {
            if ((node_id == empty_bnodeid) || ids.contains(node_id)) { return; }

            BtreeNodePtr node;
            if ((this->read_node_impl(node_id, node) != btree_status_t::success) || node->is_node_deleted()) { return; }
            ids.insert(node_id);

            if (node->is_leaf()) { return; }

            for (uint32_t i = 0; i < node->total_entries(); ++i) {
                BtreeLinkInfo child_info;
                node->get_nth_value(i, &child_info, false /* copy */);
                collect_node_ids_recurse(child_info.bnode_id(), ids);
            }

            if (node->has_valid_edge()) { collect_node_ids_recurse(node->get_edge_value().bnode_id(), ids); }
        }

        bool* m_flush_recovery_free_list{nullptr};
        std::set< bnodeid_t >* m_recovery_freed_node_ids{nullptr};
    };

    using BtType = InspectableIndexTable;

    class TestIndexServiceCallbacks : public IndexServiceCallbacks {
    public:
        TestIndexServiceCallbacks(IndexCrashCreatedFreedReuseTest* test) : m_test{test} {}

        std::shared_ptr< IndexTableBase > on_index_table_found(superblk< index_table_sb >&& sb) override {
            LOGINFO("Index table recovered, root bnode_id {} uuid {} ordinal {} version {}",
                    static_cast< uint64_t >(sb->root_node), boost::uuids::to_string(sb->uuid), sb->ordinal,
                    sb->root_link_version);
            m_test->init_cfg();
            m_test->m_bt = std::make_shared< BtType >(std::move(sb), m_test->m_cfg, &m_test->m_flush_recovery_free_list,
                                                      &m_test->m_recovery_freed_node_ids);
            return m_test->m_bt;
        }

    private:
        IndexCrashCreatedFreedReuseTest* m_test;
    };

    IndexCrashCreatedFreedReuseTest() : testing::Test() { this->m_is_multi_threaded = false; }

    bool m_flush_recovery_free_list{false};
    std::set< bnodeid_t > m_recovery_freed_node_ids;

    void init_cfg() {
        this->m_cfg = BtreeConfig(hs()->index_service().node_size());
        this->m_cfg.m_leaf_node_type = T::leaf_node_type;
        this->m_cfg.m_int_node_type = T::interior_node_type;
        this->m_cfg.m_max_keys_in_node = 20;
        this->m_cfg.m_min_keys_in_node = 6;
        this->m_cfg.m_max_merge_level = 1;
    }

    void SetUp() override {
        HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) {
            s.generic.cache_max_throttle_cnt = 10000;
            s.generic.cp_timer_us = 0x8000000000000000;
            s.resource_limits.dirty_buf_percent = 100;
            HS_SETTINGS_FACTORY().save();
        });

        this->start_homestore(
            "test_index_crash_recovery",
            {{HS_SERVICE::META, {.size_pct = 10.0}},
             {HS_SERVICE::INDEX, {.size_pct = 10.0, .index_svc_cbs = new TestIndexServiceCallbacks(this)}}},
            nullptr, {}, true /* init_device */);

        BtreeTestHelper< FixedLenBtree >::SetUp();
        init_cfg();

        auto uuid = boost::uuids::random_generator()();
        auto parent_uuid = boost::uuids::random_generator()();
        this->m_bt = std::make_shared< BtType >(uuid, parent_uuid, 0, this->m_cfg, &m_flush_recovery_free_list,
                                                &m_recovery_freed_node_ids);
        hs()->index_service().add_index_table(this->m_bt);
    }

    void restart_homestore(uint32_t shutdown_delay_sec = 3) override {
        this->params(HS_SERVICE::INDEX).index_svc_cbs = new TestIndexServiceCallbacks(this);
        test_common::HSTestHelper::restart_homestore(shutdown_delay_sec);
    }

    void TearDown() override {
        BtreeTestHelper< FixedLenBtree >::TearDown();
        this->shutdown_homestore(false);
    }

    void insert_key(uint32_t key_num) {
        K key{key_num};
        V value{V::generate_rand()};
        auto req = BtreeSinglePutRequest{&key, &value, btree_put_type::INSERT};
        req.enable_route_tracing();
        auto const ret = this->m_bt->put(req);
        ASSERT_EQ(ret, btree_status_t::success) << "insert key=" << key_num << " failed with " << enum_name(ret);
    }

    void update_key(uint32_t key_num) {
        K key{key_num};
        V value{V::generate_rand()};
        auto req = BtreeSinglePutRequest{&key, &value, btree_put_type::UPDATE};
        req.enable_route_tracing();
        auto const ret = this->m_bt->put(req);
        ASSERT_EQ(ret, btree_status_t::success) << "update key=" << key_num << " failed with " << enum_name(ret);
    }

    bool remove_key(uint32_t key_num) {
        auto existing_v = std::make_unique< V >();
        K key{key_num};
        auto req = BtreeSingleRemoveRequest{&key, existing_v.get()};
        req.enable_route_tracing();
        auto const ret = this->m_bt->remove(req);
        if ((ret != btree_status_t::success) && (ret != btree_status_t::not_found)) {
            ADD_FAILURE() << "remove key=" << key_num << " failed with " << enum_name(ret);
        }
        return ret == btree_status_t::success;
    }

    void insert_sparse_multiples(uint32_t begin, uint32_t end, uint32_t step) {
        for (auto k = begin; k <= end; k += step) {
            insert_key(k);
        }
    }

    void insert_range_skip_multiples(uint32_t begin, uint32_t end, uint32_t step) {
        for (auto k = begin; k < end; ++k) {
            if ((k % step) == 0) { continue; }
            insert_key(k);
        }
    }

    void remove_range_skip_multiples(uint32_t begin, uint32_t end, uint32_t step) {
        uint32_t removed{0};
        for (auto k = begin; k < end; ++k) {
            if ((k % step) == 0) { continue; }
            if (remove_key(k)) { ++removed; }
        }
        ASSERT_GT(removed, 0u) << "expected at least one key to be removed in [" << begin << ", " << end << ")";
    }

    void verify_existing_range(uint32_t begin, uint32_t end) {
        for (auto k = begin; k < end; ++k) {
            auto out_v = std::make_unique< V >();
            K key{k};
            auto req = BtreeSingleGetRequest{&key, out_v.get()};
            req.enable_route_tracing();
            auto const ret = this->m_bt->get(req);
            ASSERT_EQ(ret, btree_status_t::success) << "get key=" << k << " failed with " << enum_name(ret);
        }
    }

    std::shared_ptr< BtType > inspectable_bt() const { return std::static_pointer_cast< BtType >(this->m_bt); }

    bnodeid_t first_added_node_id(std::set< bnodeid_t > const& before, std::set< bnodeid_t > const& after) const {
        for (auto const id : after) {
            if (!before.contains(id)) { return id; }
        }
        return empty_bnodeid;
    }

    std::vector< bnodeid_t > added_then_freed_node_ids(std::set< bnodeid_t > const& before,
                                                       std::set< bnodeid_t > const& after_add,
                                                       std::set< bnodeid_t > const& after_free) const {
        std::vector< bnodeid_t > ids;
        for (auto const id : after_add) {
            if (!before.contains(id) && !after_free.contains(id)) { ids.push_back(id); }
        }
        return ids;
    }

    void commit_index_free_queue_until(uint64_t remaining_blks) {
        auto const root_blk = blk_id{this->m_bt->root_node_id()};
        auto* chunk = hs()->device_mgr()->get_chunk_mutable(root_blk.chunk_num());
        RELEASE_ASSERT(chunk != nullptr, "Index chunk not found for root blkid {}", root_blk.to_string());
        auto* vdev = hs()->device_mgr()->get_vdev_mutable(chunk->vdev_id());
        RELEASE_ASSERT(vdev != nullptr, "Index vdev not found for root blkid {}", root_blk.to_string());

        blk_alloc_hints hints;
        hints.application_hint = this->m_bt->ordinal();

        uint64_t consumed{0};
        while (vdev->available_blks() > remaining_blks) {
            blk_id blkid;
            auto status = vdev->alloc_contiguous_blks(1, hints, blkid);
            ASSERT_EQ(status, BlkAllocStatus::SUCCESS)
                << "failed to consume index free queue after " << consumed << " allocations";
            status = vdev->commit_blk(blkid);
            ASSERT_EQ(status, BlkAllocStatus::SUCCESS) << "failed to commit consumed blk " << blkid.to_string();
            ++consumed;
        }
        LOGINFO("Persistently consumed {} index free blks; remaining free blks={}", consumed, vdev->available_blks());
    }
};

TEST_F(IndexCrashCreatedFreedReuseTest, CreatedAndFreedBlkReusedByRecoveryRepair) {
    constexpr uint32_t sparse_step = 100;
    constexpr uint32_t preload_last_key = 2000;
    constexpr uint64_t crash_cp_free_queue_blks = 512;

    LOGINFO("Step 1: preload sparse keys [0, {}] step {} and flush the baseline CP", preload_last_key, sparse_step);
    insert_sparse_multiples(0, preload_last_key, sparse_step);
    test_common::HSTestHelper::trigger_cp(true);

    LOGINFO("Step 1b: persistently consume index free queue so crash-CP created nodes are near recovery queue head");

    // simulate a case that a lot of blk is consumed by other btree node allocation. for example, we have 2 btrees. one
    // is used for reproduce this issue(the current one) , the other is used for consuming blks(receives lots of put
    // request and lead to a lot of  blk allocation). commit_index_free_queue_until is used to consume free blks , just
    // like what the second btree does.
    commit_index_free_queue_until(crash_cp_free_queue_blks);
    update_key(0);
    test_common::HSTestHelper::trigger_cp(true);

    LOGINFO("Step 2: set existing crash flip to crash after journal persistence but before parent flush");
    this->set_basic_flip("crash_flush_on_split_at_parent");

    LOGINFO("Step 3: observe the first current-CP split node, then make that exact blkid created+freed");
    auto const before_first_split = inspectable_bt()->collect_node_ids();
    insert_range_skip_multiples(1, 160, sparse_step);
    auto const after_first_split = inspectable_bt()->collect_node_ids();
    ASSERT_NE(first_added_node_id(before_first_split, after_first_split), empty_bnodeid)
        << "expected first current-CP split to add a node";

    remove_range_skip_multiples(1, 160, sparse_step);
    auto const after_target_merge = inspectable_bt()->collect_node_ids();
    auto const created_freed_node_ids =
        added_then_freed_node_ids(before_first_split, after_first_split, after_target_merge);
    ASSERT_FALSE(created_freed_node_ids.empty()) << "expected a current-CP split node to be freed in the same CP";
    LOGINFO("Found {} created+freed node candidates in the crash CP", created_freed_node_ids.size());

    LOGINFO("Step 4: create many more split records in the same unflushed CP to force recovery repair allocations");
    insert_range_skip_multiples(1, preload_last_key, sparse_step);

    LOGINFO("Step 5: crash and recover through the normal recovery/repair path");
    m_flush_recovery_free_list = true;
    m_recovery_freed_node_ids.clear();
    test_common::HSTestHelper::trigger_cp(false);
    this->wait_for_crash_recovery(true);

    LOGINFO("Step 6: do sanity check");
    // 1 all the recovered nodes should not exist in m_recovery_freed_node_ids either ( should not be freed during
    // recovery)
    auto const recovered_nodes = inspectable_bt()->collect_node_ids();
    for (const auto id : m_recovery_freed_node_ids) {
        ASSERT_FALSE(recovered_nodes.contains(id))
            << "created_freed_node " << id << " was freed and also recovered as a live node";
    }

    // 2 all the created+freed blkids should not be freed during recovery ( should not appear in
    // m_recovery_freed_node_ids)
    for (auto const id : created_freed_node_ids) {
        ASSERT_FALSE(m_recovery_freed_node_ids.contains(id))
            << "created_freed_node " << id << " was freed during recovery";
    }

    LOGINFO("Step 7: fixed recovery detected; no same-CP created+freed blkid was freed, verify writes and reads");
    for (auto k = 100000u; k < 100300u; ++k) {
        insert_key(k);
    }

    for (auto k = 0u; k <= preload_last_key; k += sparse_step) {
        verify_existing_range(k, k + 1);
    }
}

// Regression tests for recovery of ancestors of a pruned (discarded) buffer. Pruning a discarded new leaf N zeroes the
// wait counter of the existing leaf L, which is the last dependency of the level-1 interior A, which in turn is the
// last dependency of the level-2 root P. Repairing A walks the persisted leaf chain, which contains one more leaf than
// A can hold, so repair_links() splits A into A + A'. P must be repaired after that, otherwise P still points to A as
// its edge child and the recovery sanity check aborts with "Last child node [A] of edge node [P] is not edge".
// Previously pruning decremented the whole ancestor chain up front and only queued L and A, so P was never repaired.
//
// Crash CP layout (M = max keys per node, qd = 1 so flush order is deterministic):
//   txn1: split full A under P            -> journal (P, A, [A2])    A2 takes A's upper half and the edge leaf L3
//   txn2: split full L3 under A2          -> journal (A2, L3, [N3])
//   txn3: split full L (A's first child)  -> journal (A, L, [N])     N carries the crash flag
// Flush: N3 -> L3 -> A2 are written, then the crash happens at N. A, L and P are never written.
// Recovery DAG: N -> L -> A -> P, A2 -> A, N3 -> L3 -> A2.
//   - A2 (written, but its up buffer A is not) is pruned first: A waits 2 -> 1.
//   - N (not written) is pruned: L 1 -> 0, so L is queued for repair. A and P still wait on L and A.
//   - N3 and L3 are committed, so L3 goes to pending_bufs; recover_buf(L3) -> A2 (committed), no repair.
//   - Pruned pass: repair L (leaf, no-op), then recover_buf(A): A 1 -> 0, repair of A walks L, c1..c7, L3, N3:
//     M + 1 non-edge children, so A splits into A + A'. Then recover_buf(P): P 1 -> 0, P is repaired with edge A'.
//   - Without that ordering P (on disk: edge = A) fails validation because A no longer has an edge.
struct IndexCrashPrunedAncestorRepairTest : public test_common::HSTestHelper,
                                            BtreeTestHelper< FixedLenBtree >,
                                            public ::testing::Test {
    using T = FixedLenBtree;
    using K = T::KeyType;
    using V = T::ValueType;

    static constexpr uint32_t max_keys = 8;
    static constexpr uint64_t key_step = 100;

    struct InspectableIndexTable : public T::BtreeType {
        using T::BtreeType::BtreeType;

        BtreeNodePtr read_node_for_test(bnodeid_t id) const {
            BtreeNodePtr node;
            auto const ret = this->read_node_impl(id, node);
            RELEASE_ASSERT_EQ(ret, btree_status_t::success, "Failed to read node {}", id);
            return node;
        }
    };

    using BtType = InspectableIndexTable;

    class TestIndexServiceCallbacks : public IndexServiceCallbacks {
    public:
        TestIndexServiceCallbacks(IndexCrashPrunedAncestorRepairTest* test) : m_test{test} {}

        std::shared_ptr< IndexTableBase > on_index_table_found(superblk< index_table_sb >&& sb) override {
            LOGINFO("Index table recovered, root bnode_id {} uuid {} ordinal {} version {}",
                    static_cast< uint64_t >(sb->root_node), boost::uuids::to_string(sb->uuid), sb->ordinal,
                    sb->root_link_version);
            m_test->init_cfg();
            m_test->m_bt = std::make_shared< BtType >(std::move(sb), m_test->m_cfg);
            return m_test->m_bt;
        }

    private:
        IndexCrashPrunedAncestorRepairTest* m_test;
    };

    IndexCrashPrunedAncestorRepairTest() : testing::Test() { this->m_is_multi_threaded = false; }

protected:
    uint8_t max_merge_level_{1};

public:
    void init_cfg() {
        this->m_cfg = BtreeConfig(hs()->index_service().node_size());
        this->m_cfg.m_leaf_node_type = T::leaf_node_type;
        this->m_cfg.m_int_node_type = T::interior_node_type;
        this->m_cfg.m_max_keys_in_node = max_keys;
        this->m_cfg.m_min_keys_in_node = 2;
        this->m_cfg.m_max_merge_level = max_merge_level_;
    }

    void SetUp() override {
        HS_SETTINGS_FACTORY().modifiable_settings([](auto& s) {
            // Flush one buffer at a time so the crash CP write order is deterministic.
            s.generic.cache_max_throttle_cnt = 1;
            s.generic.cp_timer_us = 0x8000000000000000;
            s.resource_limits.dirty_buf_percent = 100;
            HS_SETTINGS_FACTORY().save();
        });

        this->start_homestore(
            "test_index_crash_recovery",
            {{HS_SERVICE::META, {.size_pct = 10.0}},
             {HS_SERVICE::INDEX, {.size_pct = 10.0, .index_svc_cbs = new TestIndexServiceCallbacks(this)}}},
            nullptr, {}, true /* init_device */);
        homestore::hs()->resource_mgr().reset_dirty_buf_qd();
        ASSERT_EQ(homestore::hs()->resource_mgr().get_dirty_buf_qd(), 1u);

        BtreeTestHelper< FixedLenBtree >::SetUp();
        init_cfg();

        auto uuid = boost::uuids::random_generator()();
        auto parent_uuid = boost::uuids::random_generator()();
        this->m_bt = std::make_shared< BtType >(uuid, parent_uuid, 0, this->m_cfg);
        hs()->index_service().add_index_table(this->m_bt);
    }

    void restart_homestore(uint32_t shutdown_delay_sec = 3) override {
        this->params(HS_SERVICE::INDEX).index_svc_cbs = new TestIndexServiceCallbacks(this);
        test_common::HSTestHelper::restart_homestore(shutdown_delay_sec);
        homestore::hs()->resource_mgr().reset_dirty_buf_qd();
    }

    void TearDown() override {
        BtreeTestHelper< FixedLenBtree >::TearDown();
        this->shutdown_homestore(false);
    }

    void insert_key(uint64_t key_num) {
        K key{key_num};
        V value{V::generate_rand()};
        auto req = BtreeSinglePutRequest{&key, &value, btree_put_type::INSERT};
        req.enable_route_tracing();
        auto const ret = this->m_bt->put(req);
        ASSERT_EQ(ret, btree_status_t::success) << "insert key=" << key_num << " failed with " << enum_name(ret);
    }

    void remove_key(uint64_t key_num, bool expect_found) {
        auto out_v = std::make_unique< V >();
        K key{key_num};
        auto req = BtreeSingleRemoveRequest{&key, out_v.get()};
        req.enable_route_tracing();
        auto const ret = this->m_bt->remove(req);
        ASSERT_EQ(ret == btree_status_t::success, expect_found)
            << "remove key=" << key_num << " returned " << enum_name(ret);
    }

    void verify_key(uint64_t key_num) {
        auto out_v = std::make_unique< V >();
        K key{key_num};
        auto req = BtreeSingleGetRequest{&key, out_v.get()};
        auto const ret = this->m_bt->get(req);
        ASSERT_EQ(ret, btree_status_t::success) << "get key=" << key_num << " failed with " << enum_name(ret);
    }

    std::shared_ptr< BtType > inspectable_bt() const { return std::static_pointer_cast< BtType >(this->m_bt); }
    BtreeNodePtr node(bnodeid_t id) const { return inspectable_bt()->read_node_for_test(id); }
    BtreeNodePtr root() const { return node(this->m_bt->root_node_id()); }

    static bnodeid_t edge_id(BtreeNodePtr const& n) {
        return n->has_valid_edge() ? n->get_edge_value().bnode_id() : empty_bnodeid;
    }

    static bnodeid_t nth_child_id(BtreeNodePtr const& n, uint32_t i) {
        BtreeLinkInfo info;
        n->get_nth_value(i, &info, true /* copy */);
        return info.bnode_id();
    }

    struct Shape {
        bnodeid_t p_id{empty_bnodeid};
        bnodeid_t a_id{empty_bnodeid};
        bnodeid_t l_id{empty_bnodeid};
        bnodeid_t l3_id{empty_bnodeid};
        uint64_t l_first_key{0};
        uint64_t next_key{key_step};
        std::vector< uint64_t > persisted_keys;
    };

    // Builds root P (level 2) whose edge child A (level 1) is full, with A's first leaf L and edge leaf L3 full.
    void build_full_edge_interior(Shape& s) {
        static constexpr uint32_t max_shaping_inserts{10000};

        // Splits are preemptive on descent, so a full A splits on the next insert routed through it. Build A up to M-1
        // entries first, fill its first and edge leaves, then split a middle leaf so A becomes full last.
        LOGINFO("Step 1: ascending inserts until root P is level 2 and its edge child A has {} entries", max_keys - 1);
        bool shaped{false};
        for (uint32_t i = 0; (i < max_shaping_inserts) && !shaped; ++i) {
            ASSERT_NO_FATAL_FAILURE(insert_key(s.next_key));
            s.persisted_keys.push_back(s.next_key);
            s.next_key += key_step;

            auto const p = root();
            if (p->level() < 2) { continue; }
            ASSERT_EQ(p->level(), 2u) << "tree grew beyond 3 levels before reaching the desired shape";
            shaped = (node(edge_id(p))->total_entries() == max_keys - 1);
        }
        ASSERT_TRUE(shaped) << "failed to shape the tree";

        auto p = root();
        auto a = node(edge_id(p));
        s.p_id = p->node_id();
        s.a_id = a->node_id();
        s.l_id = nth_child_id(a, 0);
        s.l3_id = edge_id(a);
        auto const x_id = nth_child_id(a, 1);
        ASSERT_NE(x_id, s.l3_id);

        LOGINFO("Step 2: fill A's first child L to {} entries with in-between keys", max_keys);
        s.l_first_key = node(s.l_id)->get_first_key< K >().key();
        for (uint64_t k = s.l_first_key + 1; node(s.l_id)->total_entries() < max_keys; ++k) {
            ASSERT_LT(k - s.l_first_key, key_step) << "ran out of keys while filling L";
            ASSERT_NO_FATAL_FAILURE(insert_key(k));
            s.persisted_keys.push_back(k);
        }

        LOGINFO("Step 3: fill A's edge leaf L3 to {} entries with ascending keys", max_keys);
        for (uint32_t i = 0; node(s.l3_id)->total_entries() < max_keys; ++i) {
            ASSERT_LT(i, max_keys) << "L3 did not fill up as expected";
            ASSERT_NO_FATAL_FAILURE(insert_key(s.next_key));
            s.persisted_keys.push_back(s.next_key);
            s.next_key += key_step;
        }

        LOGINFO("Step 4: fill and split A's middle child X so that A becomes full without splitting");
        auto const x_first_key = node(x_id)->get_first_key< K >().key();
        for (uint64_t k = x_first_key + 1; node(s.a_id)->total_entries() < max_keys; ++k) {
            ASSERT_LT(k - x_first_key, key_step) << "ran out of keys while filling X";
            ASSERT_NO_FATAL_FAILURE(insert_key(k));
            s.persisted_keys.push_back(k);
        }

        p = root();
        a = node(s.a_id);
        auto const l = node(s.l_id);
        auto const l3 = node(s.l3_id);
        ASSERT_EQ(p->node_id(), s.p_id);
        ASSERT_EQ(p->level(), 2u);
        ASSERT_LT(p->total_entries(), max_keys - 1) << "P must not split in the crash CP";
        ASSERT_EQ(edge_id(p), s.a_id) << "A must be P's edge child";
        ASSERT_EQ(a->level(), 1u);
        ASSERT_EQ(a->total_entries(), max_keys) << "A must be full";
        ASSERT_EQ(a->next_bnode(), empty_bnodeid) << "A must be the rightmost level-1 node";
        ASSERT_EQ(nth_child_id(a, 0), s.l_id);
        ASSERT_EQ(edge_id(a), s.l3_id);
        ASSERT_NE(s.l_id, s.l3_id);
        ASSERT_EQ(l->total_entries(), max_keys) << "L must be full";
        ASSERT_EQ(l3->total_entries(), max_keys) << "L3 must be full";
        ASSERT_EQ(l3->next_bnode(), empty_bnodeid);
        LOGINFO("Baseline shape: P={} A={} L={} L3={}\n  P: {}\n  A: {}\n  L: {}\n  L3: {}", s.p_id, s.a_id, s.l_id,
                s.l3_id, p->to_string(), a->to_string(), l->to_string(), l3->to_string());
    }

    // In the crash CP: split A (new A2), split L3 under A2 (new N3), then split L under A (new N, crash flag), and
    // flush. With qd = 1 the flush writes N3 -> L3 -> A2 and crashes at N, so A, L and P are never written.
    void crash_after_edge_interior_split(Shape& s) {
        LOGINFO("Step 5 (crash CP): insert a key above max -> split A (new A2) then split L3 (new N3)");
        auto const above_max_key = s.next_key;
        ASSERT_NO_FATAL_FAILURE(insert_key(above_max_key));
        // above_max_key lands in N3, which is written before the crash, so it must survive recovery.
        s.persisted_keys.push_back(above_max_key);
        s.next_key += key_step;
        auto a = node(s.a_id);
        auto const a2_id = a->next_bnode();
        ASSERT_NE(a2_id, empty_bnodeid) << "A must have split";
        auto const a2 = node(a2_id);
        auto const n3_id = edge_id(a2);
        ASSERT_NE(n3_id, s.l3_id) << "L3 must have split";
        ASSERT_EQ(nth_child_id(a2, a2->total_entries() - 1), s.l3_id);
        ASSERT_EQ(node(s.l3_id)->next_bnode(), n3_id);
        ASSERT_EQ(edge_id(root()), a2_id);

        LOGINFO("Step 6 (crash CP): arm crash on the new right child of the next split, then split L (new N)");
        this->set_basic_flip("crash_flush_on_split_at_right_child");
        // This key lives only in N, which is never written, so it is expected to be lost.
        ASSERT_NO_FATAL_FAILURE(insert_key(s.l_first_key + max_keys));
        a = node(s.a_id);
        ASSERT_EQ(nth_child_id(a, 0), s.l_id);
        auto const n_id = nth_child_id(a, 1);
        ASSERT_EQ(node(s.l_id)->next_bnode(), n_id);
        ASSERT_EQ(edge_id(root()), a2_id) << "P must not change in the crash CP";

        LOGINFO("Crash CP node ids: P={} A={} A2={} L={} N={} L3={} N3={}", s.p_id, s.a_id, a2_id, s.l_id, n_id,
                s.l3_id, n3_id);
        // Recovery processes new buffers in blkid order. The bug requires A2 to be pruned before N, so that N's pruning
        // is the one that drives A's wait counter to zero.
        ASSERT_LT(a2_id, n_id) << "precondition: A2 must be processed before N during recovery";

        LOGINFO("Step 7: flush the crash CP (N3, L3, A2 are written, crash at N) and recover");
        test_common::HSTestHelper::trigger_cp(false);
        this->wait_for_crash_recovery(true);
    }

    void verify_tree(std::vector< uint64_t > const& keys) {
        auto const r = root();
        auto const r_edge = node(edge_id(r));
        ASSERT_TRUE(r_edge->is_leaf() || r_edge->has_valid_edge())
            << "root edge child is not an edge node: root=" << r->to_string() << " edge=" << r_edge->to_string();
        ASSERT_NO_THROW(this->m_bt->audit_tree());
        for (auto const k : keys) {
            ASSERT_NO_FATAL_FAILURE(verify_key(k));
        }
    }

    void verify_recovered_and_reloaded_tree(std::vector< uint64_t > const& keys) {
        LOGINFO("Step 8: verify the recovered tree");
        ASSERT_NO_FATAL_FAILURE(verify_tree(keys));

        LOGINFO("Step 9: flush, restart cleanly and verify the repaired tree as reloaded from disk");
        test_common::HSTestHelper::trigger_cp(true);
        this->restart_homestore();
        ASSERT_NO_FATAL_FAILURE(verify_tree(keys));
    }
};

// P's only dependency is A, whose only remaining dependency is L, whose only dependency is the discarded N. Repairing A
// splits it, so P must be repaired after A to pick up A's new right sibling as its edge child.
TEST_F(IndexCrashPrunedAncestorRepairTest, MissedGrandparentRepairAfterEdgeInteriorRepairSplit) {
    Shape s;
    ASSERT_NO_FATAL_FAILURE(build_full_edge_interior(s));
    test_common::HSTestHelper::trigger_cp(true);
    ASSERT_NO_FATAL_FAILURE(crash_after_edge_interior_split(s));
    ASSERT_NO_FATAL_FAILURE(verify_recovered_and_reloaded_tree(s.persisted_keys));
}

// Variant where P also waits on a committed sibling chain: split P's first child B in the crash CP, so B2 and B are
// written and B is in pending_bufs. The pending pass (recover_buf(B) -> P) runs before the pruned pass. If A's
// dependency on L were released during pruning, it would bring P to zero and repair P before the pruned pass repairs
// (and splits) A, so merely queueing every zeroed ancestor during pruning is not enough: P must wait for A's repair.
//   txn0: split full B under P -> journal (P, B, [B2]); flush writes B2 -> B (P waits 2 -> 1) before N3 -> L3 -> A2.
TEST_F(IndexCrashPrunedAncestorRepairTest, RootRepairedBeforePrunedEdgeInteriorRepairSplit) {
    Shape s;
    ASSERT_NO_FATAL_FAILURE(build_full_edge_interior(s));

    LOGINFO("Step 4b: fill P's first child B to {} entries by splitting its leaves with in-between keys", max_keys);
    auto const b_id = nth_child_id(root(), 0);
    ASSERT_NE(b_id, s.a_id);
    auto const b_first_key = node(b_id)->get_first_key< K >().key();
    for (uint64_t k = b_first_key + 1; node(b_id)->total_entries() < max_keys; ++k) {
        ASSERT_LT(k - b_first_key, key_step) << "ran out of keys while filling B";
        ASSERT_NO_FATAL_FAILURE(insert_key(k));
        s.persisted_keys.push_back(k);
    }
    auto const b = node(b_id);
    ASSERT_EQ(b->level(), 1u);
    ASSERT_EQ(b->next_bnode(), s.a_id);
    ASSERT_EQ(edge_id(root()), s.a_id);
    ASSERT_EQ(root()->total_entries(), 1u);
    auto const b_first_leaf = node(nth_child_id(b, 0));
    ASSERT_LT(b_first_leaf->total_entries(), max_keys) << "B's first leaf must have room";
    ASSERT_GT(b_first_key, 0u);
    test_common::HSTestHelper::trigger_cp(true);

    LOGINFO("Step 4c (crash CP): insert a key below min -> split B (new B2) under P");
    auto const below_min_key = b_first_key - 1;
    ASSERT_NO_FATAL_FAILURE(insert_key(below_min_key));
    // The in-place leaf update is written before the crash, so the key must survive recovery.
    s.persisted_keys.push_back(below_min_key);
    auto const b2_id = node(b_id)->next_bnode();
    ASSERT_NE(b2_id, s.a_id) << "B must have split";
    ASSERT_EQ(node(b2_id)->next_bnode(), s.a_id);
    LOGINFO("Crash CP node ids: B={} B2={}", b_id, b2_id);

    ASSERT_NO_FATAL_FAILURE(crash_after_edge_interior_split(s));
    ASSERT_NO_FATAL_FAILURE(verify_recovered_and_reloaded_tree(s.persisted_keys));
}

// Interior merges are needed to leave a level-2 root with only its edge child.
struct IndexCrashPrunedRootCollapseTest : public IndexCrashPrunedAncestorRepairTest {
    IndexCrashPrunedRootCollapseTest() { this->max_merge_level_ = 2; }

protected:
    struct CollapseShape {
        bnodeid_t r_id{empty_bnodeid};
        bnodeid_t c0_id{empty_bnodeid};
        bnodeid_t l_id{empty_bnodeid};
        uint64_t l_first_key{0};
        uint64_t next_key{0};
        std::vector< uint64_t > keys;
    };

    // Persists a level-2 root R with no entries whose only (edge) child C0 is a level-1 node with room for one more
    // child, and whose first leaf L is full.
    void build_collapsible_root(CollapseShape& s, bool merge_in_crash_cp = false) {
        static constexpr uint32_t max_shaping_ops{10000};
        s.next_key = key_step;

        LOGINFO("Step 1: ascending inserts until root R is level 2");
        for (uint32_t i = 0; (i < max_shaping_ops) && (root()->level() < 2); ++i) {
            ASSERT_NO_FATAL_FAILURE(insert_key(s.next_key));
            s.keys.push_back(s.next_key);
            s.next_key += key_step;
        }
        ASSERT_EQ(root()->level(), 2u);
        s.r_id = root()->node_id();
        if (merge_in_crash_cp) { test_common::HSTestHelper::trigger_cp(true); }

        // A merge only pulls right siblings into a minimal child, so drain R's first child until it merges with the
        // edge.
        LOGINFO("Step 2: remove the smallest keys until R's children merge and R is left with only its edge child");
        for (uint32_t i = 0; (i < max_shaping_ops) && (root()->total_entries() > 0); ++i) {
            ASSERT_FALSE(s.keys.empty());
            ASSERT_NO_FATAL_FAILURE(remove_key(s.keys.front(), true /* expect_found */));
            s.keys.erase(s.keys.begin());
        }
        ASSERT_EQ(root()->node_id(), s.r_id) << "R must not have collapsed yet";
        ASSERT_EQ(root()->level(), 2u);
        ASSERT_EQ(root()->total_entries(), 0u);
        s.c0_id = edge_id(root());
        auto const c0 = node(s.c0_id);
        ASSERT_EQ(c0->level(), 1u);
        ASSERT_LT(c0->total_entries(), max_keys - 1) << "C0 must have room for the split of L";

        LOGINFO("Step 3: fill C0's first leaf L with in-between keys");
        s.l_id = nth_child_id(c0, 0);
        s.l_first_key = node(s.l_id)->get_first_key< K >().key();
        for (uint64_t k = s.l_first_key + 1; node(s.l_id)->total_entries() < max_keys; ++k) {
            ASSERT_LT(k - s.l_first_key, key_step) << "ran out of keys while filling L";
            ASSERT_NO_FATAL_FAILURE(insert_key(k));
            s.keys.push_back(k);
        }
        ASSERT_EQ(nth_child_id(node(s.c0_id), 0), s.l_id);
        if (!merge_in_crash_cp) { test_common::HSTestHelper::trigger_cp(true); }
    }

    // Crashes in the crash CP and recovers. With second_crash, the recovery CP is skipped and the process crashes again
    // right after recovery, so the same journal is recovered again over the nodes the first recovery rewrote.
    void crash_and_recover(bool second_crash) {
        if (second_crash) { this->set_basic_flip("skip_cp_after_index_root_recovery"); }
        test_common::HSTestHelper::trigger_cp(false);
        this->wait_for_crash_recovery(true);
        if (second_crash) {
            LOGINFO("Crash again before the recovery CP, root={}", this->m_bt->root_node_id());
            hs()->crash_simulator().set_will_crash(true);
            hs()->crash_simulator().crash();
            this->wait_for_crash_recovery(true);
        }
    }

    // Crash CP: txn1 collapses R into C0, txn2 splits L into new N with the given crash flip armed. Returns the key
    // that was inserted to split L.
    void collapse_and_split_first_leaf(CollapseShape const& s, std::string const& crash_flip, uint64_t& split_key,
                                       bool second_crash = false) {
        LOGINFO("Step 4 (crash CP): remove a missing key to collapse R into C0, then split L with flip {}", crash_flip);
        ASSERT_NO_FATAL_FAILURE(remove_key(s.next_key, false /* expect_found */));
        ASSERT_EQ(root()->node_id(), s.c0_id) << "R must have collapsed into C0";
        this->set_basic_flip(crash_flip);
        split_key = s.l_first_key + max_keys;
        ASSERT_NO_FATAL_FAILURE(insert_key(split_key));
        auto const n_id = node(s.l_id)->next_bnode();
        ASSERT_EQ(nth_child_id(node(s.c0_id), 1), n_id) << "L must have split";
        LOGINFO("Crash CP node ids: R={} C0={} L={} N={}", s.r_id, s.c0_id, s.l_id, n_id);
        crash_and_recover(second_crash);
    }

    void collapse_and_repair_split(bool second_crash);

    void verify_collapse_rolled_back(CollapseShape const& s, std::vector< uint64_t > const& keys) {
        LOGINFO("Step 5: the uncommitted collapse is rolled back, R is still the root");
        ASSERT_EQ(this->m_bt->root_node_id(), s.r_id);
        ASSERT_EQ(nth_child_id(root(), 0), s.c0_id);
        ASSERT_NO_FATAL_FAILURE(verify_recovered_and_reloaded_tree(keys));
        ASSERT_EQ(this->m_bt->root_node_id(), s.r_id);
    }
};

// A root collapse that is not committed in the crashed CP must not be published by repairing C0, the child the
// collapse promoted. The previous CP leaves root R (level 2) with no entries and only its edge child C0 (level 1). In
// the crash CP:
//   txn1: collapse R            -> journal (meta, in place C0)  C0 becomes the root, R's blk free is deferred to the CP
//   txn2: split full L under C0 -> journal (C0, L, [N])
// Recovery DAG: meta <- C0 <- L <- N. C0 is never written, so neither is the meta buffer nor R's free: the persisted
// root is still R, with C0 as its edge child. C0 must be repaired as an ordinary child of R; publishing it as the root
// would leak R's blk.
//
// Here N carries the crash flag, so N is pruned, L is queued for repair and C0 is released after L's repair.
TEST_F(IndexCrashPrunedRootCollapseTest, UncommittedRootCollapseNotPublishedByPrunedRepair) {
    CollapseShape s;
    ASSERT_NO_FATAL_FAILURE(build_collapsible_root(s));
    uint64_t split_key{0};
    ASSERT_NO_FATAL_FAILURE(collapse_and_split_first_leaf(s, "crash_flush_on_split_at_right_child", split_key));
    // split_key went to L or N, neither of which was written, so it is expected to be lost.
    ASSERT_NO_FATAL_FAILURE(verify_collapse_rolled_back(s, s.keys));
}

// Recovery rewrites C0 with the crashed cp id. If the process crashes again before the recovery CP, C0 looks committed
// when the same journal is recovered again, and the collapse must still be rolled back rather than published.
TEST_F(IndexCrashPrunedRootCollapseTest, UncommittedRootCollapseRollbackSurvivesSecondCrash) {
    CollapseShape s;
    ASSERT_NO_FATAL_FAILURE(build_collapsible_root(s));
    uint64_t split_key{0};
    ASSERT_NO_FATAL_FAILURE(
        collapse_and_split_first_leaf(s, "crash_flush_on_split_at_right_child", split_key, true /* second_crash */));
    ASSERT_NO_FATAL_FAILURE(verify_collapse_rolled_back(s, s.keys));
}

// Same as above, but C0 carries the crash flag: N and L are both written, so N is committed, L is in pending_bufs and
// C0 is released by the pending pass (recover_buf(L) -> C0).
TEST_F(IndexCrashPrunedRootCollapseTest, UncommittedRootCollapseNotPublishedByPendingRepair) {
    CollapseShape s;
    ASSERT_NO_FATAL_FAILURE(build_collapsible_root(s));
    uint64_t split_key{0};
    ASSERT_NO_FATAL_FAILURE(collapse_and_split_first_leaf(s, "crash_flush_on_split_at_parent", split_key));
    // L and N were written, and repairing C0 links N, so split_key survives.
    auto keys = s.keys;
    keys.push_back(split_key);
    ASSERT_NO_FATAL_FAILURE(verify_collapse_rolled_back(s, keys));
}

// Same uncommitted collapse, but repairing C0 splits it, so R has to be repaired after C0 to link C0's new right
// sibling. The previous CP leaves R with no entries and C0 full (9 leaves L0..L8, L0 full). In the crash CP:
//   remove: collapse R into C0, then reduce L4, L5, L6 to 1 key each
//   remove: merge L4, L5, L6 into L4 (L5, L6 freed)        -> C0 has 7 children
//   insert: split L0 into L0 + N0                           -> C0 has 8 children
//   insert: fill L4 and split it into L4 + N4 (crash flag)  -> C0 has 9 children
// N4 is the last dirty buf and L4 waits for it, so N0 and L0 are written before the crash, while N4 (not counting the
// root transition preflush), L4, C0 and the meta buffer are not. Recovery discards the merge and N4, so repairing C0
// walks L0, N0, L1..L8: 10 children, one more than C0 can hold.
void IndexCrashPrunedRootCollapseTest::collapse_and_repair_split(bool second_crash) {
    static constexpr uint32_t max_shaping_ops{10000};
    static constexpr uint32_t first_merged_leaf{4};
    CollapseShape s;
    ASSERT_NO_FATAL_FAILURE(build_collapsible_root(s));

    LOGINFO("Step 4: ascending inserts until C0 is full");
    for (uint32_t i = 0; (i < max_shaping_ops) && (node(s.c0_id)->total_entries() < max_keys); ++i) {
        ASSERT_NO_FATAL_FAILURE(insert_key(s.next_key));
        s.keys.push_back(s.next_key);
        s.next_key += key_step;
    }
    ASSERT_EQ(root()->node_id(), s.r_id);
    ASSERT_EQ(root()->total_entries(), 0u);
    ASSERT_EQ(edge_id(root()), s.c0_id);
    ASSERT_EQ(node(s.c0_id)->total_entries(), max_keys);
    ASSERT_EQ(nth_child_id(node(s.c0_id), 0), s.l_id);
    ASSERT_EQ(node(s.l_id)->total_entries(), max_keys);
    std::array< bnodeid_t, 3 > merged_ids;
    for (uint32_t i = 0; i < merged_ids.size(); ++i) {
        merged_ids[i] = nth_child_id(node(s.c0_id), first_merged_leaf + i);
        ASSERT_GE(node(merged_ids[i])->total_entries(), 2u);
    }
    test_common::HSTestHelper::trigger_cp(true);

    LOGINFO("Step 5 (crash CP): collapse R into C0, then reduce the leaves to be merged to 1 key each");
    for (auto it = merged_ids.rbegin(); it != merged_ids.rend(); ++it) {
        while (node(*it)->total_entries() > 1) {
            ASSERT_NO_FATAL_FAILURE(remove_key(node(*it)->get_last_key< K >().key(), true /* expect_found */));
        }
    }
    ASSERT_EQ(root()->node_id(), s.c0_id) << "R must have collapsed into C0";

    LOGINFO("Step 6 (crash CP): merge the leaves into {}", merged_ids[0]);
    ASSERT_NO_FATAL_FAILURE(remove_key(node(merged_ids[0])->get_first_key< K >().key(), true /* expect_found */));
    ASSERT_EQ(node(s.c0_id)->total_entries(), max_keys - 2) << "the 3 leaves must have merged into one";
    ASSERT_EQ(nth_child_id(node(s.c0_id), first_merged_leaf), merged_ids[0]);
    ASSERT_EQ(node(merged_ids[0])->total_entries(), 2u);

    LOGINFO("Step 7 (crash CP): split L0");
    auto const l0_split_key = s.l_first_key + max_keys;
    ASSERT_NO_FATAL_FAILURE(insert_key(l0_split_key));
    auto const n0_id = nth_child_id(node(s.c0_id), 1);
    ASSERT_EQ(node(s.l_id)->next_bnode(), n0_id) << "L0 must have split";

    LOGINFO("Step 8 (crash CP): fill {} and split it with the crash flag on its new node", merged_ids[0]);
    auto const l4 = node(merged_ids[0]);
    auto const fill_begin = l4->get_first_key< K >().key() + 1;
    ASSERT_GT(l4->get_last_key< K >().key(), fill_begin + max_keys) << "not enough keys between the merged keys";
    uint64_t fill_key{fill_begin};
    while (node(merged_ids[0])->total_entries() < max_keys) {
        ASSERT_NO_FATAL_FAILURE(insert_key(fill_key++));
    }
    this->set_basic_flip("crash_flush_on_split_at_right_child");
    ASSERT_NO_FATAL_FAILURE(insert_key(fill_key));
    auto const n4_id = node(merged_ids[0])->next_bnode();
    // N0 sits right after L0, so L4 and N4 are one slot further right than before step 7.
    ASSERT_EQ(nth_child_id(node(s.c0_id), first_merged_leaf + 2), n4_id) << "L4 must have split";
    ASSERT_EQ(node(s.c0_id)->total_entries(), max_keys);
    LOGINFO("Crash CP node ids: R={} C0={} L0={} N0={} L4={} L5={} L6={} N4={}", s.r_id, s.c0_id, s.l_id, n0_id,
            merged_ids[0], merged_ids[1], merged_ids[2], n4_id);
    crash_and_recover(second_crash);

    // The merge and the removals were not written, so the removed keys are back; the keys inserted into L4 are lost.
    auto keys = s.keys;
    keys.push_back(l0_split_key);
    ASSERT_NO_FATAL_FAILURE(verify_collapse_rolled_back(s, keys));
}

TEST_F(IndexCrashPrunedRootCollapseTest, UncommittedRootCollapseRepairSplitRepairsPersistedRoot) {
    collapse_and_repair_split(false /* second_crash */);
}

// Same as above, but the process crashes again before the recovery CP. The first recovery wrote C0, its split off
// sibling and R with the crashed cp id, and recovering the same journal again must keep R as the root.
TEST_F(IndexCrashPrunedRootCollapseTest, UncommittedRootCollapseRepairSplitSurvivesSecondCrash) {
    collapse_and_repair_split(true /* second_crash */);
#if 0
    // Known issue, not fixed yet: blks allocated by recovery repair (here C0's split off sibling) are lost if the
    // process crashes again before the recovery CP. The second recovery finds the sibling already written with the
    // crashed cp id and does not allocate it again, so it stays free in the on-disk bitmap while R references it.
    auto const r = root();
    std::vector< bnodeid_t > children{edge_id(r)};
    for (uint32_t i = 0; i < r->total_entries(); ++i) {
        children.push_back(nth_child_id(r, i));
    }
    for (auto const id : children) {
        blk_id const blk{id};
        ASSERT_TRUE(hs()->device_mgr()->get_chunk(blk.chunk_num())->blk_allocator()->is_blk_alloced_on_disk(blk, true))
            << "child " << id << " of the root is free on disk";
    }
#endif
}

// A committed collapse followed by a root split in the same CP: R collapses into C0, then C0 splits as the root, so
// the new root S and C0 are both linked under the meta buffer. The crash comes right after the meta buffer is written,
// so S is the persisted root and was written in the crashed CP, like a root stamped by an earlier rollback. The
// collapse must not be rolled back, and S and its children must stay allocated.
TEST_F(IndexCrashPrunedRootCollapseTest, CommittedRootCollapseThenRootSplitKeepsNewRoot) {
    static constexpr uint32_t max_shaping_ops{10000};
    CollapseShape s;
    ASSERT_NO_FATAL_FAILURE(build_collapsible_root(s));

    LOGINFO("Step 4 (crash CP): remove a missing key to collapse R into C0, then insert until C0 splits as the root");
    ASSERT_NO_FATAL_FAILURE(remove_key(s.next_key, false /* expect_found */));
    ASSERT_EQ(root()->node_id(), s.c0_id) << "R must have collapsed into C0";
    for (uint32_t i = 0; (i < max_shaping_ops) && (root()->node_id() == s.c0_id); ++i) {
        ASSERT_NO_FATAL_FAILURE(insert_key(s.next_key));
        s.next_key += key_step;
    }
    auto const s_id = root()->node_id();
    ASSERT_NE(s_id, s.c0_id) << "C0 must have split as the root";
    ASSERT_EQ(root()->level(), 2u);
    LOGINFO("Crash CP node ids: R={} C0={} S={}", s.r_id, s.c0_id, s_id);

    this->set_basic_flip("crash_flush_after_meta");
    hs()->crash_simulator().set_will_crash(true);
    ASSERT_NO_FATAL_FAILURE(crash_and_recover(false /* second_crash */));
    ASSERT_EQ(this->m_bt->root_node_id(), s_id);
    // Only the keys of the previous CP are certain to be durable: leaves updated without a split are not ordered before
    // the meta buffer.
    ASSERT_NO_FATAL_FAILURE(verify_recovered_and_reloaded_tree(s.keys));
    ASSERT_EQ(this->m_bt->root_node_id(), s_id);

    auto const r = root();
    std::vector< bnodeid_t > ids{r->node_id(), edge_id(r)};
    for (uint32_t i = 0; i < r->total_entries(); ++i) {
        ids.push_back(nth_child_id(r, i));
    }
    for (auto const id : ids) {
        blk_id const blk{id};
        ASSERT_TRUE(hs()->device_mgr()->get_chunk(blk.chunk_num())->blk_allocator()->is_blk_alloced_on_disk(blk, true))
            << "node " << id << " is free on disk";
    }
}

// Known issue, not fixed yet: if C0 absorbed its right siblings in the same CP as the collapse, C0 is dirtied before
// the collapse with R as its up buffer, so the meta buffer created by the collapse has no down buffers and is written
// at the start of the CP flush. The persisted root becomes C0 before C0 is written, and recovery keeps C0, as of the
// previous CP (a level-1 node with no edge), as the root.
//   build: CP after R reaches level 2
//   crash CP: merge R's children into C0, collapse R into C0, split L (crash flag on N, the last dirtied buffer)
// Only the meta buffer and the merges' unreferenced new nodes are written before the crash, so the collapse must be
// rolled back and the keys of the previous CP must be intact.
TEST_F(IndexCrashPrunedRootCollapseTest, DISABLED_RootCollapseAfterMergeInSameCpNotPublishedBeforeChild) {
    CollapseShape s;
    ASSERT_NO_FATAL_FAILURE(build_collapsible_root(s, true /* merge_in_crash_cp */));
    std::vector< uint64_t > committed_keys;
    for (uint64_t k = key_step; k < s.next_key; k += key_step) {
        committed_keys.push_back(k);
    }
    uint64_t split_key{0};
    ASSERT_NO_FATAL_FAILURE(collapse_and_split_first_leaf(s, "crash_flush_on_split_at_right_child", split_key));
    ASSERT_EQ(this->m_bt->root_node_id(), s.r_id);
    ASSERT_NO_FATAL_FAILURE(verify_recovered_and_reloaded_tree(committed_keys));
    ASSERT_EQ(this->m_bt->root_node_id(), s.r_id);
}
#endif

int main(int argc, char* argv[]) {
    int parsed_argc{argc};
    ::testing::GTEST_FLAG(filter) = "-*long_running*";
    ::testing::InitGoogleTest(&parsed_argc, argv);
    SISL_OPTIONS_LOAD(parsed_argc, argv, logging, test_index_crash_recovery, iomgr, test_common_setup);
    sisl::logging::SetLogger("test_index_crash_recovery");
    spdlog::set_pattern("[%D %T%z] [%^%L%$] [%t] %v");
    if (SISL_OPTIONS.count("seed")) {
        auto seed = SISL_OPTIONS["seed"].as< uint64_t >();
        LOGINFO("Using seed {} to sow the random generation", seed);
        g_re.seed(seed);
    } else {
        auto seed = std::chrono::system_clock::now().time_since_epoch().count();
        LOGINFO("No seed provided. Using randomly generated seed: {}", seed);
        g_re.seed(seed);
    }

#ifdef _PRERELEASE
    return RUN_ALL_TESTS();
#else
    return 0;
#endif
}
