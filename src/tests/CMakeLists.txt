cmake_minimum_required(VERSION 3.13)

# Run every test through stack_dump_launcher.sh (CMake >= 3.29 applies CMAKE_TEST_LAUNCHER to the test executables
# created below): a test that hangs prints the stacks of all its threads before the ctest timeout kills it.
set(CMAKE_TEST_LAUNCHER ${CMAKE_CURRENT_SOURCE_DIR}/stack_dump_launcher.sh)

include_directories (BEFORE ../include/)
include_directories (BEFORE ../lib/)
include_directories (BEFORE ../tests/)
include_directories (BEFORE .)
add_subdirectory(test_scripts)

file(COPY "${CMAKE_CURRENT_SOURCE_DIR}/test_data/" DESTINATION "${CMAKE_CURRENT_BINARY_DIR}/test_data/")

can_build_nonio_tests(build_nonio_tests)
if (${build_nonio_tests})
    link_directories(${spdk_LIB_DIRS} ${dpdk_LIB_DIRS})

    set_source_files_properties(test_blkalloc.cpp PROPERTIES COMPILE_OPTIONS "-Wno-sign-compare" )
    add_executable(test_blkalloc)
    target_sources(test_blkalloc PRIVATE test_blkalloc.cpp $<TARGET_OBJECTS:hs_blkalloc>)
    target_link_libraries(test_blkalloc homestore ${COMMON_TEST_DEPS} )
    add_test(NAME BlkAlloc COMMAND test_blkalloc)

    add_executable(test_blk_cache_queue)
    target_sources(test_blk_cache_queue PRIVATE test_blk_cache_queue.cpp ../lib/blkalloc/blk_cache_queue.cpp)
    target_link_libraries(test_blk_cache_queue homestore ${COMMON_TEST_DEPS} )
    add_test(NAME BlkCacheQueue COMMAND test_blk_cache_queue)

    set(TEST_JOURNAL_VDEV_SOURCES test_journal_vdev.cpp)
    add_executable(test_journal_vdev ${TEST_JOURNAL_VDEV_SOURCES})
    target_link_libraries(test_journal_vdev homestore ${COMMON_TEST_DEPS} GTest::gmock)
    add_test(NAME JournalVDev COMMAND test_journal_vdev)

    set(TEST_BTREENODE_SOURCE_FILES test_btree_node.cpp)
    add_executable(test_btree_node ${TEST_BTREENODE_SOURCE_FILES})
    target_link_libraries(test_btree_node ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME BtreeNode COMMAND test_btree_node)

    set(TEST_MEMBTREE_SOURCE_FILES test_mem_btree.cpp)
    add_executable(test_mem_btree ${TEST_MEMBTREE_SOURCE_FILES})
    target_link_libraries(test_mem_btree homestore ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME MemBtree COMMAND test_mem_btree)
    set_tests_properties(MemBtree PROPERTIES TIMEOUT 1200)

    add_executable(test_blk_read_tracker)
    target_sources(test_blk_read_tracker PRIVATE test_blk_read_tracker.cpp ../lib/blkdata_svc/blk_read_tracker.cpp ../lib/blkalloc/blk.cpp)
    target_link_libraries(test_blk_read_tracker ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME BlkReadTracker COMMAND test_blk_read_tracker)

    set(TEST_PDEV_SOURCES test_pdev.cpp)
    add_executable(test_physical_device ${TEST_PDEV_SOURCES})
    target_link_libraries(test_physical_device homestore ${COMMON_TEST_DEPS} GTest::gmock)
    add_test(NAME PhysicalDev COMMAND test_physical_device)

    set(TEST_DEV_MGR_SOURCES test_device_manager.cpp)
    add_executable(test_device_manager ${TEST_DEV_MGR_SOURCES})
    target_link_libraries(test_device_manager homestore ${COMMON_TEST_DEPS} GTest::gmock)
    add_test(NAME DeviceManager COMMAND test_device_manager)

    add_executable(test_append_blk_allocator)
    target_sources(test_append_blk_allocator PRIVATE test_append_blkalloc.cpp)
    target_link_libraries(test_append_blk_allocator homestore ${COMMON_TEST_DEPS} GTest::gmock)
    add_test(NAME AppendBlkAlloc COMMAND test_append_blk_allocator)
    set_property(TEST AppendBlkAlloc PROPERTY ENVIRONMENT "ASAN_OPTIONS=detect_stack_use_after_return=true")

    set(TEST_BLKID_SOURCES test_blkid.cpp ../lib/blkalloc/blk.cpp)
    add_executable(test_blkid ${TEST_BLKID_SOURCES})
    target_link_libraries(test_blkid ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME TestBlkid COMMAND test_blkid)

endif()

can_build_io_tests(io_tests)
if (${io_tests})
    set(TEST_INDEXBTREE_SOURCE_FILES test_index_gc.cpp)
    add_executable(test_index_gc ${TEST_INDEXBTREE_SOURCE_FILES})
    target_link_libraries(test_index_gc homestore ${COMMON_TEST_DEPS} GTest::gtest)

    set(TEST_INDEXBTREE_SOURCE_FILES test_index_btree.cpp)
    add_executable(test_index_btree ${TEST_INDEXBTREE_SOURCE_FILES})
    target_link_libraries(test_index_btree homestore ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME IndexBtree COMMAND test_index_btree)
    set_property(TEST IndexBtree PROPERTY ENVIRONMENT "ASAN_OPTIONS=detect_stack_use_after_return=true")
    set_tests_properties(IndexBtree PROPERTIES TIMEOUT 1200)

    set(TEST_RECOVERY_INDEX_SOURCE_FILES test_index_crash_recovery.cpp)
    add_executable(test_index_crash_recovery ${TEST_RECOVERY_INDEX_SOURCE_FILES})
    target_link_libraries(test_index_crash_recovery homestore ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME IndexCrashRecovery COMMAND test_index_crash_recovery)
    set_property(TEST IndexCrashRecovery PROPERTY ENVIRONMENT "ASAN_OPTIONS=detect_stack_use_after_return=true")

    set(TEST_RECOVERY_INDEX_SOURCE_FILES test_index_chunk_selector.cpp)
    add_executable(test_index_chunk_selector ${TEST_RECOVERY_INDEX_SOURCE_FILES})
    target_link_libraries(test_index_chunk_selector homestore ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME IndexChunkSelector COMMAND test_index_chunk_selector)
    set_property(TEST IndexChunkSelector PROPERTY ENVIRONMENT "ASAN_OPTIONS=detect_stack_use_after_return=true")

    add_executable(test_data_service)
    target_sources(test_data_service PRIVATE test_data_service.cpp)
    target_link_libraries(test_data_service homestore ${COMMON_TEST_DEPS} GTest::gmock)

    add_executable(test_log_store)
    target_sources(test_log_store PRIVATE test_log_store.cpp)
    target_link_libraries(test_log_store hs_logdev homestore ${COMMON_TEST_DEPS} )

    add_executable(test_log_dev)
    target_sources(test_log_dev PRIVATE test_log_dev.cpp)
    target_link_libraries(test_log_dev hs_logdev homestore ${COMMON_TEST_DEPS} )

    add_executable(test_log_store_long_run)
    target_sources(test_log_store_long_run PRIVATE test_log_store_long_run.cpp)
    target_link_libraries(test_log_store_long_run hs_logdev homestore ${COMMON_TEST_DEPS})

    set(TEST_METABLK_SOURCE_FILES test_meta_blk_mgr.cpp)
    add_executable(test_meta_blk_mgr ${TEST_METABLK_SOURCE_FILES})
    target_link_libraries(test_meta_blk_mgr homestore ${COMMON_TEST_DEPS} GTest::gmock)

    add_executable(test_cp_mgr)
    target_sources(test_cp_mgr PRIVATE test_cp_mgr.cpp)
    target_link_libraries(test_cp_mgr homestore ${COMMON_TEST_DEPS} GTest::gtest)
    add_test(NAME CPMgr COMMAND test_cp_mgr)

    add_executable(test_solo_repl_dev)
    target_sources(test_solo_repl_dev PRIVATE test_solo_repl_dev.cpp)
    target_link_libraries(test_solo_repl_dev homestore ${COMMON_TEST_DEPS} GTest::gmock)

    add_executable(test_home_raft_logstore)
    target_sources(test_home_raft_logstore PRIVATE test_home_raft_logstore.cpp)
    target_link_libraries(test_home_raft_logstore homestore ${COMMON_TEST_DEPS} GTest::gmock)

    add_executable(test_raft_repl_dev)
    target_sources(test_raft_repl_dev PRIVATE test_raft_repl_dev.cpp)
    target_link_libraries(test_raft_repl_dev homestore ${COMMON_TEST_DEPS} GTest::gmock)

    add_executable(test_raft_repl_dev_dynamic)
    target_sources(test_raft_repl_dev_dynamic PRIVATE test_raft_repl_dev_dynamic.cpp)
    target_link_libraries(test_raft_repl_dev_dynamic homestore ${COMMON_TEST_DEPS} GTest::gmock)

    can_build_epoll_io_tests(epoll_tests)
    if(${epoll_tests})
        add_test(NAME LogDev-Epoll COMMAND test_log_dev)
        add_test(NAME LogStore-Epoll COMMAND test_log_store)
        add_test(NAME HomeRaftLogStore-Epoll COMMAND test_home_raft_logstore)
        add_test(NAME MetaBlkMgr-Epoll COMMAND test_meta_blk_mgr)
        add_test(NAME DataService-Epoll COMMAND test_data_service)
        add_test(NAME RaftReplDev-Epoll COMMAND test_raft_repl_dev)
        add_test(NAME RaftReplDevForwarding-Epoll COMMAND test_raft_repl_dev --gtest_filter=RaftReplDevTest.Forwarding_*
                 --auto_forwarding=true)
        add_test(NAME RaftReplDevDynamic-Epoll COMMAND test_raft_repl_dev_dynamic --override_config homestore_config.consensus.replace_member_sync_check_interval_ms=1000)
        set_tests_properties(RaftReplDev-Epoll RaftReplDevForwarding-Epoll RaftReplDevDynamic-Epoll
                             PROPERTIES RESOURCE_LOCK raft_repl_test_resources)
        add_test(NAME SoloReplDev-Epoll COMMAND test_solo_repl_dev --solo_force_replay=true)
    endif()

    can_build_spdk_io_tests(spdk_tests)
    if(${spdk_tests})
        add_test(NAME LogStore-Spdk COMMAND test_log_store -- --spdk "true")
        add_test(NAME LogDev-Spdk COMMAND test_log_dev -- --spdk "true")
        add_test(NAME MetaBlkMgr-Spdk COMMAND test_meta_blk_mgr -- --spdk "true")
        add_test(NAME DataSerice-Spdk COMMAND test_data_service -- --spdk "true")
        add_test(NAME SoloReplDev-Spdk COMMAND test_solo_repl_dev -- --spdk "true")
        add_test(NAME HomeRaftLogStore-Spdk COMMAND test_home_raft_logstore -- --spdk "true")
        add_test(NAME RaftReplDev-Spdk COMMAND test_raft_repl_dev -- --spdk "true")
        add_test(NAME RaftReplDevDynamic-Spdk COMMAND test_raft_repl_dev_dynamic -- --spdk "true")
        if(${epoll_tests})
        SET_TESTS_PROPERTIES(MetaBlkMgr-Spdk PROPERTIES DEPENDS LogStore-Spdk)
        SET_TESTS_PROPERTIES(DataService-Spdk PROPERTIES DEPENDS MetaBlkMgr-Spdk)
        endif()
    endif()
endif()

is_non_coverage_build(non_coverage_build)
if (${non_coverage_build})
    find_package(benchmark REQUIRED)
    add_executable(log_store_benchmark)
    target_sources(log_store_benchmark PRIVATE log_store_benchmark.cpp)
    target_link_libraries(log_store_benchmark hs_logdev homestore ${COMMON_TEST_DEPS} benchmark::benchmark)

    add_executable(index_btree_benchmark)
    target_sources(index_btree_benchmark PRIVATE index_btree_benchmark.cpp)
    target_link_libraries(index_btree_benchmark homestore ${COMMON_TEST_DEPS} benchmark::benchmark)
endif()

# ctest has no default timeout: give every test one, so a hung test fails and prints its output instead of running until
# the CI job is killed.
get_property(all_tests DIRECTORY PROPERTY TESTS)
if (all_tests)
    set_tests_properties(${all_tests} PROPERTIES TIMEOUT 1800)
endif ()

