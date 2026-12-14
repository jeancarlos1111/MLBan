using Test
using MLBan.Types
using MLBan.Config
using MLBan.Features

@testset "Sliding Windows, Slowloris & Flash-Crowd Guard" begin
    cfg = default_config().services[:http].windows
    store = SlidingWindowStore(cfg; service=:http)
    t0 = 1_700_000_000.0

    # Normal user: 10 requests over 20s, 200 OK, varied paths
    for i in 1:10
        e = LogEntry("198.51.100.1", t0 + i * 2.0, :GET, i % 2 == 0 ? "/" : "/about", Int32(0), Int16(200), Int64(2048), 25.0f0, hash("Mozilla/5.0"), true)
        ingest!(store, e, 5)
    end
    fv_norm = extract_features(store, "198.51.100.1", t0 + 21.0)
    @test fv_norm !== nothing
    @test fv_norm[5] == 0.0f0   # err_4xx_ratio
    @test fv_norm[15] == 0.0f0  # slow_req_ratio

    # Slowloris attacker: periodic 408/499 slow requests every 1.0s
    for i in 1:20
        e = LogEntry("203.0.113.55", t0 + i * 1.0, :POST, "/upload", Int32(0), Int16(408), Int64(0), 12000.0f0, UInt64(0), false)
        ingest!(store, e, 5)
    end
    fv_slow = extract_features(store, "203.0.113.55", t0 + 21.0)
    @test fv_slow !== nothing
    @test fv_slow[15] > 0.9f0   # slow_req_ratio ~ 1.0
    @test fv_slow[14] < 0.05f0  # robotic iat_cv ~ 0.0
    @test fv_slow[12] > 0.9f0   # empty_ua_ratio

    # Flash-crowd ("Super Bowl effect"): baseline 2 req/s, then 40 IPs burst 200 OK together
    fc_store = SlidingWindowStore(cfg)
    for sec in 0:10
        for u in 1:2
            e = LogEntry("198.51.100.$u", t0 + sec + 0.1 * u, :GET, "/", Int32(0), Int16(200), Int64(1500), 20.0f0, hash("Chrome"), true)
            ingest!(fc_store, e, 15)
        end
    end
    @test !is_flash_crowd(fc_store.global_baseline, active_ip_count(fc_store))

    # Sudden viral surge across 30 distinct IPs with healthy 200 OK responses
    for sec in 11:13
        for u in 1:30
            e = LogEntry("198.51.101.$u", t0 + sec + 0.02 * u, :GET, "/viral", Int32(0), Int16(200), Int64(4096), 30.0f0, hash("Safari"), true)
            ingest!(fc_store, e, 15)
        end
    end
    @test is_flash_crowd(fc_store.global_baseline, active_ip_count(fc_store); rate_multiplier=3.0f0)

    # Stale IP eviction
    removed = evict_stale!(store, t0 + 1000.0)
    @test removed == 2
    @test active_ip_count(store) == 0
end
