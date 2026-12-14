using Test
using StableRNGs
using MLBan.Types
using MLBan.Config
using MLBan.Features
using MLBan.HybridEngine

@testset "End-to-End Detection Behavior Regressions (H3, H4, H5, H6)" begin
    win_cfg = WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.5, 512)
    ml_cfg = MLConfig(0.90f0, 10, 30, 64, 128, 0.01f0, 20, 60, 2.5f0, 3.0f0, 0.05f0)

    # Helper to run full ingest! -> extract_features -> evaluate_ip!
    function feed_entry!(store, det, entry)
        ingest!(store, entry, ml_cfg.min_requests_to_score) || return nothing
        fv = extract_features(store, entry.ip, entry.timestamp)
        fv === nothing && return nothing
        fc = is_flash_crowd(
            store.global_baseline,
            active_ip_count(store);
            rate_multiplier=ml_cfg.flash_crowd_rate_multiplier,
        )
        return evaluate_ip!(det, entry.ip, fv, entry.timestamp; flash_crowd=fc)
    end

    # ------------------------------------------------------------------
    # H3: Varied legitimate traffic after uniform warmup must NOT be banned
    #     (guards against the regression that banned 19/20 benign IPs via high iat_cv / bytes / iat_mean)
    # ------------------------------------------------------------------
    @testset "H3: Diverse benign traffic produces zero false positives" begin
        rng = StableRNG(2026)
        store = SlidingWindowStore(win_cfg)
        det = HybridDetector(ml_cfg)
        t0 = 1_700_000_000.0

        # Uniform 1-second-tick warmup (20 benign IPs hitting / and /api/items)
        for round_i in 1:12
            for ip_i in 1:20
                path = iseven(round_i) ? "/" : "/api/items"
                e = LogEntry("198.51.100.$ip_i", t0 + round_i * 1.0, :GET, path, Int32(0), Int16(200), Int64(2048), 20.0f0, hash("Mozilla/5.0 Chrome/120"), true)
                feed_entry!(store, det, e)
            end
        end
        @test engine_mode(det) === :cold_start

        # Now feed 20 diverse legitimate users with irregular human pauses (high iat_cv),
        # slower page loads (250ms), larger responses (64 KB), and an occasional benign 404
        benign_bans = 0
        t_cur = t0 + 20.0
        for ip_i in 1:20
            ip = "198.51.102.$ip_i"
            ts = t_cur
            for k in 1:15
                # Bursty human clicks: alternating quick asset fetches (0.05s) and reading pauses (3.5s)
                ts += (k % 3 == 0) ? (2.5 + 1.5 * rand(rng)) : (0.05 + 0.1 * rand(rng))
                status = (k == 7) ? Int16(404) : Int16(200)
                bytes = Int64(4096 + round(Int, 60000 * rand(rng)))
                rt = Float32(40.0 + 220.0 * rand(rng))
                e = LogEntry(ip, ts, :GET, "/page/$(k % 4)", Int32(6), status, bytes, rt, hash("Safari/17"), true)
                dec = feed_entry!(store, det, e)
                if dec !== nothing && dec.action === :ban
                    benign_bans += 1
                end
            end
        end
        @test benign_bans == 0
    end

    # ------------------------------------------------------------------
    # H4: Flash-Crowd ("Super Bowl effect") raises threshold & avoids banning viral users
    # ------------------------------------------------------------------
    @testset "H4: Flash-crowd raises ban threshold and spares legitimate viral visitors" begin
        store = SlidingWindowStore(win_cfg)
        det = HybridDetector(ml_cfg)
        t0 = 1_700_000_000.0

        # Establish calm baseline (~2 req/s across 10 IPs) and complete warmup
        for sec in 0:25
            for u in 1:2
                ip_idx = mod1(sec * 2 + u, 10)
                e = LogEntry("198.51.100.$ip_idx", t0 + sec + 0.1 * u, :GET, "/", Int32(0), Int16(200), Int64(2500), 20.0f0, hash("Mozilla/5.0"), true)
                feed_entry!(store, det, e)
            end
        end
        # Ensure cold-start is active before flash crowd
        if engine_mode(det) !== :cold_start
            rng = StableRNG(7)
            fit_cold_start!(det, [gen_normal_fv(rng) for _ in 1:40])
        end
        @test engine_mode(det) === :cold_start

        # Viral surge: 35 distinct legitimate IPs arrive together hitting /viral-post with 200 OK
        viral_bans = 0
        saw_boosted_threshold = false
        for sec in 26:40
            for u in 1:35
                e = LogEntry("198.51.105.$u", t0 + sec + 0.02 * u, :GET, "/viral-post", Int32(0), Int16(200), Int64(4096), 35.0f0, hash("Chrome/120"), true)
                dec = feed_entry!(store, det, e)
                if dec !== nothing
                    if dec.threshold_used > ml_cfg.ban_threshold
                        saw_boosted_threshold = true
                    end
                    if dec.action === :ban
                        viral_bans += 1
                    end
                end
            end
        end
        @test is_flash_crowd(store.global_baseline, active_ip_count(store); rate_multiplier=ml_cfg.flash_crowd_rate_multiplier)
        @test saw_boosted_threshold
        @test viral_bans == 0

        # Meanwhile, a real 404 flood attacker DURING the flash crowd must STILL be banned
        attacker_banned_during_fc = false
        for k in 1:45
            e_atk = LogEntry("203.0.113.177", t0 + 40.5 + k * 0.01, :POST, "/missing", Int32(55), Int16(404), Int64(0), 5.0f0, UInt64(0), false)
            dec = feed_entry!(store, det, e_atk)
            if dec !== nothing && dec.action === :ban
                attacker_banned_during_fc = true
            end
        end
        @test attacker_banned_during_fc
    end

    # ------------------------------------------------------------------
    # H5: Slowloris / Low-and-Slow attacker ends in :ban through full pipeline
    # ------------------------------------------------------------------
    @testset "H5: Slowloris attacker is detected and banned end-to-end" begin
        store = SlidingWindowStore(win_cfg)
        det = HybridDetector(ml_cfg)
        t0 = 1_700_000_000.0

        # Normal warmup
        for round_i in 1:12
            for ip_i in 1:20
                e = LogEntry("198.51.100.$ip_i", t0 + round_i * 1.0, :GET, iseven(round_i) ? "/" : "/docs", Int32(0), Int16(200), Int64(3000), 25.0f0, hash("Mozilla/5.0"), true)
                feed_entry!(store, det, e)
            end
        end
        @test engine_mode(det) === :cold_start

        # Slowloris attacker: periodic 408/499 timeouts, 10s duration, 0 bytes, no User-Agent
        slow_banned = false
        for k in 1:20
            status = isodd(k) ? Int16(408) : Int16(499)
            e = LogEntry("203.0.113.55", t0 + 15.0 + k * 1.0, :POST, "/upload", Int32(0), status, Int64(0), 10500.0f0, UInt64(0), false)
            dec = feed_entry!(store, det, e)
            if dec !== nothing && dec.action === :ban
                slow_banned = true
            end
        end
        @test slow_banned
    end

    # ------------------------------------------------------------------
    # H6: Attack traffic during warmup is filtered out and cannot blind IsolationForest
    # ------------------------------------------------------------------
    @testset "H6: Warmup poisoning mitigation filters blatant attacks during startup" begin
        store = SlidingWindowStore(win_cfg)
        det = HybridDetector(ml_cfg)
        t0 = 1_700_000_000.0

        # Interleave a 404 cache-busting flood + Slowloris attack DURING warmup
        for round_i in 1:14
            # Benign traffic
            for ip_i in 1:20
                e = LogEntry("198.51.100.$ip_i", t0 + round_i * 1.0, :GET, "/", Int32(0), Int16(200), Int64(2048), 20.0f0, hash("Firefox/121"), true)
                feed_entry!(store, det, e)
            end
            # Ongoing 404 flood attacker during warmup
            for burst in 1:5
                e_atk = LogEntry("203.0.113.200", t0 + round_i * 1.0 + burst * 0.05, :GET, "/missing", Int32(45), Int16(404), Int64(0), 5.0f0, UInt64(0), false)
                feed_entry!(store, det, e_atk)
            end
            # Ongoing Slowloris attacker during warmup
            e_slow = LogEntry("203.0.113.201", t0 + round_i * 1.0, :POST, "/slow", Int32(0), Int16(408), Int64(0), 9000.0f0, UInt64(0), false)
            feed_entry!(store, det, e_slow)
        end

        @test engine_mode(det) === :cold_start
        @test det.warmup_rejected > 0

        # Once trained, BOTH attackers must still be flagged as :ban
        flood_banned = false
        for burst in 1:15
            e_atk = LogEntry("203.0.113.200", t0 + 16.0 + burst * 0.05, :GET, "/missing", Int32(45), Int16(404), Int64(0), 5.0f0, UInt64(0), false)
            dec = feed_entry!(store, det, e_atk)
            if dec !== nothing && dec.action === :ban
                flood_banned = true
            end
        end
        @test flood_banned

        slow_banned = false
        for k in 1:5
            e_slow = LogEntry("203.0.113.201", t0 + 17.0 + k * 1.0, :POST, "/slow", Int32(0), Int16(408), Int64(0), 9000.0f0, UInt64(0), false)
            dec = feed_entry!(store, det, e_slow)
            if dec !== nothing && dec.action === :ban
                slow_banned = true
            end
        end
        @test slow_banned

        # Benign user remains allowed
        e_ok = LogEntry("198.51.100.1", t0 + 25.0, :GET, "/", Int32(0), Int16(200), Int64(2048), 20.0f0, hash("Firefox/121"), true)
        dec_ok = feed_entry!(store, det, e_ok)
        @test dec_ok === nothing || dec_ok.action === :allow
    end
end
