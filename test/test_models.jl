using Test
using Statistics
using StableRNGs
using MLBan.Types
using MLBan.Config
using MLBan.IsolationForest
using MLBan.HybridEngine
using MLBan.Storage

@testset "IsolationForest & Hybrid Feedback Loop" begin
    rng = StableRNG(123)
    normal_train = [gen_normal_fv(rng) for _ in 1:300]

    # 1. Cold-start Isolation Forest AUC > 0.95 (deterministic via StableRNG)
    if_m = fit_isolation_forest(normal_train; n_trees=64, sample_size=128, contamination=0.01f0, rng=rng)
    norm_scores = [anomaly_score(if_m, gen_normal_fv(rng)) for _ in 1:100]
    atk_scores = [anomaly_score(if_m, gen_attack_fv(rng)) for _ in 1:100]

    wins = sum(a > n for a in atk_scores for n in norm_scores)
    auc = wins / (length(atk_scores) * length(norm_scores))
    @test auc > 0.95
    @test mean(atk_scores) > 0.92f0
    @test mean(norm_scores) < 0.70f0

    # 2. HybridEngine feedback loop suppresses admin-reported FPs via EvoTrees
    ml_cfg = MLConfig(0.90f0, 10, 30, 64, 128, 0.01f0, 50, 60, 2.5f0, 3.0f0, 0.05f0)
    det = HybridDetector(ml_cfg)
    fit_cold_start!(det, normal_train)
    @test engine_mode(det) === :cold_start

    fp_sample = gen_fp_client_fv(rng)
    atk_sample = gen_attack_fv(rng)

    # Store feedback in SQLite: 25 FP (admin_unban) + 25 TP (confirmed attacks)
    store = open_store(":memory:")
    for _ in 1:25
        record_feedback!(store, :http, "198.51.100.200", gen_fp_client_fv(rng), 0, "admin_unban")
        record_feedback!(store, :http, "203.0.113.99", gen_attack_fv(rng), 1, "admin_ban")
    end
    fb_rows = fetch_feedback_rows(store, :http)
    metrics = retrain_hybrid!(det, fb_rows; extra_normal=normal_train)

    @test engine_mode(det) === :hybrid
    @test metrics.mode === :hybrid
    @test metrics.alpha >= 0.5f0
    @test metrics.fp_suppression_rate >= 0.95f0

    dec_fp_after = evaluate_ip!(det, "198.51.100.200", fp_sample, time())
    dec_atk_after = evaluate_ip!(det, "203.0.113.99", atk_sample, time())

    @test dec_fp_after.score_final < ml_cfg.ban_threshold
    @test dec_fp_after.action === :allow
    @test dec_atk_after.score_final >= ml_cfg.ban_threshold
    @test dec_atk_after.action === :ban

    # 3. Persistence round-trip
    tmp_model = tempname() * ".jls"
    save_engine(det, tmp_model)
    det2 = HybridDetector(ml_cfg)
    @test load_engine!(det2, tmp_model)
    @test engine_mode(det2) === :hybrid
    rm(tmp_model; force=true)
    close_store!(store)
end
