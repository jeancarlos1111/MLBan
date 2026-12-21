module RobustDetector

using ..Types: RobustSignals
using ..Config: EnsembleConfig

export score_robust, robust_reason

@inline function _monotone_sig(v::Float32, tau::Float32)::Float32
    t = max(tau, 1.0f0)
    v <= 0.35f0 * t && return 0.0f0
    w = max(0.22f0 * t, 0.75f0)
    return Float32(1.0 / (1.0 + exp(-Float64((v - t) / w))))
end

"""
Monotone, non-trainable scorer over long-window absolute `RobustSignals`.
Adding benign filler traffic can NEVER reduce this score (defeats ratio dilution
and low-and-slow evasion across medium windows).
"""
@inline function score_robust(rs::RobustSignals, service::Symbol, cfg::EnsembleConfig)::Float32
    t1, t2, t3, t4 = cfg.robust_tau
    p1 = _monotone_sig(rs[1], t1)
    p2 = _monotone_sig(rs[2], t2)
    p3 = _monotone_sig(rs[3], t3)
    p4 = _monotone_sig(rs[5], t4)
    # Soft-OR across monotone absolute counters
    return Float32(1.0f0 - (1.0f0 - p1) * (1.0f0 - p2) * (1.0f0 - p3) * (1.0f0 - p4))
end

function robust_reason(rs::RobustSignals, service::Symbol, cfg::EnsembleConfig)::String
    names = if service === :ssh
        ("fails_long", "distinct_failed_users_long", "invalid_users_long", "fails_per_min_long")
    elseif service === :smtp
        ("sasl_fails_long", "distinct_failed_accts_long", "rcpt_5xx_long", "fails_per_min_long")
    elseif service === :ftp
        ("ftp_fails_long", "distinct_failed_users_long", "invalid_or_abuse_long", "fails_per_min_long")
    elseif service === :vpn
        ("vpn_fails_long", "distinct_failed_peers_long", "mac_or_auth_fails_long", "fails_per_min_long")
    else
        ("err_4xx_long", "distinct_404_long", "err_5xx_slow_long", "bad_per_min_long")
    end
    vals = (rs[1], rs[2], rs[3], rs[5])
    taus = cfg.robust_tau
    best_i = 1
    best_p = -1.0f0
    for i in 1:4
        p = _monotone_sig(vals[i], taus[i])
        if p > best_p
            best_p = p
            best_i = i
        end
    end
    return "$(names[best_i])=$(round(vals[best_i]; digits=1))"
end

end # module RobustDetector
