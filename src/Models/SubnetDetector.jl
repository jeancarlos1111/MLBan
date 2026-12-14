module SubnetDetector

using ..Types: SubnetSignals, RobustSignals
using ..Config: EnsembleConfig

export score_subnet, should_ban_subnet_cidr, subnet_reason

@inline function _sub_sig(v::Float32, tau::Float32)::Float32
    t = max(tau, 1.0f0)
    v <= 0.50f0 * t && return 0.0f0
    w = max(0.20f0 * t, 0.75f0)
    return Float32(1.0 / (1.0 + exp(-Float64((v - t) / w))))
end

"""
Collective subnet-level detector (/24 IPv4, /48 IPv6).
Never flags a completely clean IP (own bad count == 0), even inside a dirty subnet.
"""
@inline function score_subnet(
    ss::SubnetSignals,
    own_rs::RobustSignals,
    service::Symbol,
    cfg::EnsembleConfig,
)::Float32
    # Clean IP inside a dirty/CGNAT/CDN subnet is never penalized
    (own_rs[1] <= 0.0f0 && own_rs[3] <= 0.0f0 && own_rs[5] <= 0.0f0) && return 0.0f0
    p_ips = _sub_sig(ss.bad_ips, cfg.subnet_tau_ips)
    p_ips == 0.0f0 && return 0.0f0
    p_ev = _sub_sig(ss.bad_events, cfg.subnet_tau_events)
    p_ev == 0.0f0 && return 0.0f0
    return Float32(sqrt(p_ips * p_ev))
end

@inline function should_ban_subnet_cidr(ss::SubnetSignals, cfg::EnsembleConfig)::Bool
    return cfg.subnet_ban_cidr &&
           ss.bad_ips >= Float32(cfg.subnet_ban_cidr_min_bad_ips) &&
           ss.bad_events >= cfg.subnet_tau_events
end

function subnet_reason(ss::SubnetSignals)::String
    return "subnet_bad_ips=$(Int(round(ss.bad_ips))), subnet_bad_events=$(Int(round(ss.bad_events)))"
end

end # module SubnetDetector
