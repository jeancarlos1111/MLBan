module Actuator

using Sockets
using Logging
using ..Types: Decision, CIDRRange, ip_in_cidr, cidr_overlaps
using ..Config: ActuatorConfig

export BanActuator, is_whitelisted, execute_ban!, execute_unban!, active_ban_count,
       is_currently_banned, consume_pending_unban!, clear_active_ban!, is_ban_expired,
       canonicalize_ip, ip_actuator_state

function _default_cmd_runner(args::Vector{String})::Tuple{Bool,String}
    try
        cmd = Cmd(args)
        out = read(pipeline(cmd; stderr=stdout), String)
        return true, strip(out)
    catch e
        return false, sprint(showerror, e)
    end
end

mutable struct BanActuator
    cfg::ActuatorConfig
    cmd_runner::Function
    banned_until::Dict{String,Float64}
    immune_until::Dict{String,Float64}
    pending_unbans::Dict{String,Float64}
    recent_ban_times::Vector{Float64}
    total_bans::Int
    total_dry_bans::Int
    total_circuit_breaks::Int
    total_f2b_errors::Int
    lock::ReentrantLock
end

function BanActuator(cfg::ActuatorConfig; cmd_runner::Function=_default_cmd_runner)
    return BanActuator(
        cfg,
        cmd_runner,
        Dict{String,Float64}(),
        Dict{String,Float64}(),
        Dict{String,Float64}(),
        Float64[],
        0,
        0,
        0,
        0,
        ReentrantLock(),
    )
end

function _validate_ip_strict(ip::AbstractString)::Union{IPAddr,Nothing}
    return try
        parse(IPAddr, strip(ip))
    catch
        nothing
    end
end

function canonicalize_ip(ip::AbstractString)::Union{String,Nothing}
    parsed = _validate_ip_strict(ip)
    return parsed === nothing ? nothing : string(parsed)
end

function is_ban_expired(
    act::BanActuator,
    banned_at::Union{Float64,Nothing},
    now_ts::Float64=time(),
)::Bool
    banned_at === nothing && return false
    bt = act.cfg.fail2ban_bantime_sec
    bt <= 0.0 && return false
    tol = min(15.0, max(0.5, 0.15 * bt))
    return (now_ts - banned_at) >= (bt - tol)
end

function consume_pending_unban!(act::BanActuator, canon_ip::AbstractString, now_ts::Float64=time())::Bool
    lock(act.lock) do
        exp_ts = pop!(act.pending_unbans, String(canon_ip), 0.0)
        return exp_ts >= now_ts
    end
end

function clear_active_ban!(act::BanActuator, canon_ip::AbstractString)
    lock(act.lock) do
        delete!(act.banned_until, String(canon_ip))
    end
end

function is_currently_banned(act::BanActuator, canon_ip::AbstractString, now_ts::Float64=time())::Bool
    lock(act.lock) do
        return get(act.banned_until, String(canon_ip), 0.0) > now_ts
    end
end

function is_whitelisted(act::BanActuator, ip::AbstractString)::Bool
    parsed = _validate_ip_strict(ip)
    parsed === nothing && return true
    for cidr in act.cfg.whitelist
        if ip_in_cidr(parsed, cidr)
            return true
        end
    end
    return false
end

function active_ban_count(act::BanActuator, now_ts::Float64=time())::Int
    lock(act.lock) do
        return count(t -> t > now_ts, values(act.banned_until))
    end
end

function ip_actuator_state(act::BanActuator, canon_ip::AbstractString, now_ts::Float64=time())::Dict{String,Any}
    wl = is_whitelisted(act, canon_ip)
    ban_exp, imm_exp = lock(act.lock) do
        (get(act.banned_until, String(canon_ip), 0.0), get(act.immune_until, String(canon_ip), 0.0))
    end
    return Dict{String,Any}(
        "jail_name" => act.cfg.jail_name,
        "mode" => String(act.cfg.mode),
        "whitelisted" => wl,
        "currently_banned" => ban_exp > now_ts,
        "ban_remaining_sec" => ban_exp > now_ts ? round(ban_exp - now_ts; digits=1) : 0.0,
        "immune" => imm_exp > now_ts,
        "immunity_remaining_sec" => imm_exp > now_ts ? round(imm_exp - now_ts; digits=1) : 0.0,
    )
end

function _cidr_overlaps_whitelist(act::BanActuator, cidr_str::AbstractString)::Bool
    target = try
        CIDRRange(cidr_str)
    catch
        return true
    end
    for wl in act.cfg.whitelist
        cidr_overlaps(target, wl) && return true
    end
    return false
end

function execute_ban!(
    act::BanActuator,
    dec::Decision;
    force::Bool=false,
    subnet_cidr::Union{AbstractString,Nothing}=nothing,
)::Decision
    parsed = _validate_ip_strict(dec.ip)
    if parsed === nothing
        return Decision(dec.service, dec.ip, dec.timestamp, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :whitelisted, "invalid_ip", dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
    end
    canon_ip = string(parsed)

    if !force && is_whitelisted(act, canon_ip)
        return Decision(dec.service, canon_ip, dec.timestamp, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :whitelisted, "whitelisted", dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
    end

    # Escalate to /24 or /48 CIDR ban only if requested and completely disjoint from whitelist
    ban_target = canon_ip
    if subnet_cidr !== nothing && !_cidr_overlaps_whitelist(act, subnet_cidr)
        ban_target = String(subnet_cidr)
    end

    now_ts = dec.timestamp
    should_invoke_f2b = false
    early_decision = lock(act.lock) do
        if !force && get(act.immune_until, canon_ip, 0.0) > now_ts
            return Decision(dec.service, canon_ip, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :immune, "unban_immunity", dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
        end

        if !force && (get(act.banned_until, canon_ip, 0.0) > now_ts || get(act.banned_until, ban_target, 0.0) > now_ts)
            return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :cooldown, "already_banned", dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
        end

        cutoff = now_ts - 60.0
        filter!(t -> t >= cutoff, act.recent_ban_times)
        if !force && length(act.recent_ban_times) >= act.cfg.max_bans_per_minute &&
           dec.score_final < act.cfg.circuit_breaker_override_score
            act.total_circuit_breaks += 1
            @warn "MLBan circuit breaker active; suppressing ban" service=dec.service ip=ban_target score=dec.score_final bans_last_min=length(act.recent_ban_times)
            return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :circuit_break, "circuit_breaker: " * dec.reason, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
        end

        delete!(act.pending_unbans, ban_target)
        push!(act.recent_ban_times, now_ts)
        act.banned_until[ban_target] = now_ts + act.cfg.ban_cooldown_sec
        if act.cfg.mode === :fail2ban
            should_invoke_f2b = true
            return nothing
        else
            act.total_dry_bans += 1
            @info "MLBan [dry-run] would ban IP" service=dec.service ip=ban_target score=round(dec.score_final; digits=3) reason=dec.reason
            return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :dry_ban, dec.reason, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
        end
    end

    early_decision !== nothing && return early_decision

    if should_invoke_f2b
        ok, out = act.cmd_runner(["fail2ban-client", "set", act.cfg.jail_name, "banip", ban_target])
        if !ok
            lock(act.lock) do
                act.total_f2b_errors += 1
            end
            @error "fail2ban-client banip failed" service=dec.service ip=ban_target jail=act.cfg.jail_name output=out
            return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :dry_ban, "fail2ban_error: " * out, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
        end
        lock(act.lock) do
            act.total_bans += 1
        end
        @info "MLBan banned IP via fail2ban" service=dec.service ip=ban_target jail=act.cfg.jail_name score=round(dec.score_final; digits=3) reason=dec.reason
        return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :ban, dec.reason, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
    end
    return dec
end

function execute_unban!(
    act::BanActuator,
    ip::AbstractString;
    invoke_fail2ban::Bool=true,
    now_ts::Float64=time(),
)::Tuple{Bool,String}
    parsed = _validate_ip_strict(ip)
    parsed === nothing && return false, "invalid IP address: $ip"
    canon_ip = string(parsed)

    lock(act.lock) do
        delete!(act.banned_until, canon_ip)
        act.immune_until[canon_ip] = now_ts + act.cfg.unban_immunity_sec
        if act.cfg.mode === :fail2ban && invoke_fail2ban
            act.pending_unbans[canon_ip] = now_ts + 30.0
        end
    end

    if act.cfg.mode === :fail2ban && invoke_fail2ban
        ok, out = act.cmd_runner(["fail2ban-client", "set", act.cfg.jail_name, "unbanip", canon_ip])
        if !ok
            lock(act.lock) do
                delete!(act.pending_unbans, canon_ip)
            end
            @warn "fail2ban-client unbanip returned non-zero (IP may not be currently banned in fail2ban)" jail=act.cfg.jail_name ip=canon_ip output=out
            return true, "immunity granted; fail2ban note: $out"
        end
        return true, "unbanned via fail2ban and immunity granted"
    end
    return true, "unbanned (dry-run/notify) and immunity granted"
end

end # module Actuator
