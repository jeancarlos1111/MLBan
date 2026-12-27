module Actuator

using Sockets
using Logging
using ..Types: Decision, CIDRRange, ip_in_cidr, cidr_overlaps
using ..Config: ActuatorConfig
using ..CrowdSec: CrowdSecClient, push_ban_alert!, delete_decision!, fetch_active_targets

export BanActuator, is_whitelisted, execute_ban!, execute_unban!, active_ban_count,
       is_currently_banned, consume_pending_unban!, clear_active_ban!, is_ban_expired,
       canonicalize_ip, ip_actuator_state, crowdsec_bantime_sec, reconcile_crowdsec_unbans!,
       add_whitelist_cidr!, remove_whitelist_cidr!, active_bans_list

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
    crowdsec::CrowdSecClient
    banned_until::Dict{String,Float64}
    immune_until::Dict{String,Float64}
    pending_unbans::Dict{String,Float64}
    crowdsec_tracked::Dict{String,Tuple{Float64,Float64}}
    recent_ban_times::Vector{Float64}
    total_bans::Int
    total_dry_bans::Int
    total_circuit_breaks::Int
    total_f2b_errors::Int
    total_crowdsec_bans::Int
    total_crowdsec_captchas::Int
    total_crowdsec_errors::Int
    lock::ReentrantLock
end

function BanActuator(
    cfg::ActuatorConfig;
    cmd_runner::Function=_default_cmd_runner,
    crowdsec_http_request::Union{Function,Nothing}=nothing,
)
    cs_client = crowdsec_http_request === nothing ?
        CrowdSecClient(cfg.crowdsec) :
        CrowdSecClient(cfg.crowdsec; http_request=crowdsec_http_request)
    return BanActuator(
        cfg,
        cmd_runner,
        cs_client,
        Dict{String,Float64}(),
        Dict{String,Float64}(),
        Dict{String,Float64}(),
        Dict{String,Tuple{Float64,Float64}}(),
        Float64[],
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        ReentrantLock(),
    )
end

@inline function crowdsec_bantime_sec(act::BanActuator)::Float64
    return act.cfg.crowdsec.bantime_sec > 0.0 ? act.cfg.crowdsec.bantime_sec : act.cfg.fail2ban_bantime_sec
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

@inline function _duration_expired(banned_at::Float64, bt::Float64, now_ts::Float64)::Bool
    bt <= 0.0 && return false
    tol = min(15.0, max(0.5, 0.15 * bt))
    return (now_ts - banned_at) >= (bt - tol)
end

function is_ban_expired(
    act::BanActuator,
    banned_at::Union{Float64,Nothing},
    now_ts::Float64=time(),
)::Bool
    banned_at === nothing && return false
    return _duration_expired(banned_at, act.cfg.fail2ban_bantime_sec, now_ts)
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
        delete!(act.crowdsec_tracked, String(canon_ip))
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
    return lock(act.lock) do
        for cidr in act.cfg.whitelist
            if ip_in_cidr(parsed, cidr)
                return true
            end
        end
        return false
    end
end

function add_whitelist_cidr!(act::BanActuator, cidr::CIDRRange)::Bool
    return lock(act.lock) do
        for existing in act.cfg.whitelist
            if existing.network == cidr.network && existing.mask == cidr.mask && existing.is_v6 == cidr.is_v6
                return false
            end
        end
        push!(act.cfg.whitelist, cidr)
        return true
    end
end

function remove_whitelist_cidr!(act::BanActuator, cidr::CIDRRange)::Bool
    return lock(act.lock) do
        n_before = length(act.cfg.whitelist)
        filter!(c -> !(c.network == cidr.network && c.mask == cidr.mask && c.is_v6 == cidr.is_v6), act.cfg.whitelist)
        return length(act.cfg.whitelist) < n_before
    end
end

function active_bans_list(act::BanActuator, now_ts::Float64=time())::Vector{Dict{String,Any}}
    out = Dict{String,Any}[]
    lock(act.lock) do
        for (ip, exp_ts) in act.banned_until
            if exp_ts > now_ts
                push!(out, Dict{String,Any}(
                    "ip" => ip,
                    "expires_at" => exp_ts,
                    "remaining_sec" => round(exp_ts - now_ts; digits=1),
                ))
            end
        end
    end
    sort!(out; by = d -> d["expires_at"], rev = true)
    return out
end

function active_ban_count(act::BanActuator, now_ts::Float64=time())::Int
    lock(act.lock) do
        return count(t -> t > now_ts, values(act.banned_until))
    end
end

function ip_actuator_state(act::BanActuator, canon_ip::AbstractString, now_ts::Float64=time())::Dict{String,Any}
    wl = is_whitelisted(act, canon_ip)
    ban_exp, imm_exp, cs_tracked = lock(act.lock) do
        (
            get(act.banned_until, String(canon_ip), 0.0),
            get(act.immune_until, String(canon_ip), 0.0),
            haskey(act.crowdsec_tracked, String(canon_ip)),
        )
    end
    return Dict{String,Any}(
        "jail_name" => act.cfg.jail_name,
        "mode" => String(act.cfg.mode),
        "whitelisted" => wl,
        "currently_banned" => ban_exp > now_ts,
        "ban_remaining_sec" => ban_exp > now_ts ? round(ban_exp - now_ts; digits=1) : 0.0,
        "immune" => imm_exp > now_ts,
        "immunity_remaining_sec" => imm_exp > now_ts ? round(imm_exp - now_ts; digits=1) : 0.0,
        "crowdsec_tracked" => cs_tracked,
        "crowdsec_decision_type" => act.cfg.crowdsec.decision_type,
        "crowdsec_origin" => act.cfg.crowdsec.origin,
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
    on_backend_event::Union{Function,Nothing}=nothing,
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
    mode = act.cfg.mode
    use_f2b = (mode === :fail2ban || mode === :both)
    use_cs  = (mode === :crowdsec || mode === :both)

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
        if use_f2b || use_cs
            return nothing
        else
            act.total_dry_bans += 1
            @info "MLBan [dry-run] would ban IP" service=dec.service ip=ban_target score=round(dec.score_final; digits=3) reason=dec.reason
            return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :dry_ban, dec.reason, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
        end
    end

    early_decision !== nothing && return early_decision

    f2b_ok = false
    f2b_err = ""
    if use_f2b
        ok, out = act.cmd_runner(["fail2ban-client", "set", act.cfg.jail_name, "banip", ban_target])
        if ok
            f2b_ok = true
        else
            f2b_err = out
            lock(act.lock) do
                act.total_f2b_errors += 1
            end
            on_backend_event !== nothing && on_backend_event(:fail2ban_error)
            @error "fail2ban-client banip failed" service=dec.service ip=ban_target jail=act.cfg.jail_name output=out
        end
    end

    cs_ok = false
    cs_err = ""
    cs_type = ""
    if use_cs
        cs_bt = crowdsec_bantime_sec(act)
        ok, rem_type, detail = push_ban_alert!(act.crowdsec, dec, ban_target; duration_sec=cs_bt, now_ts=now_ts)
        cs_type = rem_type
        if ok
            cs_ok = true
            lock(act.lock) do
                act.crowdsec_tracked[ban_target] = (now_ts, cs_bt)
                if rem_type == "captcha"
                    act.total_crowdsec_captchas += 1
                else
                    act.total_crowdsec_bans += 1
                end
            end
            on_backend_event !== nothing && on_backend_event(rem_type == "captcha" ? :crowdsec_captcha : :crowdsec_ban)
        else
            cs_err = detail
            lock(act.lock) do
                act.total_crowdsec_errors += 1
            end
            on_backend_event !== nothing && on_backend_event(:crowdsec_error)
            @error "CrowdSec LAPI alert push failed" service=dec.service ip=ban_target type=rem_type error=detail
        end
    end

    if f2b_ok || cs_ok
        lock(act.lock) do
            act.total_bans += 1
        end
        reason_out = dec.reason
        if use_f2b && !f2b_ok
            reason_out = "$(reason_out) [fail2ban_error: $(f2b_err)]"
        elseif use_cs && !cs_ok
            reason_out = "$(reason_out) [crowdsec_error: $(cs_err)]"
        end
        backend_label = (f2b_ok && cs_ok) ? "fail2ban+crowdsec($(cs_type))" :
                        (cs_ok ? "crowdsec($(cs_type))" : "fail2ban")
        @info "MLBan enforced remediation" backend=backend_label service=dec.service ip=ban_target score=round(dec.score_final; digits=3) reason=reason_out
        return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :ban, reason_out, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
    end

    # All active backends failed -> degrade gracefully to :dry_ban with diagnostic reason
    err_reason = if use_f2b && use_cs
        "fail2ban_error: $(f2b_err); crowdsec_error: $(cs_err)"
    elseif use_cs
        "crowdsec_error: $(cs_err)"
    else
        "fail2ban_error: $(f2b_err)"
    end
    return Decision(dec.service, ban_target, now_ts, dec.score_if, dec.score_sup, dec.score_final, dec.threshold_used, :dry_ban, err_reason, dec.features, dec.robust, dec.member, dec.country, dec.asn, dec.intel_feeds)
end

function execute_unban!(
    act::BanActuator,
    ip::AbstractString;
    invoke_fail2ban::Bool=true,
    invoke_crowdsec::Bool=true,
    now_ts::Float64=time(),
)::Tuple{Bool,String}
    parsed = _validate_ip_strict(ip)
    parsed === nothing && return false, "invalid IP address: $ip"
    canon_ip = string(parsed)

    mode = act.cfg.mode
    do_f2b = (mode === :fail2ban || mode === :both) && invoke_fail2ban
    do_cs  = (mode === :crowdsec || mode === :both) && invoke_crowdsec

    lock(act.lock) do
        delete!(act.banned_until, canon_ip)
        delete!(act.crowdsec_tracked, canon_ip)
        act.immune_until[canon_ip] = now_ts + act.cfg.unban_immunity_sec
        if do_f2b
            act.pending_unbans[canon_ip] = now_ts + 30.0
        end
    end

    notes = String[]
    if do_f2b
        ok, out = act.cmd_runner(["fail2ban-client", "set", act.cfg.jail_name, "unbanip", canon_ip])
        if !ok
            lock(act.lock) do
                delete!(act.pending_unbans, canon_ip)
            end
            @warn "fail2ban-client unbanip returned non-zero (IP may not be currently banned in fail2ban)" jail=act.cfg.jail_name ip=canon_ip output=out
            push!(notes, "fail2ban note: $out")
        else
            push!(notes, "unbanned via fail2ban")
        end
    end

    if do_cs
        ok_cs, out_cs = delete_decision!(act.crowdsec, canon_ip; now_ts=now_ts)
        if !ok_cs
            @warn "CrowdSec LAPI decision delete returned error" ip=canon_ip error=out_cs
            push!(notes, "crowdsec note: $out_cs")
        else
            push!(notes, "unbanned via crowdsec")
        end
    end

    if isempty(notes)
        return true, "unbanned (dry-run/notify) and immunity granted"
    end
    return true, join(notes, ", ") * " and immunity granted"
end

"""
Reconcile tracked CrowdSec decisions against LAPI (`GET /v1/alerts?has_active_decision=true...`).
Returns canonical IPs that were manually deleted externally (e.g. via `cscli decisions delete`
or CrowdSec Console) prior to natural `bantime` expiration, granting unban immunity to each.
"""
function reconcile_crowdsec_unbans!(
    act::BanActuator,
    service::Symbol,
    now_ts::Float64=time(),
)::Vector{String}
    candidates = lock(act.lock) do
        for (target, (banned_at, bt)) in collect(act.crowdsec_tracked)
            if _duration_expired(banned_at, bt, now_ts)
                delete!(act.crowdsec_tracked, target)
            end
        end
        collect(keys(act.crowdsec_tracked))
    end
    isempty(candidates) && return String[]

    ok, active_set, err = fetch_active_targets(act.crowdsec; service=service, now_ts=now_ts)
    if !ok
        @warn "CrowdSec LAPI active alert sync failed; skipping FP check safely" service=service error=err
        return String[]
    end

    unbanned_ips = String[]
    lock(act.lock) do
        for target in candidates
            entry = get(act.crowdsec_tracked, target, nothing)
            entry === nothing && continue
            banned_at, bt = entry
            if _duration_expired(banned_at, bt, now_ts)
                delete!(act.crowdsec_tracked, target)
                continue
            end
            if !(target in active_set)
                delete!(act.crowdsec_tracked, target)
                delete!(act.banned_until, target)
                parsed = _validate_ip_strict(target)
                if parsed !== nothing
                    canon = string(parsed)
                    act.immune_until[canon] = now_ts + act.cfg.unban_immunity_sec
                    push!(unbanned_ips, canon)
                end
            end
        end
    end
    return unbanned_ips
end

end # module Actuator
