module Features

using ..Types: LogEntry, SSHEvent, SMTPEvent, FTPEvent, VPNEvent, ServiceEvent, FeatureVector, RobustSignals,
               NUM_FEATURES, SEQ_DIM, ZERO_ROBUST
using ..Config: WindowsConfig

export SlidingWindowStore, GlobalTrafficBaseline, ingest!, extract_features, extract_all,
       extract_event_sequence!, evict_stale!, is_flash_crowd, active_ip_count, event_is_bad, event_target_hash

# SSH compact event codes
const SSH_CODE_ACCEPTED   = Int16(1)
const SSH_CODE_AUTH_FAIL  = Int16(2)
const SSH_CODE_INVALID_U  = Int16(3)
const SSH_CODE_PREAUTH    = Int16(4)
const SSH_CODE_BANNER_TO  = Int16(5)
const SSH_CODE_MAX_TRIES  = Int16(6)

# SMTP compact event codes
const SMTP_CODE_AUTH_OK   = Int16(1)
const SMTP_CODE_SASL_FAIL = Int16(2)
const SMTP_CODE_RCPT_5XX  = Int16(3)
const SMTP_CODE_TEMP_4XX  = Int16(4)
const SMTP_CODE_PREAUTH   = Int16(5)
const SMTP_CODE_PROTO_ERR = Int16(6)
const SMTP_CODE_TIMEOUT   = Int16(7)

# FTP compact event codes
const FTP_CODE_LOGIN_OK   = Int16(1)
const FTP_CODE_AUTH_FAIL  = Int16(2)
const FTP_CODE_INVALID_U  = Int16(3)
const FTP_CODE_PREAUTH    = Int16(4)
const FTP_CODE_PROTO_ABUSE = Int16(5)
const FTP_CODE_TIMEOUT    = Int16(6)

# VPN compact event codes (OpenVPN + WireGuard)
const VPN_CODE_SESSION_OK   = Int16(1)
const VPN_CODE_AUTH_FAIL    = Int16(2)
const VPN_CODE_HS_FAIL      = Int16(3)
const VPN_CODE_MAC_TLS_FAIL = Int16(4)
const VPN_CODE_PREAUTH_DROP = Int16(5)
const VPN_CODE_PROTO_ANOM   = Int16(6)
const VPN_CODE_TIMEOUT      = Int16(7)

"""
Concrete `isbits` event record shared across HTTP, SSH, and SMTP ring buffers
to guarantee zero heap allocations and zero dynamic dispatch in hot windows.
"""
struct CompactEvent
    timestamp::Float64
    primary_hash::UInt64    # HTTP: path_hash | SSH: user_hash | SMTP: account_hash
    secondary_hash::UInt64  # HTTP: ua_hash   | SSH: port_hash | SMTP: daemon_id (1=postfix, 2=dovecot)
    aux_int::Int32          # HTTP: query_len | SSH: src_port  | SMTP: 0
    bytes_sent::Int64       # HTTP: bytes_sent
    duration_ms::Float32    # HTTP: request_time_ms
    code::Int16             # HTTP: status    | SSH/SMTP: event kind code
    flag_a::Bool            # HTTP: is_post_or_head | SSH: is_root | SMTP: has_account
    flag_b::Bool            # HTTP: has_ua          | SSH: has_user| SMTP: is_dovecot
end

mutable struct IPWindow
    events::Vector{CompactEvent}
    head::Int
    count::Int
    last_seen::Float64
    last_eval::Float64
    events_since_eval::Int
    bad_events_since_eval::Int
end

function IPWindow(cap::Int, ts::Float64)
    dummy = CompactEvent(0.0, UInt64(0), UInt64(0), Int32(0), Int64(0), -1.0f0, Int16(200), false, false)
    return IPWindow(fill(dummy, cap), 1, 0, ts, 0.0, 0, 0)
end

@inline function _push_event!(w::IPWindow, ev::CompactEvent)
    cap = length(w.events)
    w.events[w.head] = ev
    w.head = w.head == cap ? 1 : (w.head + 1)
    if w.count < cap
        w.count += 1
    end
    if ev.timestamp > w.last_seen
        w.last_seen = ev.timestamp
    end
end

mutable struct GlobalTrafficBaseline
    bucket_sec::Int64
    current_bucket_reqs::Int
    current_bucket_ok::Int
    ewma_rate::Float64
    ewma_ok_ratio::Float64
    recent_rate::Float64
    recent_ok_ratio::Float64
    samples::Int
end

function GlobalTrafficBaseline()
    return GlobalTrafficBaseline(Int64(0), 0, 0, 1.0, 0.95, 1.0, 0.95, 0)
end

function update_global!(g::GlobalTrafficBaseline, ts::Float64, is_ok::Bool)
    sec = floor(Int64, ts)
    if g.bucket_sec == 0
        g.bucket_sec = sec
    elseif sec > g.bucket_sec
        elapsed = max(1, Int(sec - g.bucket_sec))
        rate = g.current_bucket_reqs / elapsed
        ratio_ok = g.current_bucket_reqs > 0 ? (g.current_bucket_ok / g.current_bucket_reqs) : 1.0
        g.recent_rate = rate
        g.recent_ok_ratio = ratio_ok
        if g.samples == 0
            g.ewma_rate = max(rate, 0.1)
            g.ewma_ok_ratio = ratio_ok
        else
            is_spike = (rate > 2.0 * g.ewma_rate) && (ratio_ok >= 0.80)
            alpha_ewma = is_spike ? 0.005 : 0.05
            g.ewma_rate = (1.0 - alpha_ewma) * g.ewma_rate + alpha_ewma * rate
            g.ewma_ok_ratio = 0.95 * g.ewma_ok_ratio + 0.05 * ratio_ok
        end
        g.samples += 1
        g.bucket_sec = sec
        g.current_bucket_reqs = 0
        g.current_bucket_ok = 0
    end
    g.current_bucket_reqs += 1
    if is_ok
        g.current_bucket_ok += 1
    end
end

function is_flash_crowd(g::GlobalTrafficBaseline, n_active_ips::Int; rate_multiplier::Float32=3.0f0)::Bool
    g.samples < 5 && return false
    n_active_ips < 20 && return false
    live_rate = max(g.recent_rate, Float64(g.current_bucket_reqs))
    return (live_rate > g.ewma_rate * Float64(rate_multiplier)) && (g.recent_ok_ratio >= 0.80)
end

mutable struct SlidingWindowStore
    service::Symbol
    cfg::WindowsConfig
    windows::Dict{String,IPWindow}
    global_baseline::GlobalTrafficBaseline
    total_ingested::Int
end

function SlidingWindowStore(cfg::WindowsConfig; service::Symbol=:http)
    return SlidingWindowStore(service, cfg, Dict{String,IPWindow}(), GlobalTrafficBaseline(), 0)
end

active_ip_count(store::SlidingWindowStore) = length(store.windows)

@inline function _to_compact(entry::LogEntry)::Tuple{String,CompactEvent,Bool}
    ev = CompactEvent(
        entry.timestamp,
        hash(entry.path),
        entry.user_agent_hash,
        entry.query_length,
        entry.bytes_sent,
        entry.request_time_ms,
        entry.status,
        entry.method === :POST || entry.method === :HEAD,
        entry.has_user_agent,
    )
    return (entry.ip, ev, 200 <= entry.status < 300)
end

@inline function _ssh_kind_code(k::Symbol)::Int16
    k === :accepted && return SSH_CODE_ACCEPTED
    k === :auth_fail && return SSH_CODE_AUTH_FAIL
    k === :invalid_user && return SSH_CODE_INVALID_U
    k === :preauth_disconnect && return SSH_CODE_PREAUTH
    k === :banner_timeout && return SSH_CODE_BANNER_TO
    k === :max_tries && return SSH_CODE_MAX_TRIES
    return SSH_CODE_AUTH_FAIL
end

@inline function _to_compact(entry::SSHEvent)::Tuple{String,CompactEvent,Bool}
    c = _ssh_kind_code(entry.kind)
    ev = CompactEvent(
        entry.timestamp,
        entry.user_hash,
        UInt64(max(entry.src_port, Int32(0))),
        entry.src_port,
        Int64(0),
        0.0f0,
        c,
        entry.is_root,
        entry.has_user,
    )
    return (entry.ip, ev, c == SSH_CODE_ACCEPTED)
end

@inline function _smtp_kind_code(k::Symbol)::Int16
    k === :auth_ok && return SMTP_CODE_AUTH_OK
    k === :sasl_fail && return SMTP_CODE_SASL_FAIL
    k === :rcpt_reject_5xx && return SMTP_CODE_RCPT_5XX
    k === :tempfail_4xx && return SMTP_CODE_TEMP_4XX
    k === :lost_conn_preauth && return SMTP_CODE_PREAUTH
    k === :proto_error && return SMTP_CODE_PROTO_ERR
    k === :timeout && return SMTP_CODE_TIMEOUT
    return SMTP_CODE_SASL_FAIL
end

@inline function _to_compact(entry::SMTPEvent)::Tuple{String,CompactEvent,Bool}
    c = _smtp_kind_code(entry.kind)
    is_dov = entry.daemon === :dovecot
    ev = CompactEvent(
        entry.timestamp,
        entry.account_hash,
        is_dov ? UInt64(2) : UInt64(1),
        Int32(0),
        Int64(0),
        0.0f0,
        c,
        entry.has_account,
        is_dov,
    )
    return (entry.ip, ev, c == SMTP_CODE_AUTH_OK)
end

@inline function _ftp_kind_code(k::Symbol)::Int16
    k === :login_ok && return FTP_CODE_LOGIN_OK
    k === :auth_fail && return FTP_CODE_AUTH_FAIL
    k === :invalid_user && return FTP_CODE_INVALID_U
    k === :preauth_disconnect && return FTP_CODE_PREAUTH
    k === :proto_abuse && return FTP_CODE_PROTO_ABUSE
    k === :timeout && return FTP_CODE_TIMEOUT
    return FTP_CODE_AUTH_FAIL
end

@inline function _to_compact(entry::FTPEvent)::Tuple{String,CompactEvent,Bool}
    c = _ftp_kind_code(entry.kind)
    daemon_id = entry.daemon === :proftpd ? UInt64(2) : (entry.daemon === :pureftpd ? UInt64(3) : UInt64(1))
    sec_h = entry.src_port > 0 ? UInt64(entry.src_port) : daemon_id
    ev = CompactEvent(
        entry.timestamp,
        entry.user_hash,
        sec_h,
        entry.src_port,
        Int64(0),
        0.0f0,
        c,
        entry.is_priv_or_anon,
        entry.has_user,
    )
    return (entry.ip, ev, c == FTP_CODE_LOGIN_OK)
end

@inline function _vpn_kind_code(k::Symbol)::Int16
    k === :session_ok && return VPN_CODE_SESSION_OK
    k === :auth_fail && return VPN_CODE_AUTH_FAIL
    k === :handshake_fail && return VPN_CODE_HS_FAIL
    k === :mac_tls_fail && return VPN_CODE_MAC_TLS_FAIL
    k === :preauth_drop && return VPN_CODE_PREAUTH_DROP
    k === :proto_anomaly && return VPN_CODE_PROTO_ANOM
    k === :handshake_timeout && return VPN_CODE_TIMEOUT
    return VPN_CODE_HS_FAIL
end

@inline function _to_compact(entry::VPNEvent)::Tuple{String,CompactEvent,Bool}
    c = _vpn_kind_code(entry.kind)
    eng_id = entry.engine === :wireguard ? UInt64(2) : UInt64(1)
    sec_h = entry.src_port > 0 ? UInt64(entry.src_port) : eng_id
    ev = CompactEvent(
        entry.timestamp,
        entry.peer_hash,
        sec_h,
        entry.src_port,
        Int64(0),
        0.0f0,
        c,
        entry.engine === :wireguard,
        entry.has_peer,
    )
    return (entry.ip, ev, c == VPN_CODE_SESSION_OK)
end

@inline function event_is_bad(entry::LogEntry)::Bool
    return entry.status >= 400 || entry.request_time_ms >= 5000.0f0
end

@inline function event_is_bad(entry::SSHEvent)::Bool
    return entry.kind !== :accepted
end

@inline function event_is_bad(entry::SMTPEvent)::Bool
    return entry.kind !== :auth_ok
end

@inline function event_is_bad(entry::FTPEvent)::Bool
    return entry.kind !== :login_ok
end

@inline function event_is_bad(entry::VPNEvent)::Bool
    return entry.kind !== :session_ok
end

@inline event_target_hash(entry::LogEntry)::UInt64 = hash(entry.path)
@inline event_target_hash(entry::SSHEvent)::UInt64 = entry.user_hash
@inline event_target_hash(entry::SMTPEvent)::UInt64 = entry.account_hash
@inline event_target_hash(entry::FTPEvent)::UInt64 = entry.user_hash
@inline event_target_hash(entry::VPNEvent)::UInt64 = entry.peer_hash

"""
Ingest a parsed `ServiceEvent` (`LogEntry`, `SSHEvent`, or `SMTPEvent`).
Returns `true` when the IP should be evaluated by the ML engine.
When `early_eval_bad_events >= 2`, triggers early evaluation on repeated bad events
even below `min_requests` (mitigates low-volume gate evasion).
"""
function ingest!(
    store::SlidingWindowStore,
    entry::ServiceEvent,
    min_requests::Int;
    early_eval_bad_events::Int=0,
)::Bool
    store.total_ingested += 1
    ip, ev, is_ok = _to_compact(entry)
    is_bad = event_is_bad(entry)
    update_global!(store.global_baseline, ev.timestamp, is_ok)

    w = get(store.windows, ip, nothing)
    if w === nothing
        w = IPWindow(store.cfg.max_events_per_ip, ev.timestamp)
        store.windows[ip] = w
    end

    _push_event!(w, ev)
    w.events_since_eval += 1
    is_bad && (w.bad_events_since_eval += 1)

    early_ready = early_eval_bad_events >= 2 && w.bad_events_since_eval >= early_eval_bad_events
    if w.count < min_requests && !early_ready
        return false
    end
    if !early_ready && (ev.timestamp - w.last_eval) < store.cfg.eval_cooldown_sec && w.events_since_eval < min_requests
        return false
    end
    w.last_eval = ev.timestamp
    w.events_since_eval = 0
    w.bad_events_since_eval = 0
    return true
end

function _compute_iat_stats!(ts_list::Vector{Float64})::Tuple{Float32,Float32}
    sort!(ts_list)
    n_iat = length(ts_list) - 1
    n_iat <= 0 && return (0.0f0, 0.0f0)
    iat_sum = 0.0
    for i in 1:n_iat
        iat_sum += max(0.0, (ts_list[i+1] - ts_list[i]) * 1000.0)
    end
    iat_mean = iat_sum / n_iat
    iat_var = 0.0
    for i in 1:n_iat
        d = max(0.0, (ts_list[i+1] - ts_list[i]) * 1000.0) - iat_mean
        iat_var += d * d
    end
    iat_std = sqrt(iat_var / n_iat)
    iat_cv = Float32(iat_mean > 1e-3 ? (iat_std / iat_mean) : 0.0)
    return (Float32(iat_mean), iat_cv)
end

function _shannon_entropy(counts::Dict{UInt64,Int}, total::Int)::Float32
    (total <= 0 || isempty(counts)) && return 0.0f0
    inv_t = 1.0 / total
    ent = 0.0
    for cnt in values(counts)
        p = cnt * inv_t
        ent -= p * log2(p)
    end
    return Float32(ent)
end

function _extract_http_features_all(store::SlidingWindowStore, w::IPWindow, now_ts::Float64)::Tuple{Union{FeatureVector,Nothing},RobustSignals}
    short_cut = now_ts - store.cfg.short_window_sec
    med_cut = now_ts - store.cfg.medium_window_sec
    long_cut = now_ts - store.cfg.long_window_sec

    n_short = 0
    n_med = 0
    n_4xx = 0
    n_5xx = 0
    n_post_head = 0
    n_empty_ua = 0
    n_slow = 0
    sum_qlen = 0.0
    sum_bytes = 0.0

    # Long-window monotone robust counters
    n_long = 0
    n_4xx_long = 0
    n_5xx_slow_long = 0
    n_bad_long = 0
    paths_4xx_long = Set{UInt64}()
    uas_4xx_long = Set{UInt64}()
    # Worst 10s sub-bucket bad ratio (anti-dilution)
    sub_tot = Dict{Int64,Int}()
    sub_bad = Dict{Int64,Int}()

    path_counts = Dict{UInt64,Int}()
    ua_set = Set{UInt64}()
    ts_list = Float64[]
    sizehint!(ts_list, min(w.count, 128))

    cap = length(w.events)
    start_idx = w.count < cap ? 1 : w.head
    for k in 0:(w.count - 1)
        idx = mod1(start_idx + k, cap)
        ev = w.events[idx]
        ev.timestamp < long_cut && continue

        n_long += 1
        is_4xx = (400 <= ev.code < 500)
        is_5xx = (500 <= ev.code < 600)
        is_slow = (ev.code == 408 || ev.code == 499 || ev.duration_ms >= 5000.0f0)
        is_bad = is_4xx || is_5xx || is_slow

        if is_4xx
            n_4xx_long += 1
            push!(paths_4xx_long, ev.primary_hash)
            ev.flag_b && push!(uas_4xx_long, ev.secondary_hash)
        end
        if is_5xx || is_slow
            n_5xx_slow_long += 1
        end
        if is_bad
            n_bad_long += 1
        end
        bk = floor(Int64, ev.timestamp / 10.0)
        sub_tot[bk] = get(sub_tot, bk, 0) + 1
        is_bad && (sub_bad[bk] = get(sub_bad, bk, 0) + 1)

        ev.timestamp < med_cut && continue
        n_med += 1
        ev.timestamp >= short_cut && (n_short += 1)
        is_4xx && (n_4xx += 1)
        is_5xx && (n_5xx += 1)
        ev.flag_a && (n_post_head += 1)
        if !ev.flag_b
            n_empty_ua += 1
        else
            push!(ua_set, ev.secondary_hash)
        end
        is_slow && (n_slow += 1)
        sum_qlen += ev.aux_int
        sum_bytes += max(ev.bytes_sent, 0)
        path_counts[ev.primary_hash] = get(path_counts, ev.primary_hash, 0) + 1
        push!(ts_list, ev.timestamp)
    end

    n_long < 2 && return (nothing, ZERO_ROBUST)

    worst_sub = 0.0f0
    for (bk, tot) in sub_tot
        tot >= 2 || continue
        r = Float32(get(sub_bad, bk, 0) / tot)
        r > worst_sub && (worst_sub = r)
    end
    long_mins = max(store.cfg.long_window_sec / 60.0, 1.0)
    rs::RobustSignals = (
        Float32(n_4xx_long),
        Float32(length(paths_4xx_long)),
        Float32(n_5xx_slow_long),
        worst_sub,
        Float32(n_bad_long / long_mins),
        Float32(n_long),
        Float32((n_bad_long + 1.0) / (n_long + 4.0)),
        Float32(length(uas_4xx_long)),
    )

    if n_med < 2
        # Low-and-slow fallback: return neutral-ish FeatureVector so ensemble RobustDetector still evaluates
        fv_slow = (
            0.0f0, Float32(n_long / max(store.cfg.long_window_sec, 1.0)), 1.0f0, 0.0f0,
            Float32(n_4xx_long / n_long), Float32(n_5xx_slow_long / n_long),
            Float32(length(paths_4xx_long) / n_long), 0.0f0, 0.0f0, 0.0f0, 0.0f0, 0.0f0,
            Float32(store.cfg.medium_window_sec * 1000.0), 0.5f0, 0.0f0, 7.0f0,
        )
        return (fv_slow, rs)
    end

    inv_n = 1.0 / n_med

    rate_10s = Float32(n_short / max(store.cfg.short_window_sec, 1.0))
    rate_60s = Float32(n_med / max(store.cfg.medium_window_sec, 1.0))
    burst_ratio = Float32(rate_10s / max(rate_60s, 0.01f0))
    global_rate = max(store.global_baseline.recent_rate, store.global_baseline.ewma_rate, 0.1)
    ip_vs_global = Float32(rate_10s / global_rate)

    iat_mean, iat_cv = _compute_iat_stats!(ts_list)

    fv = (
        rate_10s,
        rate_60s,
        burst_ratio,
        ip_vs_global,
        Float32(n_4xx * inv_n),
        Float32(n_5xx * inv_n),
        Float32(length(path_counts) * inv_n),
        _shannon_entropy(path_counts, n_med),
        Float32(sum_qlen * inv_n),
        Float32(n_post_head * inv_n),
        Float32(length(ua_set) * inv_n),
        Float32(n_empty_ua * inv_n),
        iat_mean,
        iat_cv,
        Float32(n_slow * inv_n),
        Float32(log1p(sum_bytes * inv_n)),
    )
    return (fv, rs)
end

function _extract_ssh_features_all(store::SlidingWindowStore, w::IPWindow, now_ts::Float64)::Tuple{Union{FeatureVector,Nothing},RobustSignals}
    short_cut = now_ts - store.cfg.short_window_sec
    med_cut = now_ts - store.cfg.medium_window_sec
    long_cut = now_ts - store.cfg.long_window_sec

    n_short = 0
    n_med = 0
    n_accepted = 0
    n_auth_fail = 0
    n_invalid_u = 0
    n_preauth = 0
    n_banner_to = 0
    n_max_tries = 0
    n_root_bad = 0
    n_bad_user_events = 0

    # Long-window robust counters
    n_long = 0
    n_acc_long = 0
    n_fails_long = 0
    n_inv_long = 0
    failed_users_long = Set{UInt64}()
    ports_long = Set{UInt64}()
    sub_tot = Dict{Int64,Int}()
    sub_bad = Dict{Int64,Int}()

    failed_users = Dict{UInt64,Int}()
    ports = Set{UInt64}()
    ts_list = Float64[]
    sizehint!(ts_list, min(w.count, 128))

    cap = length(w.events)
    start_idx = w.count < cap ? 1 : w.head
    for k in 0:(w.count - 1)
        idx = mod1(start_idx + k, cap)
        ev = w.events[idx]
        ev.timestamp < long_cut && continue

        n_long += 1
        c = ev.code
        is_bad = (c != SSH_CODE_ACCEPTED)
        if !is_bad
            n_acc_long += 1
        else
            n_fails_long += 1
            c == SSH_CODE_INVALID_U && (n_inv_long += 1)
            ev.flag_b && push!(failed_users_long, ev.primary_hash)
        end
        ev.secondary_hash != 0 && push!(ports_long, ev.secondary_hash)
        bk = floor(Int64, ev.timestamp / 30.0)
        sub_tot[bk] = get(sub_tot, bk, 0) + 1
        is_bad && (sub_bad[bk] = get(sub_bad, bk, 0) + 1)

        ev.timestamp < med_cut && continue
        n_med += 1
        ev.timestamp >= short_cut && (n_short += 1)

        if c == SSH_CODE_ACCEPTED
            n_accepted += 1
        else
            c == SSH_CODE_AUTH_FAIL && (n_auth_fail += 1)
            c == SSH_CODE_INVALID_U && (n_invalid_u += 1)
            c == SSH_CODE_PREAUTH   && (n_preauth += 1)
            c == SSH_CODE_BANNER_TO && (n_banner_to += 1)
            c == SSH_CODE_MAX_TRIES && (n_max_tries += 1)
            ev.flag_a && (n_root_bad += 1)
            if ev.flag_b # has_user on failed/probed attempt
                n_bad_user_events += 1
                failed_users[ev.primary_hash] = get(failed_users, ev.primary_hash, 0) + 1
            end
        end
        ev.secondary_hash != 0 && push!(ports, ev.secondary_hash)
        push!(ts_list, ev.timestamp)
    end

    n_long < 2 && return (nothing, ZERO_ROBUST)

    worst_sub = 0.0f0
    for (bk, tot) in sub_tot
        tot >= 2 || continue
        r = Float32(get(sub_bad, bk, 0) / tot)
        r > worst_sub && (worst_sub = r)
    end
    long_mins = max(store.cfg.long_window_sec / 60.0, 1.0)
    rs::RobustSignals = (
        Float32(n_fails_long),
        Float32(length(failed_users_long)),
        Float32(n_inv_long),
        worst_sub,
        Float32(n_fails_long / long_mins),
        Float32(n_acc_long),
        Float32((n_fails_long + 1.0) / (n_long + 4.0)),
        Float32(length(ports_long)),
    )

    if n_med < 2
        fv_slow = (
            0.0f0, Float32(n_long / max(store.cfg.long_window_sec, 1.0)), 1.0f0, 0.0f0,
            Float32(n_fails_long / n_long), Float32(n_inv_long / n_long),
            length(failed_users_long) >= 2 ? Float32(length(failed_users_long) / n_long) : 0.0f0,
            0.0f0, 0.0f0, 0.0f0, 0.0f0,
            (n_acc_long == 0 && n_fails_long >= 2) ? 1.0f0 : 0.0f0,
            Float32(store.cfg.medium_window_sec * 1000.0), 0.5f0, 0.0f0, Float32(log1p(length(ports_long))),
        )
        return (fv_slow, rs)
    end

    inv_n = 1.0 / n_med

    rate_short = Float32(n_short / max(store.cfg.short_window_sec, 1.0))
    rate_med = Float32(n_med / max(store.cfg.medium_window_sec, 1.0))
    burst_ratio = Float32(rate_short / max(rate_med, 0.002f0))
    global_rate = max(store.global_baseline.recent_rate, store.global_baseline.ewma_rate, 0.02)
    ip_vs_global = Float32(rate_short / global_rate)

    n_suspicious = n_med - n_accepted
    total_auth_fails = n_auth_fail + n_invalid_u + n_max_tries
    # Spraying diversity requires >= 2 distinct failed usernames so a single mistyped password isn't 100% "spraying"
    uniq_u_ratio = length(failed_users) >= 2 ? Float32(length(failed_users) / n_med) : 0.0f0
    u_entropy = _shannon_entropy(failed_users, n_bad_user_events)
    zero_success = (n_accepted == 0 && n_suspicious >= 2) ? 1.0f0 : 0.0f0
    iat_mean, iat_cv = _compute_iat_stats!(ts_list)

    fv = (
        rate_short,
        rate_med,
        burst_ratio,
        ip_vs_global,
        Float32(total_auth_fails * inv_n),
        Float32(n_invalid_u * inv_n),
        uniq_u_ratio,
        u_entropy,
        Float32(n_root_bad * inv_n),
        Float32(n_preauth * inv_n),
        Float32(n_max_tries * inv_n),
        zero_success,
        iat_mean,
        iat_cv,
        Float32(n_banner_to * inv_n),
        Float32(log1p(length(ports))),
    )
    return (fv, rs)
end

function _extract_smtp_features_all(store::SlidingWindowStore, w::IPWindow, now_ts::Float64)::Tuple{Union{FeatureVector,Nothing},RobustSignals}
    short_cut = now_ts - store.cfg.short_window_sec
    med_cut = now_ts - store.cfg.medium_window_sec
    long_cut = now_ts - store.cfg.long_window_sec

    n_short = 0
    n_med = 0
    n_auth_ok = 0
    n_sasl_fail = 0
    n_rcpt_5xx = 0
    n_temp_4xx = 0
    n_preauth = 0
    n_proto_err = 0
    n_timeout = 0
    n_bad_acct_events = 0
    saw_postfix_bad = false
    saw_dovecot_bad = false

    # Long-window robust counters
    n_long = 0
    n_ok_long = 0
    n_bad_long = 0
    n_sasl_long = 0
    n_rcpt_long = 0
    failed_accts_long = Set{UInt64}()
    daemons_bad_long = Set{UInt64}()
    sub_tot = Dict{Int64,Int}()
    sub_bad = Dict{Int64,Int}()

    failed_accts = Dict{UInt64,Int}()
    ts_list = Float64[]
    sizehint!(ts_list, min(w.count, 128))

    cap = length(w.events)
    start_idx = w.count < cap ? 1 : w.head
    for k in 0:(w.count - 1)
        idx = mod1(start_idx + k, cap)
        ev = w.events[idx]
        ev.timestamp < long_cut && continue

        n_long += 1
        c = ev.code
        is_bad = (c != SMTP_CODE_AUTH_OK)
        if !is_bad
            n_ok_long += 1
        else
            n_bad_long += 1
            c == SMTP_CODE_SASL_FAIL && (n_sasl_long += 1)
            c == SMTP_CODE_RCPT_5XX  && (n_rcpt_long += 1)
            ev.flag_a && push!(failed_accts_long, ev.primary_hash)
            push!(daemons_bad_long, ev.secondary_hash)
        end
        bk = floor(Int64, ev.timestamp / 30.0)
        sub_tot[bk] = get(sub_tot, bk, 0) + 1
        is_bad && (sub_bad[bk] = get(sub_bad, bk, 0) + 1)

        ev.timestamp < med_cut && continue
        n_med += 1
        ev.timestamp >= short_cut && (n_short += 1)

        if c == SMTP_CODE_AUTH_OK
            n_auth_ok += 1
        else
            c == SMTP_CODE_SASL_FAIL && (n_sasl_fail += 1)
            c == SMTP_CODE_RCPT_5XX  && (n_rcpt_5xx += 1)
            c == SMTP_CODE_TEMP_4XX  && (n_temp_4xx += 1)
            c == SMTP_CODE_PREAUTH   && (n_preauth += 1)
            c == SMTP_CODE_PROTO_ERR && (n_proto_err += 1)
            c == SMTP_CODE_TIMEOUT   && (n_timeout += 1)
            if ev.flag_b
                saw_dovecot_bad = true
            else
                saw_postfix_bad = true
            end
            if ev.flag_a # has_account on failed/rejected attempt
                n_bad_acct_events += 1
                failed_accts[ev.primary_hash] = get(failed_accts, ev.primary_hash, 0) + 1
            end
        end
        push!(ts_list, ev.timestamp)
    end

    n_long < 2 && return (nothing, ZERO_ROBUST)

    worst_sub = 0.0f0
    for (bk, tot) in sub_tot
        tot >= 2 || continue
        r = Float32(get(sub_bad, bk, 0) / tot)
        r > worst_sub && (worst_sub = r)
    end
    long_mins = max(store.cfg.long_window_sec / 60.0, 1.0)
    rs::RobustSignals = (
        Float32(n_sasl_long),
        Float32(length(failed_accts_long)),
        Float32(n_rcpt_long),
        worst_sub,
        Float32(n_bad_long / long_mins),
        Float32(n_ok_long),
        Float32((n_bad_long + 1.0) / (n_long + 4.0)),
        Float32(length(daemons_bad_long)),
    )

    if n_med < 2
        fv_slow = (
            0.0f0, Float32(n_long / max(store.cfg.long_window_sec, 1.0)), 1.0f0, 0.0f0,
            Float32(n_sasl_long / n_long), Float32(n_rcpt_long / n_long),
            length(failed_accts_long) >= 2 ? Float32(length(failed_accts_long) / n_long) : 0.0f0,
            0.0f0, 0.0f0, 0.0f0, 0.0f0,
            (n_ok_long == 0 && n_bad_long >= 2) ? 1.0f0 : 0.0f0,
            Float32(store.cfg.medium_window_sec * 1000.0), 0.5f0, 0.0f0,
            length(daemons_bad_long) >= 2 ? 1.0f0 : 0.0f0,
        )
        return (fv_slow, rs)
    end

    inv_n = 1.0 / n_med

    rate_short = Float32(n_short / max(store.cfg.short_window_sec, 1.0))
    rate_med = Float32(n_med / max(store.cfg.medium_window_sec, 1.0))
    burst_ratio = Float32(rate_short / max(rate_med, 0.002f0))
    global_rate = max(store.global_baseline.recent_rate, store.global_baseline.ewma_rate, 0.02)
    ip_vs_global = Float32(rate_short / global_rate)

    n_suspicious = n_med - n_auth_ok
    uniq_a_ratio = length(failed_accts) >= 2 ? Float32(length(failed_accts) / n_med) : 0.0f0
    a_entropy = _shannon_entropy(failed_accts, n_bad_acct_events)
    zero_success = (n_auth_ok == 0 && n_suspicious >= 2) ? 1.0f0 : 0.0f0
    multi_proto = (saw_postfix_bad && saw_dovecot_bad) ? 1.0f0 : 0.0f0
    iat_mean, iat_cv = _compute_iat_stats!(ts_list)

    fv = (
        rate_short,
        rate_med,
        burst_ratio,
        ip_vs_global,
        Float32(n_sasl_fail * inv_n),
        Float32(n_rcpt_5xx * inv_n),
        uniq_a_ratio,
        a_entropy,
        Float32(n_temp_4xx * inv_n),
        Float32(n_preauth * inv_n),
        Float32(n_proto_err * inv_n),
        zero_success,
        iat_mean,
        iat_cv,
        Float32(n_timeout * inv_n),
        multi_proto,
    )
    return (fv, rs)
end

function _extract_ftp_features_all(store::SlidingWindowStore, w::IPWindow, now_ts::Float64)::Tuple{Union{FeatureVector,Nothing},RobustSignals}
    short_cut = now_ts - store.cfg.short_window_sec
    med_cut = now_ts - store.cfg.medium_window_sec
    long_cut = now_ts - store.cfg.long_window_sec

    n_short = 0
    n_med = 0
    n_login_ok = 0
    n_auth_fail = 0
    n_invalid_u = 0
    n_preauth = 0
    n_proto_abuse = 0
    n_timeout = 0
    n_priv_bad = 0
    n_bad_user_events = 0

    n_long = 0
    n_ok_long = 0
    n_fails_long = 0
    n_inv_abuse_long = 0
    failed_users_long = Set{UInt64}()
    sec_long = Set{UInt64}()
    sub_tot = Dict{Int64,Int}()
    sub_bad = Dict{Int64,Int}()

    failed_users = Dict{UInt64,Int}()
    sec_set = Set{UInt64}()
    ts_list = Float64[]
    sizehint!(ts_list, min(w.count, 128))

    cap = length(w.events)
    start_idx = w.count < cap ? 1 : w.head
    for k in 0:(w.count - 1)
        idx = mod1(start_idx + k, cap)
        ev = w.events[idx]
        ev.timestamp < long_cut && continue

        n_long += 1
        c = ev.code
        is_bad = (c != FTP_CODE_LOGIN_OK)
        if !is_bad
            n_ok_long += 1
        else
            n_fails_long += 1
            (c == FTP_CODE_INVALID_U || c == FTP_CODE_PROTO_ABUSE) && (n_inv_abuse_long += 1)
            ev.flag_b && push!(failed_users_long, ev.primary_hash)
        end
        ev.secondary_hash != 0 && push!(sec_long, ev.secondary_hash)
        bk = floor(Int64, ev.timestamp / 30.0)
        sub_tot[bk] = get(sub_tot, bk, 0) + 1
        is_bad && (sub_bad[bk] = get(sub_bad, bk, 0) + 1)

        ev.timestamp < med_cut && continue
        n_med += 1
        ev.timestamp >= short_cut && (n_short += 1)

        if c == FTP_CODE_LOGIN_OK
            n_login_ok += 1
        else
            c == FTP_CODE_AUTH_FAIL   && (n_auth_fail += 1)
            c == FTP_CODE_INVALID_U   && (n_invalid_u += 1)
            c == FTP_CODE_PREAUTH     && (n_preauth += 1)
            c == FTP_CODE_PROTO_ABUSE && (n_proto_abuse += 1)
            c == FTP_CODE_TIMEOUT     && (n_timeout += 1)
            ev.flag_a && (n_priv_bad += 1)
            if ev.flag_b
                n_bad_user_events += 1
                failed_users[ev.primary_hash] = get(failed_users, ev.primary_hash, 0) + 1
            end
        end
        ev.secondary_hash != 0 && push!(sec_set, ev.secondary_hash)
        push!(ts_list, ev.timestamp)
    end

    n_long < 2 && return (nothing, ZERO_ROBUST)

    worst_sub = 0.0f0
    for (bk, tot) in sub_tot
        tot >= 2 || continue
        r = Float32(get(sub_bad, bk, 0) / tot)
        r > worst_sub && (worst_sub = r)
    end
    long_mins = max(store.cfg.long_window_sec / 60.0, 1.0)
    rs::RobustSignals = (
        Float32(n_fails_long),
        Float32(length(failed_users_long)),
        Float32(n_inv_abuse_long),
        worst_sub,
        Float32(n_fails_long / long_mins),
        Float32(n_ok_long),
        Float32((n_fails_long + 1.0) / (n_long + 4.0)),
        Float32(length(sec_long)),
    )

    if n_med < 2
        fv_slow = (
            0.0f0, Float32(n_long / max(store.cfg.long_window_sec, 1.0)), 1.0f0, 0.0f0,
            Float32(n_fails_long / n_long), Float32(n_inv_abuse_long / n_long),
            length(failed_users_long) >= 2 ? Float32(length(failed_users_long) / n_long) : 0.0f0,
            0.0f0, 0.0f0, 0.0f0, 0.0f0,
            (n_ok_long == 0 && n_fails_long >= 2) ? 1.0f0 : 0.0f0,
            Float32(store.cfg.medium_window_sec * 1000.0), 0.5f0, 0.0f0, Float32(log1p(length(sec_long))),
        )
        return (fv_slow, rs)
    end

    inv_n = 1.0 / n_med

    rate_short = Float32(n_short / max(store.cfg.short_window_sec, 1.0))
    rate_med = Float32(n_med / max(store.cfg.medium_window_sec, 1.0))
    burst_ratio = Float32(rate_short / max(rate_med, 0.002f0))
    global_rate = max(store.global_baseline.recent_rate, store.global_baseline.ewma_rate, 0.02)
    ip_vs_global = Float32(rate_short / global_rate)

    n_suspicious = n_med - n_login_ok
    total_auth_fails = n_auth_fail + n_invalid_u
    uniq_u_ratio = length(failed_users) >= 2 ? Float32(length(failed_users) / n_med) : 0.0f0
    u_entropy = _shannon_entropy(failed_users, n_bad_user_events)
    zero_success = (n_login_ok == 0 && n_suspicious >= 2) ? 1.0f0 : 0.0f0
    iat_mean, iat_cv = _compute_iat_stats!(ts_list)

    fv = (
        rate_short,
        rate_med,
        burst_ratio,
        ip_vs_global,
        Float32(total_auth_fails * inv_n),
        Float32(n_invalid_u * inv_n),
        uniq_u_ratio,
        u_entropy,
        Float32(n_priv_bad * inv_n),
        Float32(n_preauth * inv_n),
        Float32(n_proto_abuse * inv_n),
        zero_success,
        iat_mean,
        iat_cv,
        Float32(n_timeout * inv_n),
        Float32(log1p(length(sec_set))),
    )
    return (fv, rs)
end

function _extract_vpn_features_all(store::SlidingWindowStore, w::IPWindow, now_ts::Float64)::Tuple{Union{FeatureVector,Nothing},RobustSignals}
    short_cut = now_ts - store.cfg.short_window_sec
    med_cut = now_ts - store.cfg.medium_window_sec
    long_cut = now_ts - store.cfg.long_window_sec

    n_short = 0
    n_med = 0
    n_sess_ok = 0
    n_auth_fail = 0
    n_hs_fail = 0
    n_mac_tls = 0
    n_preauth = 0
    n_proto = 0
    n_timeout = 0
    n_bad_peer_events = 0

    n_long = 0
    n_ok_long = 0
    n_fails_long = 0
    n_mac_auth_long = 0
    failed_peers_long = Set{UInt64}()
    sec_long = Set{UInt64}()
    sub_tot = Dict{Int64,Int}()
    sub_bad = Dict{Int64,Int}()

    failed_peers = Dict{UInt64,Int}()
    sec_set = Set{UInt64}()
    ts_list = Float64[]
    sizehint!(ts_list, min(w.count, 128))

    cap = length(w.events)
    start_idx = w.count < cap ? 1 : w.head
    for k in 0:(w.count - 1)
        idx = mod1(start_idx + k, cap)
        ev = w.events[idx]
        ev.timestamp < long_cut && continue

        n_long += 1
        c = ev.code
        is_bad = (c != VPN_CODE_SESSION_OK)
        if !is_bad
            n_ok_long += 1
        else
            n_fails_long += 1
            (c == VPN_CODE_AUTH_FAIL || c == VPN_CODE_MAC_TLS_FAIL || c == VPN_CODE_PROTO_ANOM) && (n_mac_auth_long += 1)
            ev.flag_b && push!(failed_peers_long, ev.primary_hash)
        end
        ev.secondary_hash != 0 && push!(sec_long, ev.secondary_hash)
        bk = floor(Int64, ev.timestamp / 30.0)
        sub_tot[bk] = get(sub_tot, bk, 0) + 1
        is_bad && (sub_bad[bk] = get(sub_bad, bk, 0) + 1)

        ev.timestamp < med_cut && continue
        n_med += 1
        ev.timestamp >= short_cut && (n_short += 1)

        if c == VPN_CODE_SESSION_OK
            n_sess_ok += 1
        else
            c == VPN_CODE_AUTH_FAIL    && (n_auth_fail += 1)
            c == VPN_CODE_HS_FAIL      && (n_hs_fail += 1)
            c == VPN_CODE_MAC_TLS_FAIL && (n_mac_tls += 1)
            c == VPN_CODE_PREAUTH_DROP && (n_preauth += 1)
            c == VPN_CODE_PROTO_ANOM   && (n_proto += 1)
            c == VPN_CODE_TIMEOUT      && (n_timeout += 1)
            if ev.flag_b
                n_bad_peer_events += 1
                failed_peers[ev.primary_hash] = get(failed_peers, ev.primary_hash, 0) + 1
            end
        end
        ev.secondary_hash != 0 && push!(sec_set, ev.secondary_hash)
        push!(ts_list, ev.timestamp)
    end

    n_long < 2 && return (nothing, ZERO_ROBUST)

    worst_sub = 0.0f0
    for (bk, tot) in sub_tot
        tot >= 2 || continue
        r = Float32(get(sub_bad, bk, 0) / tot)
        r > worst_sub && (worst_sub = r)
    end
    long_mins = max(store.cfg.long_window_sec / 60.0, 1.0)
    rs::RobustSignals = (
        Float32(n_fails_long),
        Float32(length(failed_peers_long)),
        Float32(n_mac_auth_long),
        worst_sub,
        Float32(n_fails_long / long_mins),
        Float32(n_ok_long),
        Float32((n_fails_long + 1.0) / (n_long + 4.0)),
        Float32(length(sec_long)),
    )

    if n_med < 2
        fv_slow = (
            0.0f0, Float32(n_long / max(store.cfg.long_window_sec, 1.0)), 1.0f0, 0.0f0,
            Float32(n_fails_long / n_long), Float32(n_mac_auth_long / n_long),
            length(failed_peers_long) >= 2 ? Float32(length(failed_peers_long) / n_long) : 0.0f0,
            0.0f0, 0.0f0, 0.0f0, 0.0f0,
            (n_ok_long == 0 && n_fails_long >= 2) ? 1.0f0 : 0.0f0,
            Float32(store.cfg.medium_window_sec * 1000.0), 0.5f0, 0.0f0, Float32(log1p(length(sec_long))),
        )
        return (fv_slow, rs)
    end

    inv_n = 1.0 / n_med

    rate_short = Float32(n_short / max(store.cfg.short_window_sec, 1.0))
    rate_med = Float32(n_med / max(store.cfg.medium_window_sec, 1.0))
    burst_ratio = Float32(rate_short / max(rate_med, 0.002f0))
    global_rate = max(store.global_baseline.recent_rate, store.global_baseline.ewma_rate, 0.02)
    ip_vs_global = Float32(rate_short / global_rate)

    n_suspicious = n_med - n_sess_ok
    total_hs_fails = n_hs_fail + n_mac_tls + n_timeout
    uniq_p_ratio = length(failed_peers) >= 2 ? Float32(length(failed_peers) / n_med) : 0.0f0
    p_entropy = _shannon_entropy(failed_peers, n_bad_peer_events)
    zero_tunnel = (n_sess_ok == 0 && n_suspicious >= 2) ? 1.0f0 : 0.0f0
    iat_mean, iat_cv = _compute_iat_stats!(ts_list)

    fv = (
        rate_short,
        rate_med,
        burst_ratio,
        ip_vs_global,
        Float32(total_hs_fails * inv_n),
        Float32(n_auth_fail * inv_n),
        uniq_p_ratio,
        p_entropy,
        Float32(n_mac_tls * inv_n),
        Float32(n_preauth * inv_n),
        Float32(n_proto * inv_n),
        zero_tunnel,
        iat_mean,
        iat_cv,
        Float32(n_timeout * inv_n),
        Float32(log1p(length(sec_set))),
    )
    return (fv, rs)
end

"""
Encode the most recent `<= seq_len` ordered `CompactEvent`s for `ip` into preallocated
`buf::Matrix{Float32}` of shape `(SEQ_DIM, >= seq_len)` with zero heap allocations.
Returns the valid sequence length `T` written into columns `1:T`.
"""
function extract_event_sequence!(
    buf::Matrix{Float32},
    store::SlidingWindowStore,
    ip::AbstractString,
    now_ts::Float64,
    seq_len::Int,
)::Int
    w = get(store.windows, ip, nothing)
    w === nothing && return 0
    w.count < 2 && return 0
    max_t = min(seq_len, size(buf, 2), w.count)
    max_t <= 0 && return 0

    cap = length(w.events)
    svc = store.service
    long_cut = now_ts - store.cfg.long_window_sec

    # Locate earliest ring index within the last `max_t` entries
    start_offset = w.count - max_t
    ring_base = w.count < cap ? 1 : w.head

    t_out = 0
    prev_ts = 0.0
    prev_primary = UInt64(0)
    prev_sec = UInt64(0)

    @inbounds for k in start_offset:(w.count - 1)
        idx = mod1(ring_base + k, cap)
        ev = w.events[idx]
        ev.timestamp < long_cut && continue

        t_out += 1
        dt_ms = t_out == 1 ? 0.0f0 : Float32(max(0.0, (ev.timestamp - prev_ts) * 1000.0))
        c1_dt = Float32(log1p(dt_ms) / 10.0)

        c = ev.code
        is_bad = 0.0f0
        is_auth_4xx = 0.0f0
        is_proto_5xx = 0.0f0
        is_preauth = 0.0f0
        is_timeout = 0.0f0
        aux_sig = 0.0f0

        if svc === :http
            if c >= 400 || ev.duration_ms >= 5000.0f0
                is_bad = 1.0f0
            end
            if 400 <= c < 500
                is_auth_4xx = 1.0f0
            elseif c >= 500
                is_proto_5xx = 1.0f0
            end
            if !ev.flag_b
                is_preauth = 1.0f0
            end
            if c == 408 || c == 499 || ev.duration_ms >= 5000.0f0
                is_timeout = 1.0f0
            end
            aux_sig = Float32(min(log1p(max(ev.aux_int, Int32(0))) / 8.0, 1.0))
        elseif svc === :ssh
            is_bad = c != SSH_CODE_ACCEPTED ? 1.0f0 : 0.0f0
            is_auth_4xx = (c == SSH_CODE_AUTH_FAIL || c == SSH_CODE_INVALID_U || c == SSH_CODE_MAX_TRIES) ? 1.0f0 : 0.0f0
            is_proto_5xx = (c == SSH_CODE_INVALID_U || c == SSH_CODE_MAX_TRIES) ? 1.0f0 : 0.0f0
            is_preauth = c == SSH_CODE_PREAUTH ? 1.0f0 : 0.0f0
            is_timeout = c == SSH_CODE_BANNER_TO ? 1.0f0 : 0.0f0
            aux_sig = (t_out > 1 && ev.secondary_hash != 0 && ev.secondary_hash != prev_sec) ? 1.0f0 : 0.0f0
        elseif svc === :smtp
            is_bad = c != SMTP_CODE_AUTH_OK ? 1.0f0 : 0.0f0
            is_auth_4xx = (c == SMTP_CODE_SASL_FAIL || c == SMTP_CODE_TEMP_4XX) ? 1.0f0 : 0.0f0
            is_proto_5xx = (c == SMTP_CODE_RCPT_5XX || c == SMTP_CODE_PROTO_ERR) ? 1.0f0 : 0.0f0
            is_preauth = c == SMTP_CODE_PREAUTH ? 1.0f0 : 0.0f0
            is_timeout = c == SMTP_CODE_TIMEOUT ? 1.0f0 : 0.0f0
            aux_sig = (t_out > 1 && ev.secondary_hash != prev_sec) ? 1.0f0 : 0.0f0
        elseif svc === :ftp
            is_bad = c != FTP_CODE_LOGIN_OK ? 1.0f0 : 0.0f0
            is_auth_4xx = (c == FTP_CODE_AUTH_FAIL || c == FTP_CODE_INVALID_U) ? 1.0f0 : 0.0f0
            is_proto_5xx = c == FTP_CODE_PROTO_ABUSE ? 1.0f0 : 0.0f0
            is_preauth = c == FTP_CODE_PREAUTH ? 1.0f0 : 0.0f0
            is_timeout = c == FTP_CODE_TIMEOUT ? 1.0f0 : 0.0f0
            aux_sig = (t_out > 1 && ev.secondary_hash != 0 && ev.secondary_hash != prev_sec) ? 1.0f0 : 0.0f0
        else # :vpn
            is_bad = c != VPN_CODE_SESSION_OK ? 1.0f0 : 0.0f0
            is_auth_4xx = (c == VPN_CODE_AUTH_FAIL || c == VPN_CODE_HS_FAIL) ? 1.0f0 : 0.0f0
            is_proto_5xx = (c == VPN_CODE_MAC_TLS_FAIL || c == VPN_CODE_PROTO_ANOM) ? 1.0f0 : 0.0f0
            is_preauth = c == VPN_CODE_PREAUTH_DROP ? 1.0f0 : 0.0f0
            is_timeout = c == VPN_CODE_TIMEOUT ? 1.0f0 : 0.0f0
            aux_sig = (t_out > 1 && ev.secondary_hash != 0 && ev.secondary_hash != prev_sec) ? 1.0f0 : 0.0f0
        end

        new_target = (t_out > 1 && ev.primary_hash != 0 && ev.primary_hash != prev_primary) ? 1.0f0 : 0.0f0

        buf[1, t_out] = c1_dt
        buf[2, t_out] = is_bad
        buf[3, t_out] = is_auth_4xx
        buf[4, t_out] = is_proto_5xx
        buf[5, t_out] = is_preauth
        buf[6, t_out] = is_timeout
        buf[7, t_out] = new_target
        buf[8, t_out] = aux_sig

        prev_ts = ev.timestamp
        prev_primary = ev.primary_hash
        prev_sec = ev.secondary_hash
    end

    return t_out
end

"""
Compute both the 16-d `FeatureVector` and 8-d `RobustSignals` in a single pass.
"""
function extract_all(store::SlidingWindowStore, ip::AbstractString, now_ts::Float64)::Tuple{Union{FeatureVector,Nothing},RobustSignals}
    w = get(store.windows, ip, nothing)
    w === nothing && return (nothing, ZERO_ROBUST)
    w.count < 2 && return (nothing, ZERO_ROBUST)
    if store.service === :ssh
        return _extract_ssh_features_all(store, w, now_ts)
    elseif store.service === :smtp
        return _extract_smtp_features_all(store, w, now_ts)
    elseif store.service === :ftp
        return _extract_ftp_features_all(store, w, now_ts)
    elseif store.service === :vpn
        return _extract_vpn_features_all(store, w, now_ts)
    else
        return _extract_http_features_all(store, w, now_ts)
    end
end

"""
Compute the 16-dimensional FeatureVector for `ip` at reference time `now_ts`
using the protocol-specific extractor (`:http`, `:ssh`, or `:smtp`).
"""
function extract_features(store::SlidingWindowStore, ip::AbstractString, now_ts::Float64)::Union{FeatureVector,Nothing}
    return extract_all(store, ip, now_ts)[1]
end

function evict_stale!(store::SlidingWindowStore, now_ts::Float64)::Int
    cutoff = now_ts - store.cfg.ip_ttl_sec
    removed = 0
    for (ip, w) in collect(store.windows)
        if w.last_seen < cutoff
            delete!(store.windows, ip)
            removed += 1
        end
    end
    return removed
end

end # module Features
