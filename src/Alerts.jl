module Alerts

using Dates
using Downloads
using JSON3
using Logging
using ..Types: Decision

export TelegramConfig, WebhookConfig, AlertsConfig, AlertEvent, AlertManager,
       default_alerts_config, start_alerts!, stop_alerts!,
       enqueue_alert!, send_test_alert!, build_webhook_payload, build_telegram_payload

struct TelegramConfig
    enabled::Bool
    bot_token::String
    chat_id::String
    thread_id::Int
    timeout_sec::Float64
end

struct WebhookConfig
    name::String
    enabled::Bool
    url::String
    format::Symbol                   # :json, :slack, :discord
    headers::Dict{String,String}
    timeout_sec::Float64
end

struct AlertsConfig
    enabled::Bool
    events::Set{Symbol}              # :ban, :dry_ban, :circuit_break, :poison_guard
    dedup_window_sec::Float64
    max_alerts_per_minute::Int
    max_retries::Int
    telegram::TelegramConfig
    webhooks::Vector{WebhookConfig}
end

function default_alerts_config(; enabled::Bool=false)::AlertsConfig
    return AlertsConfig(
        enabled,
        Set{Symbol}([:ban, :circuit_break, :poison_guard]),
        300.0,
        20,
        2,
        TelegramConfig(false, "", "", 0, 5.0),
        WebhookConfig[],
    )
end

struct AlertEvent
    kind::Symbol                     # :ban, :dry_ban, :circuit_break, :poison_guard, :test, :digest
    service::Symbol
    ip::String
    timestamp::Float64
    score::Float32
    member::Symbol
    reason::String
    jail_name::String
    country::String
    asn::UInt32
    intel_feeds::String
    host::String
end

function AlertEvent(dec::Decision, jail_name::AbstractString; host::AbstractString=gethostname())
    return AlertEvent(
        dec.action,
        dec.service,
        dec.ip,
        dec.timestamp,
        dec.score_final,
        dec.member,
        dec.reason,
        String(jail_name),
        dec.country,
        dec.asn,
        dec.intel_feeds,
        String(host),
    )
end

function _default_http_post(
    url::AbstractString,
    body::AbstractString,
    headers::Dict{String,String};
    timeout_sec::Float64=5.0,
)::Tuple{Bool,Int,String}
    hdrs = Pair{String,String}["Content-Type" => "application/json"]
    for (k, v) in headers
        push!(hdrs, k => v)
    end
    out_buf = IOBuffer()
    try
        resp = Downloads.request(
            String(url);
            method="POST",
            headers=hdrs,
            input=IOBuffer(body),
            output=out_buf,
            timeout=timeout_sec,
            throw=false,
        )
        if resp isa Downloads.Response
            txt = String(take!(out_buf))
            return (200 <= resp.status < 300, resp.status, txt)
        else
            return (false, 0, string(resp))
        end
    catch e
        return (false, 0, sprint(showerror, e))
    end
end

function _escape_html(s::AbstractString)::String
    return replace(String(s), "&" => "&amp;", "<" => "&lt;", ">" => "&gt;")
end

function _format_summary_text(ev::AlertEvent)::String
    ts_str = Dates.format(Dates.unix2datetime(ev.timestamp), "yyyy-mm-dd HH:MM:SS") * "Z"
    geo_part = ""
    if !isempty(ev.country) || ev.asn > 0
        asn_s = ev.asn > 0 ? " AS$(ev.asn)" : ""
        geo_part = " [$(ev.country)$(asn_s)]"
    end
    intel_part = isempty(ev.intel_feeds) ? "" : " feeds=$(ev.intel_feeds)"
    if ev.kind === :poison_guard
        return "[MLBan] POISON GUARD REJECTED | host=$(ev.host) service=$(ev.service) reason=$(ev.reason) at $(ts_str)"
    elseif ev.kind === :digest
        return "[MLBan] ALERT RATE-LIMIT DIGEST | host=$(ev.host) $(ev.reason) at $(ts_str)"
    elseif ev.kind === :test
        return "[MLBan] TEST ALERT | host=$(ev.host) $(ev.reason) at $(ts_str)"
    else
        return "[MLBan] $(uppercase(String(ev.kind))) | host=$(ev.host) svc=$(ev.service) ip=$(ev.ip)$(geo_part)$(intel_part) score=$(round(ev.score; digits=3)) member=$(ev.member) jail=$(ev.jail_name) reason=$(ev.reason) at $(ts_str)"
    end
end

function build_telegram_payload(ev::AlertEvent, chat_id::AbstractString; thread_id::Int=0)::String
    ts_str = Dates.format(Dates.unix2datetime(ev.timestamp), "yyyy-mm-dd HH:MM:SS") * "Z"
    lines = String[]
    if ev.kind === :poison_guard
        push!(lines, "<b>[MLBan] Anti-Poisoning Guard Rejected Retrain</b>")
        push!(lines, "Host: <code>$(_escape_html(ev.host))</code> | Service: <code>$(ev.service)</code>")
        push!(lines, "Reason: <code>$(_escape_html(ev.reason))</code>")
    elseif ev.kind === :digest
        push!(lines, "<b>[MLBan] Alert Rate-Limit Summary</b>")
        push!(lines, "Host: <code>$(_escape_html(ev.host))</code>")
        push!(lines, _escape_html(ev.reason))
    elseif ev.kind === :test
        push!(lines, "<b>[MLBan] Test Alert</b>")
        push!(lines, "Host: <code>$(_escape_html(ev.host))</code>")
        push!(lines, _escape_html(ev.reason))
    else
        push!(lines, "<b>[MLBan] $(uppercase(String(ev.kind))) ($(ev.service))</b>")
        geo_str = isempty(ev.country) ? (ev.asn > 0 ? "AS$(ev.asn)" : "") : (ev.asn > 0 ? "$(ev.country) / AS$(ev.asn)" : ev.country)
        ip_line = "IP: <code>$(_escape_html(ev.ip))</code>" * (isempty(geo_str) ? "" : " ($(_escape_html(geo_str)))")
        push!(lines, ip_line)
        !isempty(ev.intel_feeds) && push!(lines, "Threat Intel: <code>$(_escape_html(ev.intel_feeds))</code>")
        push!(lines, "Score: <code>$(round(ev.score; digits=3))</code> | Member: <code>$(ev.member)</code> | Jail: <code>$(_escape_html(ev.jail_name))</code>")
        push!(lines, "Reason: <code>$(_escape_html(ev.reason))</code>")
        push!(lines, "Host: <code>$(_escape_html(ev.host))</code>")
    end
    push!(lines, "UTC: $(ts_str)")

    d = Dict{String,Any}(
        "chat_id" => String(chat_id),
        "text" => join(lines, "\n"),
        "parse_mode" => "HTML",
        "disable_web_page_preview" => true,
    )
    thread_id > 0 && (d["message_thread_id"] = thread_id)
    return JSON3.write(d)
end

function build_webhook_payload(ev::AlertEvent, format::Symbol)::String
    summary = _format_summary_text(ev)
    if format === :slack
        return JSON3.write(Dict{String,Any}(
            "text" => summary,
            "blocks" => [
                Dict{String,Any}(
                    "type" => "section",
                    "text" => Dict{String,Any}("type" => "mrkdwn", "text" => summary),
                ),
            ],
        ))
    elseif format === :discord
        color = ev.kind === :ban ? 0xE74C3C : (ev.kind === :circuit_break || ev.kind === :poison_guard ? 0xF39C12 : 0x3498DB)
        fields = Dict{String,Any}[
            Dict{String,Any}("name" => "Service", "value" => String(ev.service), "inline" => true),
            Dict{String,Any}("name" => "IP", "value" => isempty(ev.ip) ? "-" : ev.ip, "inline" => true),
            Dict{String,Any}("name" => "Score", "value" => string(round(ev.score; digits=3)), "inline" => true),
            Dict{String,Any}("name" => "Member", "value" => String(ev.member), "inline" => true),
        ]
        !isempty(ev.country) && push!(fields, Dict{String,Any}("name" => "Country", "value" => ev.country, "inline" => true))
        ev.asn > 0 && push!(fields, Dict{String,Any}("name" => "ASN", "value" => "AS$(ev.asn)", "inline" => true))
        !isempty(ev.intel_feeds) && push!(fields, Dict{String,Any}("name" => "Threat Intel", "value" => ev.intel_feeds, "inline" => false))
        push!(fields, Dict{String,Any}("name" => "Reason", "value" => ev.reason, "inline" => false))
        return JSON3.write(Dict{String,Any}(
            "content" => summary,
            "embeds" => [
                Dict{String,Any}(
                    "title" => "MLBan $(uppercase(String(ev.kind)))",
                    "color" => color,
                    "fields" => fields,
                ),
            ],
        ))
    else
        return JSON3.write(Dict{String,Any}(
            "event" => String(ev.kind),
            "host" => ev.host,
            "service" => String(ev.service),
            "ip" => ev.ip,
            "timestamp" => ev.timestamp,
            "score" => Float64(ev.score),
            "member" => String(ev.member),
            "reason" => ev.reason,
            "jail_name" => ev.jail_name,
            "country" => ev.country,
            "asn" => Int(ev.asn),
            "intel_feeds" => isempty(ev.intel_feeds) ? String[] : split(ev.intel_feeds, ","),
            "summary" => summary,
        ))
    end
end

mutable struct AlertManager
    cfg::AlertsConfig
    http_post::Function
    on_metric::Union{Function,Nothing}
    queue::Channel{AlertEvent}
    running::Ref{Bool}
    worker::Union{Task,Nothing}
    dedup_seen::Dict{Tuple{Symbol,Symbol,String},Float64}
    sent_times::Vector{Float64}
    suppressed_count::Int
    lock::ReentrantLock
end

function AlertManager(
    cfg::AlertsConfig;
    http_post::Function=_default_http_post,
    on_metric::Union{Function,Nothing}=nothing,
    queue_size::Int=256,
)
    return AlertManager(
        cfg,
        http_post,
        on_metric,
        Channel{AlertEvent}(queue_size),
        Ref(false),
        nothing,
        Dict{Tuple{Symbol,Symbol,String},Float64}(),
        Float64[],
        0,
        ReentrantLock(),
    )
end

@inline function _emit_metric(am::AlertManager, channel::Symbol, status::Symbol)
    am.on_metric !== nothing && am.on_metric(channel, status)
    return nothing
end

function _has_active_targets(cfg::AlertsConfig)::Bool
    cfg.enabled || return false
    tok = isempty(cfg.telegram.bot_token) ? get(ENV, "MLBAN_TELEGRAM_BOT_TOKEN", "") : cfg.telegram.bot_token
    cid = isempty(cfg.telegram.chat_id) ? get(ENV, "MLBAN_TELEGRAM_CHAT_ID", "") : cfg.telegram.chat_id
    if cfg.telegram.enabled && !isempty(tok) && !isempty(cid)
        return true
    end
    for wh in cfg.webhooks
        url = isempty(wh.url) ? get(ENV, "MLBAN_WEBHOOK_URL", "") : wh.url
        if wh.enabled && !isempty(url)
            return true
        end
    end
    return false
end

function _post_with_retry(
    am::AlertManager,
    url::AbstractString,
    body::AbstractString,
    headers::Dict{String,String},
    timeout_sec::Float64,
)::Tuple{Bool,Int,String}
    attempts = max(1, am.cfg.max_retries + 1)
    last_status = 0
    last_msg = ""
    for a in 1:attempts
        ok, status, msg = am.http_post(url, body, headers; timeout_sec=timeout_sec)
        ok && return (true, status, msg)
        last_status = status
        last_msg = msg
        if a < attempts
            sleep(min(0.5 * a, 2.0))
        end
    end
    return (false, last_status, last_msg)
end

function _deliver_event!(am::AlertManager, ev::AlertEvent)::Dict{String,Any}
    results = Dict{String,Any}()

    # 1. Telegram
    tg = am.cfg.telegram
    if tg.enabled
        tok = isempty(tg.bot_token) ? get(ENV, "MLBAN_TELEGRAM_BOT_TOKEN", "") : tg.bot_token
        cid = isempty(tg.chat_id) ? get(ENV, "MLBAN_TELEGRAM_CHAT_ID", "") : tg.chat_id
        if !isempty(tok) && !isempty(cid)
            url = "https://api.telegram.org/bot$(tok)/sendMessage"
            body = build_telegram_payload(ev, cid; thread_id=tg.thread_id)
            ok, status, msg = _post_with_retry(am, url, body, Dict{String,String}(), tg.timeout_sec)
            _emit_metric(am, :telegram, ok ? :ok : :error)
            !ok && @warn "Telegram alert delivery failed" status=status response=first(msg, 200)
            results["telegram"] = Dict{String,Any}("ok" => ok, "status" => status)
        end
    end

    # 2. Webhooks
    for wh in am.cfg.webhooks
        wh.enabled || continue
        url = isempty(wh.url) ? get(ENV, "MLBAN_WEBHOOK_URL", "") : wh.url
        isempty(url) && continue
        body = build_webhook_payload(ev, wh.format)
        ok, status, msg = _post_with_retry(am, url, body, wh.headers, wh.timeout_sec)
        _emit_metric(am, :webhook, ok ? :ok : :error)
        !ok && @warn "Webhook alert delivery failed" name=wh.name status=status response=first(msg, 200)
        results["webhook:$(wh.name)"] = Dict{String,Any}("ok" => ok, "status" => status)
    end

    return results
end

function _allow_and_record!(am::AlertManager, ev::AlertEvent, now_ts::Float64)::Symbol
    # :test and :digest always pass
    (ev.kind === :test || ev.kind === :digest) && return :send
    lock(am.lock) do
        # 1. Per-(kind, service, ip) dedup window
        if am.cfg.dedup_window_sec > 0.0
            key = (ev.kind, ev.service, ev.ip)
            prev = get(am.dedup_seen, key, 0.0)
            if (now_ts - prev) < am.cfg.dedup_window_sec
                return :dedup
            end
            # Periodic cleanup of stale dedup entries
            if length(am.dedup_seen) > 4096
                cutoff_d = now_ts - am.cfg.dedup_window_sec
                filter!(p -> p.second >= cutoff_d, am.dedup_seen)
            end
            am.dedup_seen[key] = now_ts
        end

        # 2. Sliding-window rate limit per minute
        cutoff = now_ts - 60.0
        filter!(t -> t >= cutoff, am.sent_times)
        if am.cfg.max_alerts_per_minute > 0 && length(am.sent_times) >= am.cfg.max_alerts_per_minute
            am.suppressed_count += 1
            return :rate_limited
        end
        push!(am.sent_times, now_ts)
        return :send
    end
end

"""
Non-blocking alert enqueue. Drops excess events if the bounded channel is full
so log processing and fail2ban actuation are never stalled.
"""
function enqueue_alert!(am::AlertManager, ev::AlertEvent; now_ts::Float64=time())::Bool
    _has_active_targets(am.cfg) || return false
    if ev.kind !== :test && ev.kind !== :digest && !(ev.kind in am.cfg.events)
        return false
    end

    verdict = _allow_and_record!(am, ev, now_ts)
    if verdict === :dedup
        return false
    elseif verdict === :rate_limited
        _emit_metric(am, :all, :rate_limited)
        return false
    end

    # If previous alerts were rate-limited and we are now under limit, emit a digest notice first
    sup = lock(am.lock) do
        n = am.suppressed_count
        am.suppressed_count = 0
        n
    end
    if sup > 0 && isopen(am.queue) && Base.n_avail(am.queue) < am.queue.sz_max - 1
        digest_ev = AlertEvent(:digest, ev.service, "", now_ts, 0.0f0, :allow, "Suppressed $sup alert(s) during rate-limit window", "", "", UInt32(0), "", ev.host)
        try
            put!(am.queue, digest_ev)
        catch
        end
    end

    if !isopen(am.queue) || Base.n_avail(am.queue) >= am.queue.sz_max
        _emit_metric(am, :all, :dropped)
        return false
    end
    try
        put!(am.queue, ev)
        return true
    catch
        _emit_metric(am, :all, :dropped)
        return false
    end
end

function start_alerts!(am::AlertManager)
    am.running[] && return am
    if !isopen(am.queue)
        am.queue = Channel{AlertEvent}(256)
    end
    am.running[] = true
    am.worker = @async begin
        for ev in am.queue
            try
                _deliver_event!(am, ev)
            catch e
                @warn "Alert worker error" exception=e
            end
        end
    end
    return am
end

function stop_alerts!(am::AlertManager)
    am.running[] = false
    try
        isopen(am.queue) && close(am.queue)
    catch
    end
    if am.worker !== nothing
        try
            wait(am.worker)
        catch
        end
        am.worker = nothing
    end
    return am
end

"""
Send a synchronous test alert to all configured channels and return per-channel status.
"""
function send_test_alert!(am::AlertManager)::Dict{String,Any}
    if !_has_active_targets(am.cfg)
        return Dict{String,Any}("ok" => false, "error" => "no enabled alert channels configured (telegram/webhooks)")
    end
    ev = AlertEvent(:test, :http, "203.0.113.1", time(), 0.95f0, :hybrid, "manual test alert via mlban alert-test", "mlban-http", "", UInt32(0), "", gethostname())
    res = _deliver_event!(am, ev)
    all_ok = !isempty(res) && all(v -> get(v, "ok", false) == true, values(res))
    return Dict{String,Any}("ok" => all_ok, "channels" => res)
end

end # module Alerts
