using Test
using JSON3
using MLBan.Types
using MLBan.Alerts

@testset "Async Alerts (Telegram + Webhooks, Dedup & Rate-Limit)" begin
    fv = ntuple(_ -> 0.0f0, NUM_FEATURES)
    dec = Decision(:ssh, "203.0.113.88", 1_700_000_000.0, 0.96f0, NaN32, 0.96f0, 0.90f0, :ban, "member=hybrid: auth_fail_ratio=0.95", fv, ZERO_ROBUST, :hybrid, "KP", UInt32(64512), "spamhaus")
    ev = AlertEvent(dec, "mlban-ssh"; host="prod-01")

    # 1. Payload builders (Telegram HTML, Generic JSON, Slack, Discord)
    tg_json = JSON3.read(build_telegram_payload(ev, "-100123456"; thread_id=42))
    @test tg_json[:chat_id] == "-100123456"
    @test tg_json[:message_thread_id] == 42
    @test tg_json[:parse_mode] == "HTML"
    @test occursin("203.0.113.88", tg_json[:text])
    @test occursin("KP / AS64512", tg_json[:text])
    @test occursin("spamhaus", tg_json[:text])

    wh_json = JSON3.read(build_webhook_payload(ev, :json))
    @test wh_json[:event] == "ban"
    @test wh_json[:ip] == "203.0.113.88"
    @test wh_json[:country] == "KP"
    @test wh_json[:asn] == 64512
    @test collect(wh_json[:intel_feeds]) == ["spamhaus"]

    wh_slack = JSON3.read(build_webhook_payload(ev, :slack))
    @test haskey(wh_slack, :text) && haskey(wh_slack, :blocks)

    wh_discord = JSON3.read(build_webhook_payload(ev, :discord))
    @test haskey(wh_discord, :content) && length(wh_discord[:embeds]) == 1

    # 2. Async delivery, event filtering, deduplication, and rate-limiting
    sent = Tuple{String,String}[]
    sent_lock = ReentrantLock()
    mock_post = (url, body, headers; timeout_sec=5.0) -> begin
        lock(sent_lock) do
            push!(sent, (String(url), String(body)))
        end
        return (true, 200, "ok")
    end

    acfg = AlertsConfig(
        true,
        Set([:ban, :circuit_break, :poison_guard]),
        60.0,  # dedup_window_sec
        2,     # max_alerts_per_minute
        0,
        TelegramConfig(true, "TEST_TOKEN", "12345", 0, 2.0),
        [WebhookConfig("ops", true, "https://hooks.example.test/mlban", :json, Dict("X-Test" => "1"), 2.0)],
    )
    am = AlertManager(acfg; http_post=mock_post)
    start_alerts!(am)
    try
        t0 = 1_700_000_000.0
        # dry_ban is NOT in events -> ignored
        ev_dry = AlertEvent(:dry_ban, :ssh, "203.0.113.1", t0, 0.95f0, :hybrid, "dry", "mlban-ssh", "", UInt32(0), "", "h1")
        @test !enqueue_alert!(am, ev_dry; now_ts=t0)

        # First ban accepted
        @test enqueue_alert!(am, ev; now_ts=t0)
        # Same (ban, ssh, 203.0.113.88) within 60s -> deduplicated
        @test !enqueue_alert!(am, ev; now_ts=t0 + 10.0)

        # Second distinct IP accepted (hits max_alerts_per_minute = 2)
        ev2 = AlertEvent(:ban, :ssh, "203.0.113.89", t0 + 11.0, 0.95f0, :hybrid, "spray", "mlban-ssh", "", UInt32(0), "", "h1")
        @test enqueue_alert!(am, ev2; now_ts=t0 + 11.0)

        # Third distinct IP within same 60s -> rate-limited
        ev3 = AlertEvent(:ban, :ssh, "203.0.113.90", t0 + 12.0, 0.95f0, :hybrid, "spray", "mlban-ssh", "", UInt32(0), "", "h1")
        @test !enqueue_alert!(am, ev3; now_ts=t0 + 12.0)

        # Next minute -> emits digest + new alert
        ev4 = AlertEvent(:poison_guard, :http, "", t0 + 70.0, 0.0f0, :allow, "drift_exceeded", "mlban-http", "", UInt32(0), "", "h1")
        @test enqueue_alert!(am, ev4; now_ts=t0 + 70.0)

        # Synchronous test alert
        tres = send_test_alert!(am)
        @test tres["ok"] == true
        @test tres["channels"]["telegram"]["ok"] == true
        @test tres["channels"]["webhook:ops"]["ok"] == true

        # Drain worker
        stop_alerts!(am)

        # Expected deliveries: ev (2 ch) + ev2 (2 ch) + digest (2 ch) + ev4 (2 ch) + test (2 ch) = 10 HTTP posts
        @test length(sent) == 10
        @test count(x -> occursin("api.telegram.org/botTEST_TOKEN", x[1]), sent) == 5
        @test count(x -> x[1] == "https://hooks.example.test/mlban", sent) == 5
    finally
        stop_alerts!(am)
    end
end
