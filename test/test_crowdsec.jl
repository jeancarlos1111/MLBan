using Test
using Dates
using JSON3
using Sockets
using MLBan.Types
using MLBan.CrowdSec
using MLBan.Config
using MLBan.Actuator
using MLBan.Daemon
using MLBan.CLI

mutable struct MockCrowdSecLAPI
    expected_machine::String
    expected_password::String
    current_token::String
    token_seq::Int
    login_calls::Int
    post_alert_calls::Int
    delete_calls::Int
    get_alert_calls::Int
    fail_next_get::Bool
    fail_next_post::Bool
    # active alerts stored as Vector of Dict{String,Any}
    alerts::Vector{Dict{String,Any}}
    deleted_queries::Vector{String}
    lock::ReentrantLock
end

function MockCrowdSecLAPI(machine::String="mlban-machine", password::String="s3cr3t-pass")
    return MockCrowdSecLAPI(
        machine, password, "jwt-tok-1", 1, 0, 0, 0, 0, false, false,
        Dict{String,Any}[], String[], ReentrantLock(),
    )
end

function _validate_swagger_alert!(alert::AbstractDict)
    # Verify all mandatory CrowdSec go-swagger fields in pkg/models/alert.go & decision.go
    for req_key in ("scenario", "scenario_hash", "scenario_version", "message",
                    "events_count", "events", "start_at", "stop_at",
                    "capacity", "leakspeed", "simulated", "source", "decisions")
        haskey(alert, req_key) || error("Missing required Alert field: $req_key")
    end
    length(string(alert["scenario_hash"])) == 64 || error("Invalid scenario_hash length")
    src = alert["source"]
    (src isa AbstractDict && haskey(src, "scope") && haskey(src, "value")) || error("Invalid Alert.source")
    decs = alert["decisions"]
    (decs isa AbstractVector && !isempty(decs)) || error("Alert.decisions must be non-empty")
    for d in decs
        for dk in ("duration", "origin", "scenario", "scope", "type", "value")
            haskey(d, dk) || error("Missing required Decision field: $dk")
        end
    end
end

function _percent_decode(s::AbstractString)::String
    return replace(String(s), r"%([0-9A-Fa-f]{2})" => m -> String([parse(UInt8, SubString(m, 2, 3); base=16)]))
end

function _parse_query_dict(qstr::AbstractString)::Dict{String,String}
    out = Dict{String,String}()
    isempty(qstr) && return out
    for part in split(qstr, '&')
        isempty(part) && continue
        kv = split(part, '='; limit=2)
        k = _percent_decode(kv[1])
        v = length(kv) == 2 ? _percent_decode(kv[2]) : ""
        out[k] = v
    end
    return out
end

function handle_mock_lapi!(
    lapi::MockCrowdSecLAPI,
    method::AbstractString,
    url::AbstractString,
    body::AbstractString,
    headers::Vector{Pair{String,String}},
)::Tuple{Int,String}
    m = uppercase(String(method))
    # Extract path + query from full URL or relative path
    path_q = replace(String(url), r"^https?://[^/]+" => "")
    parts = split(path_q, '?'; limit=2)
    path = parts[1]
    query = length(parts) == 2 ? parts[2] : ""
    qparams = _parse_query_dict(query)

    return lock(lapi.lock) do
        if m == "POST" && path == "/v1/watchers/login"
            lapi.login_calls += 1
            req = JSON3.read(body, Dict{String,Any})
            if get(req, "machine_id", "") != lapi.expected_machine ||
               get(req, "password", "") != lapi.expected_password
                return (401, """{"message":"Incorrect login or password"}""")
            end
            lapi.token_seq += 1
            lapi.current_token = "jwt-tok-$(lapi.token_seq)"
            exp_str = Dates.format(now(UTC) + Hour(1), "yyyy-mm-ddTHH:MM:SS") * "Z"
            return (200, JSON3.write(Dict("code" => 200, "token" => lapi.current_token, "expire" => exp_str)))
        end

        # Protected Watcher JWT endpoints
        auth_hdr = ""
        for (hk, hv) in headers
            if lowercase(hk) == "authorization"
                auth_hdr = hv
                break
            end
        end
        if auth_hdr != "Bearer $(lapi.current_token)"
            return (401, """{"message":"JWT token invalid or expired"}""")
        end

        if m == "POST" && path == "/v1/alerts"
            lapi.post_alert_calls += 1
            if lapi.fail_next_post
                lapi.fail_next_post = false
                return (500, """{"message":"database locked"}""")
            end
            arr = JSON3.read(body, Vector{Any})
            ids = String[]
            for raw_a in arr
                a = Dict{String,Any}(String(k) => v for (k, v) in raw_a)
                try
                    _validate_swagger_alert!(a)
                catch e
                    return (400, JSON3.write(Dict("message" => sprint(showerror, e))))
                end
                push!(lapi.alerts, a)
                push!(ids, string(length(lapi.alerts)))
            end
            return (201, JSON3.write(ids))
        elseif m == "DELETE" && path == "/v1/decisions"
            lapi.delete_calls += 1
            push!(lapi.deleted_queries, query)
            target_val = get(qparams, "ip", get(qparams, "range", get(qparams, "value", "")))
            nb_deleted = 0
            filter!(lapi.alerts) do a
                decs = a["decisions"]
                matched = any(d -> string(d["value"]) == target_val, decs)
                matched && (nb_deleted += 1)
                !matched
            end
            return (200, JSON3.write(Dict("nbDeleted" => string(nb_deleted))))
        elseif m == "GET" && path == "/v1/alerts"
            lapi.get_alert_calls += 1
            if lapi.fail_next_get
                lapi.fail_next_get = false
                return (503, """{"message":"LAPI restarting"}""")
            end
            scen_f = get(qparams, "scenario", "")
            orig_f = get(qparams, "origin", "")
            filtered = filter(lapi.alerts) do a
                ok_s = isempty(scen_f) || string(a["scenario"]) == scen_f
                decs = a["decisions"]
                ok_o = isempty(orig_f) || any(d -> string(d["origin"]) == orig_f, decs)
                ok_s && ok_o
            end
            return (200, JSON3.write(filtered))
        else
            return (404, """{"message":"not found"}""")
        end
    end
end

@testset "Native CrowdSec LAPI Actuator (Cloudflare ban/captcha, Dual Mode & FP Sync)" begin
    tmpdir = mktempdir()
    try
        # 1. YAML credentials parser & precedence (TOML > ENV > YAML > default)
        creds_yaml = joinpath(tmpdir, "local_api_credentials.yaml")
        write(creds_yaml, """
        # Generated by cscli machines add
        url: http://127.0.0.1:8080/   # trailing slash + inline comment
        login: 'debian-edge-01'
        password: "pw#with#hashes_and_quotes"
        """)
        parsed_yaml = parse_crowdsec_credentials_yaml(creds_yaml)
        @test parsed_yaml["url"] == "http://127.0.0.1:8080/"
        @test parsed_yaml["login"] == "debian-edge-01"
        @test parsed_yaml["password"] == "pw#with#hashes_and_quotes"

        cfg_auto = default_crowdsec_config(; credentials_path=creds_yaml)
        resolved_yaml = resolve_crowdsec_credentials(cfg_auto)
        @test resolved_yaml.url == "http://127.0.0.1:8080"
        @test resolved_yaml.machine_id == "debian-edge-01"
        @test resolved_yaml.password == "pw#with#hashes_and_quotes"
        @test startswith(resolved_yaml.source, "yaml:")

        withenv("MLBAN_CROWDSEC_LAPI_URL" => "http://10.9.0.1:8080/",
                "MLBAN_CROWDSEC_MACHINE_ID" => "env-machine",
                "MLBAN_CROWDSEC_PASSWORD" => "env-pass") do
            r_env = resolve_crowdsec_credentials(cfg_auto)
            @test r_env.url == "http://10.9.0.1:8080"
            @test r_env.machine_id == "env-machine"
            @test r_env.password == "env-pass"
            @test r_env.source == "env"

            cfg_explicit = default_crowdsec_config(; lapi_url="http://10.9.0.2:8080", machine_id="toml-m", password="toml-p", credentials_path=creds_yaml)
            r_toml = resolve_crowdsec_credentials(cfg_explicit)
            @test r_toml.url == "http://10.9.0.2:8080"
            @test r_toml.machine_id == "toml-m"
            @test r_toml.source == "config"
        end

        # 2. TOML multi-layer config inheritance ([crowdsec] + [services.http.crowdsec])
        toml_path = joinpath(tmpdir, "cs_mlban.toml")
        dummy_log = joinpath(tmpdir, "access.log")
        touch(dummy_log)
        write(toml_path, """
        [defaults.actuator]
        mode = "both"
        bantime_sec = 1800.0

        [crowdsec]
        credentials_path = "$(escape_string(creds_yaml))"
        decision_type = "ban"
        bantime_sec = 7200.0
        origin = "mlban-edge"
        scenario_prefix = "mlban-prod"

        [services.http]
        enabled = true
        paths = ["$(escape_string(dummy_log))"]

        [services.http.crowdsec]
        decision_type = "captcha"
        captcha_escalate_score = 0.97

        [services.ssh]
        enabled = true
        paths = ["$(escape_string(dummy_log))"]
        format = "syslog_ssh"
        """)
        loaded_cfg = load_config(toml_path)
        http_act_cfg = loaded_cfg.services[:http].actuator
        ssh_act_cfg  = loaded_cfg.services[:ssh].actuator
        @test http_act_cfg.mode === :both
        @test http_act_cfg.fail2ban_bantime_sec == 1800.0
        @test http_act_cfg.crowdsec.decision_type == "captcha"
        @test http_act_cfg.crowdsec.captcha_escalate_score == 0.97f0
        @test http_act_cfg.crowdsec.bantime_sec == 7200.0
        @test http_act_cfg.crowdsec.origin == "mlban-edge"
        @test http_act_cfg.crowdsec.scenario_prefix == "mlban-prod"
        @test ssh_act_cfg.crowdsec.decision_type == "ban"
        @test ssh_act_cfg.crowdsec.captcha_escalate_score == 0.0f0

        # Invalid decision_type & escalate score validation
        bad_cs_toml = joinpath(tmpdir, "bad_cs.toml")
        write(bad_cs_toml, """
        [crowdsec]
        decision_type = "drop"
        [services.http]
        paths = ["$(escape_string(dummy_log))"]
        """)
        @test_throws ArgumentError load_config(bad_cs_toml)

        # 3. CrowdSecClient JWT caching, auto-reauth on 401, Cloudflare captcha->ban escalation, IPv6 & CIDR Range
        lapi = MockCrowdSecLAPI("debian-edge-01", "pw#with#hashes_and_quotes")
        mock_http = (method, url, body, headers; timeout_sec=5.0) -> handle_mock_lapi!(lapi, method, url, body, headers)

        cs_http_cfg = http_act_cfg.crowdsec
        client = CrowdSecClient(cs_http_cfg; http_request=mock_http)
        fv = ntuple(_ -> 0.0f0, NUM_FEATURES)
        t0 = 1_765_000_000.0

        # Moderate L7 anomaly (0.94 < 0.97) -> Cloudflare Turnstile "captcha"
        dec_l7_mod = Decision(:http, "203.0.113.45", t0, 0.94f0, NaN32, 0.94f0, 0.92f0, :ban, "slow_post_anomaly", fv, ZERO_ROBUST, :hybrid, "BR", UInt32(28573), "abuse_ch")
        ok1, rtype1, _ = push_ban_alert!(client, dec_l7_mod, "203.0.113.45"; duration_sec=7200.0, now_ts=t0)
        @test ok1 && rtype1 == "captcha"
        @test lapi.login_calls == 1
        @test lapi.post_alert_calls == 1
        @test lapi.alerts[1]["source"]["scope"] == "Ip"
        @test lapi.alerts[1]["source"]["cn"] == "BR"
        @test lapi.alerts[1]["source"]["as_number"] == "28573"
        @test lapi.alerts[1]["decisions"][1]["type"] == "captcha"
        @test lapi.alerts[1]["decisions"][1]["duration"] == "7200s"
        @test lapi.alerts[1]["decisions"][1]["origin"] == "mlban-edge"
        @test lapi.alerts[1]["decisions"][1]["scenario"] == "mlban-prod/http"

        # Extreme L7 flood (0.99 >= 0.97) -> auto-escalates to hard "ban" & reuses cached JWT (login_calls still 1)
        dec_l7_ext = Decision(:http, "2001:db8:bad::9", t0 + 1, 0.99f0, NaN32, 0.99f0, 0.92f0, :ban, "l7_flood", fv)
        ok2, rtype2, _ = push_ban_alert!(client, dec_l7_ext, "2001:db8:bad::9"; duration_sec=7200.0, now_ts=t0 + 1)
        @test ok2 && rtype2 == "ban"
        @test lapi.login_calls == 1
        @test lapi.alerts[2]["decisions"][1]["type"] == "ban"
        @test lapi.alerts[2]["decisions"][1]["value"] == "2001:db8:bad::9"

        # Subnet /24 botnet escalation -> scope == "Range"
        dec_sub = Decision(:http, "198.51.100.12", t0 + 2, 0.98f0, NaN32, 0.98f0, 0.92f0, :ban, "subnet_botnet", fv, ZERO_ROBUST, :subnet)
        ok3, _, _ = push_ban_alert!(client, dec_sub, "198.51.100.0/24"; duration_sec=3600.0, now_ts=t0 + 2)
        @test ok3
        @test lapi.alerts[3]["source"]["scope"] == "Range"
        @test lapi.alerts[3]["source"]["range"] == "198.51.100.0/24"
        @test lapi.alerts[3]["decisions"][1]["scope"] == "Range"

        # Simulate LAPI restart / invalidated JWT -> transparent 401 re-authentication retry
        lapi.current_token = "invalidated-on-server"
        ok4, act_targets, _ = fetch_active_targets(client; service=:http, now_ts=t0 + 3)
        @test ok4
        @test lapi.login_calls == 2
        @test act_targets == Set(["203.0.113.45", "2001:db8:bad::9", "198.51.100.0/24"])

        # Delete CIDR range decision
        ok_del_r, _ = delete_decision!(client, "198.51.100.0/24"; now_ts=t0 + 4)
        @test ok_del_r
        @test occursin("range=198.51.100.0%2F24", lapi.deleted_queries[end])

        # 4. Full Daemon E2E: mode = "both", partial backend degradation, external CrowdSec unban -> FP feedback,
        #    natural bantime expiration ignored, LAPI outage fail-safe, Prometheus metrics & CLI `crowdsec-status`
        lapi_d = MockCrowdSecLAPI("debian-edge-01", "pw#with#hashes_and_quotes")
        mock_http_d = (method, url, body, headers; timeout_sec=5.0) -> handle_mock_lapi!(lapi_d, method, url, body, headers)
        f2b_cmds = Vector{Vector{String}}()
        f2b_should_fail = Ref(false)
        mock_f2b = function (args::Vector{String})
            push!(f2b_cmds, args)
            f2b_should_fail[] && return (false, "fail2ban socket unreachable")
            return (true, "1")
        end

        sc_both = ServiceConfig(
            :http, true, [dummy_log], String[], String[], :combined, 50, true,
            WindowsConfig(10.0, 60.0, 300.0, 600.0, 0.1, 256),
            MLConfig(0.90f0, 5, 20, 32, 64, 0.01f0, 10, 60, 2.5f0, 3.0f0, 0.05f0),
            ActuatorConfig(
                :both,
                "mlban-http",
                30,
                0.98f0,
                300.0,
                3600.0,
                [CIDRRange("127.0.0.1/8")],
                60.0,
                CrowdSecConfig("", "", "", creds_yaml, "captcha", 0.97f0, 60.0, "mlban", "mlban", 5.0, true),
            ),
        )
        d_sock = joinpath(tmpdir, "cs_daemon.sock")
        d_cfg = MLBanConfig(
            Dict(:http => sc_both),
            DaemonConfig(d_sock, ":memory:", joinpath(tmpdir, "models"), 30.0),
        )
        daemon = MLBanDaemon(d_cfg; cmd_runner=mock_f2b, crowdsec_http_request=mock_http_d)
        start_daemon!(daemon)
        try
            # 4a. CLI `mlban crowdsec-status` over Unix socket
            _, p_cs_cli = parse_cli_args(["crowdsec-status", "--service", "http"])
            @test p_cs_cli["cmd"] == "crowdsec-status" && p_cs_cli["service"] == "http"
            out_cs = IOBuffer()
            rc_cs = run_cli(["--socket", d_sock, "crowdsec-status"]; io=out_cs, err_io=devnull)
            @test rc_cs == 0
            cs_st_resp = JSON3.read(String(take!(out_cs)), Dict{String,Any})
            @test cs_st_resp["ok"] == true
            @test cs_st_resp["services"]["http"]["actuator_mode"] == "both"
            @test cs_st_resp["services"]["http"]["lapi"]["ok"] == true

            t_ban = 1_765_100_000.0
            # 4b. Dual ban (score=1.0 via manual ban -> escalates captcha -> ban in both fail2ban and CrowdSec)
            r_b1 = handle_control_command!(daemon, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.10", "now_ts" => t_ban))
            @test r_b1["ok"] == true && r_b1["action"] == "ban"
            @test any(c -> c == ["fail2ban-client", "set", "mlban-http", "banip", "203.0.113.10"], f2b_cmds)
            @test length(lapi_d.alerts) == 1

            # Verify `mlban explain` surfaces CrowdSec state
            exp_io = IOBuffer()
            @test run_cli(["--socket", d_sock, "explain", "203.0.113.10"]; io=exp_io, err_io=devnull) == 0
            exp_txt = String(take!(exp_io))
            @test occursin("mode=both", exp_txt) && occursin("cs_tracked=true", exp_txt)

            # 4c. Admin `mlban unban` removes from BOTH fail2ban and CrowdSec LAPI, records 1 FP, and does NOT double-count on sync
            r_ub1 = handle_control_command!(daemon, Dict{String,Any}("cmd" => "unban", "service" => "http", "ip" => "203.0.113.10", "now_ts" => t_ban + 3.0))
            @test r_ub1["ok"] == true && r_ub1["feedback_recorded"] == 1
            @test isempty(lapi_d.alerts)
            @test isempty(sync_crowdsec_unbans!(daemon; now_ts=t_ban + 4.0))
            @test handle_control_command!(daemon, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 1

            # 4d. External unban in CrowdSec (`cscli decisions delete -i 203.0.113.20`) -> detected as FP + grants immunity
            @test handle_control_command!(daemon, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.20", "now_ts" => t_ban + 5.0))["ok"]
            @test length(lapi_d.alerts) == 1

            # First simulate transient LAPI HTTP 503 during sync -> fail-safe MUST NOT record spurious FP!
            lapi_d.fail_next_get = true
            @test isempty(sync_crowdsec_unbans!(daemon; now_ts=t_ban + 10.0))
            @test handle_control_command!(daemon, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 1

            # Now simulate operator running `cscli decisions delete -i 203.0.113.20` on LAPI
            empty!(lapi_d.alerts)
            sync_res = sync_crowdsec_unbans!(daemon; now_ts=t_ban + 12.0)
            @test get(sync_res, :http, 0) >= 1
            @test handle_control_command!(daemon, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 2
            # Immunity must block immediate re-ban
            pipe_h = daemon.pipelines[:http]
            d_reban = execute_ban!(pipe_h.actuator, Decision(:http, "203.0.113.20", t_ban + 15.0, 0.99f0, NaN32, 0.99f0, 0.90f0, :ban, "retry", fv))
            @test d_reban.action === :immune

            # 4e. Natural bantime expiration (60s) -> ignored, 0 FPs recorded!
            @test handle_control_command!(daemon, Dict{String,Any}("cmd" => "ban", "service" => "http", "ip" => "203.0.113.30", "now_ts" => t_ban + 20.0))["ok"]
            empty!(lapi_d.alerts) # expired on LAPI after 60s
            @test isempty(sync_crowdsec_unbans!(daemon; now_ts=t_ban + 85.0))
            @test handle_control_command!(daemon, Dict{String,Any}("cmd" => "status"))["feedback_fp"] == 2

            # 4f. Partial degradation in `both` mode: fail2ban fails, CrowdSec succeeds -> still `:ban` (CDN protected!)
            f2b_should_fail[] = true
            d_partial = execute_ban!(
                pipe_h.actuator,
                Decision(:http, "203.0.113.40", t_ban + 90.0, 0.93f0, NaN32, 0.93f0, 0.90f0, :ban, "slowloris", fv);
                on_backend_event = ev -> MLBan.Metrics.record_backend_metric!(pipe_h.metrics, ev),
            )
            @test d_partial.action === :ban
            @test occursin("fail2ban_error:", d_partial.reason)

            # Both fail -> degrades to `:dry_ban`
            lapi_d.fail_next_post = true
            d_both_fail = execute_ban!(
                pipe_h.actuator,
                Decision(:http, "203.0.113.41", t_ban + 91.0, 0.93f0, NaN32, 0.93f0, 0.90f0, :ban, "slowloris", fv);
                on_backend_event = ev -> MLBan.Metrics.record_backend_metric!(pipe_h.metrics, ev),
            )
            @test d_both_fail.action === :dry_ban
            @test occursin("fail2ban_error:", d_both_fail.reason) && occursin("crowdsec_error:", d_both_fail.reason)

            # 4g. Prometheus metrics exposition check
            prom_body = handle_control_command!(daemon, Dict{String,Any}("cmd" => "metrics"))["body"]
            @test occursin("mlban_crowdsec_decisions_total{service=\"http\",type=\"ban\"} 3", prom_body)
            @test occursin("mlban_crowdsec_decisions_total{service=\"http\",type=\"captcha\"} 1", prom_body)
            @test occursin("mlban_crowdsec_errors_total{service=\"http\"} 1", prom_body)
            @test occursin("mlban_unbans_total{service=\"http\",source=\"crowdsec_sync\"} 1", prom_body)
        finally
            stop_daemon!(daemon)
        end

        # 5. Live loopback TCP HTTP integration test via real `Downloads.request`
        srv = try
            listen(ip"127.0.0.1", 0)
        catch
            nothing
        end
        if srv !== nothing
            _, tcp_port = getsockname(srv)
            tcp_lapi = MockCrowdSecLAPI("tcp-watcher", "tcp-secret")
            srv_running = Ref(true)
            srv_task = @async begin
                while srv_running[]
                    sock = try
                        accept(srv)
                    catch
                        break
                    end
                    try
                        req_line = readline(sock)
                        isempty(strip(req_line)) && continue
                        parts = split(strip(req_line))
                        method = parts[1]
                        target_path = parts[2]
                        hdrs = Pair{String,String}[]
                        content_len = 0
                        for _ in 1:64
                            eof(sock) && break
                            hline = readline(sock)
                            isempty(strip(hline)) && break
                            sep = findfirst(':', hline)
                            if sep !== nothing
                                hk = strip(SubString(hline, 1, prevind(hline, sep)))
                                hv = strip(SubString(hline, nextind(hline, sep)))
                                push!(hdrs, String(hk) => String(hv))
                                lowercase(hk) == "content-length" && (content_len = something(tryparse(Int, hv), 0))
                            end
                        end
                        req_body = content_len > 0 ? String(read(sock, content_len)) : ""
                        st_code, resp_json = handle_mock_lapi!(tcp_lapi, method, target_path, req_body, hdrs)
                        status_text = st_code == 200 ? "200 OK" : (st_code == 201 ? "201 Created" : "$(st_code) Error")
                        raw_resp = "HTTP/1.1 $(status_text)\r\nContent-Type: application/json\r\nContent-Length: $(ncodeunits(resp_json))\r\nConnection: close\r\n\r\n$(resp_json)"
                        write(sock, raw_resp)
                        flush(sock)
                    catch
                    finally
                        try; close(sock); catch; end
                    end
                end
            end
            try
                tcp_cs_cfg = default_crowdsec_config(;
                    lapi_url="http://127.0.0.1:$(Int(tcp_port))",
                    machine_id="tcp-watcher",
                    password="tcp-secret",
                    decision_type="ban",
                )
                real_client = CrowdSecClient(tcp_cs_cfg) # uses real Downloads.request!
                st_live = check_lapi_status!(real_client)
                @test st_live["ok"] == true
                ok_push, rtype_live, _ = push_ban_alert!(real_client, dec_l7_mod, "203.0.113.99"; duration_sec=300.0)
                @test ok_push && rtype_live == "ban"
                ok_fetch, live_set, _ = fetch_active_targets(real_client; service=:http)
                @test ok_fetch && ("203.0.113.99" in live_set)
                ok_del, _ = delete_decision!(real_client, "203.0.113.99")
                @test ok_del
                _, live_set_after, _ = fetch_active_targets(real_client; service=:http)
                @test isempty(live_set_after)
            finally
                srv_running[] = false
                try; close(srv); catch; end
                try; wait(srv_task); catch; end
            end
        end
    finally
        rm(tmpdir; recursive=true, force=true)
    end
end
