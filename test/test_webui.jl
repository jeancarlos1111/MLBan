using Test
using Downloads
using JSON3
using MLBan
using MLBan.Config
using MLBan.Storage
using MLBan.Daemon
using MLBan.WebUI

function _webui_http(method::String, url::String; headers::Vector{Pair{String,String}}=Pair{String,String}[], body::String="")
    out = IOBuffer()
    inp = isempty(body) ? nothing : IOBuffer(body)
    resp = Downloads.request(
        url;
        method=method,
        headers=headers,
        input=inp,
        output=out,
        timeout=5.0,
        throw=false,
    )
    st = resp isa Downloads.Response ? resp.status : 0
    return st, String(take!(out))
end

@testset "Embedded Web UI (Observability + Read-Only / Bearer Admin)" begin
    @testset "Read-Only Mode (Default) Blocks Actions with 403" begin
        sc = default_service_config(:ssh; enabled=true)
        sc_ro = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, sc.windows, sc.ml, sc.actuator)
        ui_cfg = WebUIConfig(true, "127.0.0.1", 0, "", false, "")
        cfg = MLBanConfig(
            Dict(:ssh => sc_ro),
            DaemonConfig("/tmp/mlban_ui_ro.sock", ":memory:", "/tmp/mlban_ui_ro_models", 30.0),
            default_metrics_config(; enabled=false),
            default_geoip_config(),
            default_intel_policy(),
            default_alerts_config(),
            default_cluster_config(),
            ui_cfg,
        )
        d = MLBanDaemon(cfg)
        start_webui_server!(d.webui)
        @test d.webui.bound_port > 0
        base = "http://127.0.0.1:$(d.webui.bound_port)"

        try
            # Seed a decision so tables & explain have real data
            handle_control_command!(d, Dict{String,Any}("cmd" => "ban", "service" => "ssh", "ip" => "203.0.113.90"))

            st_html, html = _webui_http("GET", "$(base)/")
            @test st_html == 200 && occursin("MLBan v0.3.0", html)

            st_ov, ov_s = _webui_http("GET", "$(base)/api/v1/overview")
            @test st_ov == 200
            ov = JSON3.read(ov_s, Dict{String,Any})
            @test ov["ok"] == true && ov["webui_allow_actions"] == false
            @test haskey(ov["services"], "ssh")

            st_dec, dec_s = _webui_http("GET", "$(base)/api/v1/decisions?service=ssh&limit=10")
            @test st_dec == 200
            decs = JSON3.read(dec_s, Dict{String,Any})
            @test decs["ok"] == true && length(decs["decisions"]) >= 1

            st_ts, ts_s = _webui_http("GET", "$(base)/api/v1/timeseries?window=3600")
            @test st_ts == 200 && JSON3.read(ts_s, Dict{String,Any})["ok"] == true

            st_ex, ex_s = _webui_http("GET", "$(base)/api/v1/explain?ip=203.0.113.90&service=ssh")
            @test st_ex == 200
            ex = JSON3.read(ex_s, Dict{String,Any})
            @test ex["ok"] == true && ex["ip"] == "203.0.113.90"

            # Actions MUST be rejected with 403 in read-only mode
            st_act, act_s = _webui_http("POST", "$(base)/api/v1/actions/ban";
                headers=["Content-Type" => "application/json"],
                body="""{"ip":"203.0.113.91","service":"ssh"}""")
            @test st_act == 403 && occursin("actions_disabled_read_only", act_s)
        finally
            stop_webui_server!(d.webui)
            Storage.close_store!(d.storage)
        end
    end

    @testset "Admin Actions Protected by Bearer Token" begin
        sc = default_service_config(:ssh; enabled=true)
        sc_rw = ServiceConfig(:ssh, true, String[], String[], String[], :syslog_ssh, 100, true, sc.windows, sc.ml, sc.actuator)
        ui_cfg = WebUIConfig(true, "127.0.0.1", 0, "", true, "top-secret-admin-tok")
        cfg = MLBanConfig(
            Dict(:ssh => sc_rw),
            DaemonConfig("/tmp/mlban_ui_rw.sock", ":memory:", "/tmp/mlban_ui_rw_models", 30.0),
            default_metrics_config(; enabled=false),
            default_geoip_config(),
            default_intel_policy(),
            default_alerts_config(),
            default_cluster_config(),
            ui_cfg,
        )
        d = MLBanDaemon(cfg)
        start_webui_server!(d.webui)
        base = "http://127.0.0.1:$(d.webui.bound_port)"

        try
            # Missing token -> 401
            st_no, _ = _webui_http("POST", "$(base)/api/v1/actions/ban";
                headers=["Content-Type" => "application/json"],
                body="""{"ip":"203.0.113.95","service":"ssh"}""")
            @test st_no == 401

            # Wrong token -> 401
            st_bad, _ = _webui_http("POST", "$(base)/api/v1/actions/ban";
                headers=["Content-Type" => "application/json", "Authorization" => "Bearer wrong"],
                body="""{"ip":"203.0.113.95","service":"ssh"}""")
            @test st_bad == 401

            # Valid Bearer token -> 200 and executes ban
            st_ok, ok_s = _webui_http("POST", "$(base)/api/v1/actions/ban";
                headers=["Content-Type" => "application/json", "Authorization" => "Bearer top-secret-admin-tok"],
                body="""{"ip":"203.0.113.95","service":"ssh"}""")
            @test st_ok == 200
            @test JSON3.read(ok_s, Dict{String,Any})["ok"] == true
            @test Actuator.is_currently_banned(d.pipelines[:ssh].actuator, "203.0.113.95")

            # Valid Bearer token unban -> 200 and unbans
            st_ub, ub_s = _webui_http("POST", "$(base)/api/v1/actions/unban";
                headers=["Content-Type" => "application/json", "Authorization" => "Bearer top-secret-admin-tok"],
                body="""{"ip":"203.0.113.95","service":"ssh"}""")
            @test st_ub == 200 && JSON3.read(ub_s, Dict{String,Any})["ok"] == true
            @test !Actuator.is_currently_banned(d.pipelines[:ssh].actuator, "203.0.113.95")
        finally
            stop_webui_server!(d.webui)
            Storage.close_store!(d.storage)
        end
    end
end
