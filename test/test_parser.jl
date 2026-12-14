using Test
using Dates
using MLBan.Parser

@testset "HTTP Log Parsers, Timestamps, IPv6 & Adversarial Safety" begin
    # 1. Exact epoch timestamp parsing across timezones (+0000, -0400, +0530)
    expected_utc = datetime2unix(DateTime(2026, 12, 12, 21, 45, 59))
    line_utc = """203.0.113.42 - - [12/Dec/2026:21:45:59 +0000] "GET /api/search?q=julia&page=2 HTTP/1.1" 200 4096 "https://example.com" "Mozilla/5.0" 0.125"""
    e1 = parse_log_line(line_utc)
    @test e1 !== nothing
    @test e1.ip == "203.0.113.42"
    @test e1.timestamp == expected_utc
    @test e1.method === :GET
    @test e1.path == "/api/search"
    @test e1.query_length == 14
    @test e1.status == 200
    @test e1.bytes_sent == 4096
    @test isapprox(e1.request_time_ms, 125.0f0; atol=0.5f0)
    @test e1.has_user_agent

    # Same instant expressed in -0400 (17:45:59 -0400 == 21:45:59 UTC)
    line_m04 = """203.0.113.42 - - [12/Dec/2026:17:45:59 -0400] "GET / HTTP/1.1" 200 100 "-" "curl/8" """
    e_m04 = parse_log_line(line_m04)
    @test e_m04 !== nothing
    @test e_m04.timestamp == expected_utc

    # Same instant expressed in +0530 (13/Dec/2026 03:15:59 +0530 == 12/Dec/2026 21:45:59 UTC)
    line_p530 = """203.0.113.42 - - [13/Dec/2026:03:15:59 +0530] "GET / HTTP/1.1" 200 100 "-" "curl/8" """
    e_p530 = parse_log_line(line_p530)
    @test e_p530 !== nothing
    @test e_p530.timestamp == expected_utc

    # 2. Combined without request_time, empty UA, non-numeric bytes, rt= prefix
    line2 = """198.51.100.7 - - [12/Dec/2026:21:46:00 +0000] "POST /login HTTP/1.1" 401 - "-" "-" rt=0.350"""
    e2 = parse_log_line(line2; format=:combined)
    @test e2 !== nothing
    @test e2.ip == "198.51.100.7"
    @test e2.method === :POST
    @test e2.status == 401
    @test e2.bytes_sent == 0
    @test isapprox(e2.request_time_ms, 350.0f0; atol=0.5f0)
    @test !e2.has_user_agent

    line_bad_bytes = """198.51.100.7 - - [12/Dec/2026:21:46:00 +0000] "HEAD /health HTTP/1.1" 200 NaN "-" "Probe/1" """
    e_bb = parse_log_line(line_bad_bytes)
    @test e_bb !== nothing
    @test e_bb.method === :HEAD
    @test e_bb.bytes_sent == 0

    # Non-numeric status must be rejected
    line_bad_status = """198.51.100.7 - - [12/Dec/2026:21:46:00 +0000] "GET / HTTP/1.1" ABC 100 "-" "Mozilla/5.0" """
    @test parse_log_line(line_bad_status) === nothing

    # 3. IPv6 bare and bracketed IPv6 with port
    line_v6 = """2001:0db8::1 - - [12/Dec/2026:21:45:59 +0000] "GET /v6 HTTP/1.1" 200 512 "-" "Mozilla/5.0" """
    e_v6 = parse_log_line(line_v6)
    @test e_v6 !== nothing
    @test e_v6.ip == "2001:db8::1"

    line_v6_port = """[2001:db8::42]:54321 - - [12/Dec/2026:21:45:59 +0000] "GET /v6p HTTP/1.1" 200 512 "-" "Mozilla/5.0" """
    e_v6p = parse_log_line(line_v6_port)
    @test e_v6p !== nothing
    @test e_v6p.ip == "2001:db8::42"

    # 4. Caddy JSON format & flat Nginx JSON format
    caddy_line = """{"ts":1765575959.5,"status":499,"size":0,"duration":6.2,"request":{"remote_ip":"198.51.100.99:45123","method":"POST","uri":"/slow?x=1","headers":{"User-Agent":["SlowBot/1.0"]}}}"""
    e3 = parse_log_line(caddy_line)
    @test e3 !== nothing
    @test e3.ip == "198.51.100.99"
    @test e3.timestamp == 1765575959.5
    @test e3.method === :POST
    @test e3.path == "/slow"
    @test e3.query_length == 3
    @test e3.status == 499
    @test isapprox(e3.request_time_ms, 6200.0f0; atol=1.0f0)
    @test e3.has_user_agent

    nginx_json = """{"timestamp":1765576000.0,"remote_addr":"[2001:db8::9]:443","request_method":"DELETE","request_uri":"/res/1?force=true","status":403,"body_bytes_sent":128,"request_time":0.05,"http_user_agent":"CustomAgent"}"""
    e4 = parse_log_line(nginx_json; format=:caddy_json)
    @test e4 !== nothing
    @test e4.ip == "2001:db8::9"
    @test e4.method === :DELETE
    @test e4.path == "/res/1"
    @test e4.query_length == 10
    @test e4.status == 403
    @test isapprox(e4.request_time_ms, 50.0f0; atol=0.5f0)
    @test e4.has_user_agent

    # 5. Adversarial log injection in IP field must be rejected
    bad_ip_line = """1.2.3.4;rm -rf / - - [12/Dec/2026:21:46:00 +0000] "GET / HTTP/1.1" 200 10 "-" "curl/8" """
    @test parse_log_line(bad_ip_line) === nothing
    @test parse_log_line("""{"remote_addr":"1.2.3.4;id","status":200}""") === nothing
    @test parse_log_line("not a valid log line at all") === nothing
    @test parse_log_line("{broken json") === nothing
end
