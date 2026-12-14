using Test
using Dates
using MLBan.Types
using MLBan.Parser

@testset "Syslog (RFC3164 & ISO-8601), OpenSSH & Postfix/Dovecot Parsers" begin
    expected_utc = datetime2unix(DateTime(2026, 12, 13, 13, 15, 46))

    # 1. Syslog header formats: RFC3164 (single & double digit day) + ISO-8601 with fractional sec & offset
    h_rfc = parse_syslog_header("Dec 13 13:15:46 srv1 sshd[1234]: Accepted publickey"; ref_year=2026)
    @test h_rfc !== nothing
    @test h_rfc[1] == expected_utc
    @test h_rfc[2] == "sshd"

    h_rfc_pad = parse_syslog_header("Dec  3 08:05:01 srv1 postfix/smtpd[99]: connect"; ref_year=2026)
    @test h_rfc_pad !== nothing
    @test h_rfc_pad[1] == datetime2unix(DateTime(2026, 12, 3, 8, 5, 1))
    @test h_rfc_pad[2] == "postfix/smtpd"

    h_iso = parse_syslog_header("2026-12-13T09:15:46.500000-04:00 mail01 dovecot: imap-login")
    @test h_iso !== nothing
    @test isapprox(h_iso[1], expected_utc + 0.5; atol=1e-4)
    @test h_iso[2] == "dovecot"

    # 2. OpenSSH (`sshd`) events
    s1 = parse_ssh_line("2026-12-13T13:15:46Z gw sshd[401]: Failed password for invalid user admin from 203.0.113.50 port 51234 ssh2")
    @test s1 !== nothing
    @test s1.ip == "203.0.113.50"
    @test s1.kind === :invalid_user
    @test s1.has_user && s1.is_root
    @test s1.src_port == 51234

    s2 = parse_ssh_line("Dec 13 13:15:46 gw sshd[402]: Failed password for deploy from 203.0.113.51 port 42000 ssh2"; ref_year=2026)
    @test s2 !== nothing
    @test s2.ip == "203.0.113.51"
    @test s2.kind === :auth_fail
    @test s2.has_user && !s2.is_root

    s3 = parse_ssh_line("2026-12-13T13:15:46Z gw sshd[403]: Accepted publickey for jean from 198.51.100.10 port 60123 ssh2: ED25519 SHA256:abc")
    @test s3 !== nothing
    @test s3.ip == "198.51.100.10"
    @test s3.kind === :accepted

    s4 = parse_ssh_line("2026-12-13T13:15:46Z gw sshd[404]: error: maximum authentication attempts exceeded for root from 2001:db8::99 port 33445 ssh2 [preauth]")
    @test s4 !== nothing
    @test s4.ip == "2001:db8::99"
    @test s4.kind === :max_tries
    @test s4.is_root

    s5 = parse_ssh_line("2026-12-13T13:15:46Z gw sshd[405]: Connection closed by authenticating user root 203.0.113.52 port 40111 [preauth]")
    @test s5 !== nothing
    @test s5.ip == "203.0.113.52"
    @test s5.kind === :preauth_disconnect
    @test s5.is_root

    s6 = parse_ssh_line("2026-12-13T13:15:46Z gw sshd[406]: Did not receive identification string from 203.0.113.53 port 50999")
    @test s6 !== nothing
    @test s6.ip == "203.0.113.53"
    @test s6.kind === :banner_timeout

    # Benign CRON line in auth.log is ignored (not a parse error), while adversarial IP injection is rejected as error
    ev_cron, ign_cron = parse_service_line("2026-12-13T13:15:46Z gw CRON[99]: (root) CMD (/usr/bin/true)"; format=:syslog_ssh)
    @test ev_cron === nothing && ign_cron == true

    ev_inj, ign_inj = parse_service_line("2026-12-13T13:15:46Z gw sshd[407]: Failed password for root from 1.2.3.4;rm port 22 ssh2"; format=:syslog_ssh)
    @test ev_inj === nothing && ign_inj == false

    # 3. Postfix + Dovecot (`syslog_smtp`) events
    m1 = parse_smtp_line("2026-12-13T13:15:46Z mx postfix/smtpd[501]: warning: unknown[203.0.113.60]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=sales@example.com")
    @test m1 !== nothing
    @test m1.ip == "203.0.113.60"
    @test m1.daemon === :postfix
    @test m1.kind === :sasl_fail
    @test m1.has_account

    m2 = parse_smtp_line("Dec 13 13:15:46 mx postfix/smtpd[502]: NOQUEUE: reject: RCPT from bot[IPv6:2001:db8::77]: 550 5.1.1 <ghost@example.com>: Recipient address rejected: User unknown; from=<a@b.c> to=<ghost@example.com> proto=ESMTP"; ref_year=2026)
    @test m2 !== nothing
    @test m2.ip == "2001:db8::77"
    @test m2.kind === :rcpt_reject_5xx
    @test m2.has_account

    m3 = parse_smtp_line("2026-12-13T13:15:46Z mx postfix/smtpd[503]: NOQUEUE: reject: RCPT from host[203.0.113.61]: 450 4.7.1 Client host rejected: Greylisted; to=<bob@example.com>")
    @test m3 !== nothing
    @test m3.kind === :tempfail_4xx

    m4 = parse_smtp_line("2026-12-13T13:15:46Z mx postfix/smtpd[504]: lost connection after AUTH from unknown[203.0.113.62]")
    @test m4 !== nothing
    @test m4.kind === :lost_conn_preauth

    m5 = parse_smtp_line("2026-12-13T13:15:46Z mx postfix/smtpd[505]: too many errors after RCPT from unknown[203.0.113.63]")
    @test m5 !== nothing
    @test m5.kind === :proto_error

    m6 = parse_smtp_line("2026-12-13T13:15:46Z mx postfix/submission/smtpd[506]: 4B9F2100A: client=office.example.org[198.51.100.25], sasl_method=PLAIN, sasl_username=alice@example.com")
    @test m6 !== nothing
    @test m6.ip == "198.51.100.25"
    @test m6.kind === :auth_ok

    d1 = parse_smtp_line("2026-12-13T13:15:46Z mx dovecot[601]: imap-login: Aborted login (auth failed, 2 attempts in 4 secs): user=<ceo@example.com>, method=PLAIN, rip=203.0.113.70, lip=10.0.0.5")
    @test d1 !== nothing
    @test d1.ip == "203.0.113.70"
    @test d1.daemon === :dovecot
    @test d1.kind === :sasl_fail
    @test d1.has_account

    d2 = parse_smtp_line("2026-12-13T13:15:46Z mx dovecot[602]: pop3-login: Disconnected (no auth attempts in 0 secs): user=<>, rip=203.0.113.71, lip=10.0.0.5")
    @test d2 !== nothing
    @test d2.kind === :lost_conn_preauth

    d3 = parse_smtp_line("2026-12-13T13:15:46Z mx dovecot[603]: imap-login: Login: user=<alice@example.com>, method=PLAIN, rip=198.51.100.25, lip=10.0.0.5, TLS")
    @test d3 !== nothing
    @test d3.daemon === :dovecot
    @test d3.kind === :auth_ok
end
