<?php
/*
 * Tests of the pf state table reader (pfstates.inc, ADR-026). The fixture is real `pfctl -ss -vv` output from a
 * pfSense CE 2.9.2 firewall (four connections, eight blocks). Addresses were replaced with documentation ranges
 * (RFC 5737 and RFC 1918 10.1.1.0/24) and the firewall's own names removed; the layout is unchanged.
 */
require_once __DIR__ . '/lib.php';
require_once '/usr/local/pkg/flowguard/pfstates.inc';

$SAMPLE = <<<'PF'
re0 tcp 198.51.100.10:443 <- 10.1.1.32:53922       ESTABLISHED:ESTABLISHED
   [2521835008 + 157568] wscale 7  [3601394178 + 108672] wscale 7
   age 47:56:13, expires in 23:59:56, 15475:8332 pkts, 5444152:639467 bytes, anchor 1, rule 94
   id: e07a086b00000000 creatorid: 9f733488 route-to: 192.0.2.1@igb1
   rule: pass in quick on re0 route-to  round-robin inet from <LAN__NETWORK> to any flags S/SA keep state (if-bound) label "id=0100000101" label "gw=1:INT_LoadBalancer" label "tags=user_rule" label "descr=Default allow LAN to any rule" ridentifier 100000101
igb1 tcp 192.0.2.17:62038 (10.1.1.32:53922) -> 198.51.100.10:443       ESTABLISHED:ESTABLISHED
   [3601394178 + 108672] wscale 7  [2521835008 + 157568] wscale 7
   age 47:56:13, expires in 23:59:56, 15475:8332 pkts, 5444152:639467 bytes, anchor 2, rule 84, allow-opts
   id: e17a086b00000000 creatorid: 9f733488 route-to: 192.0.2.1@igb1
   rule: pass out route-to  inet from 192.0.2.17 to ! 192.0.2.0/24 flags S/SA keep state (if-bound) allow-opts label "gw=1:INT_LoadBalancer" label "descr=let out anything from firewall host itself" ridentifier 1000005811
re0 tcp 198.51.100.20:443 <- 10.1.1.33:63124       ESTABLISHED:ESTABLISHED
   [2303324971 + 92672] wscale 7  [256838606 + 314112] wscale 7
   age 30:16:13, expires in 23:59:36, 10515:5701 pkts, 3907948:432061 bytes, anchor 1, rule 94
   id: 85330a6b00000000 creatorid: 9f733488 route-to: 192.0.2.1@igb1
   rule: pass in quick on re0 route-to  round-robin inet from <LAN__NETWORK> to any flags S/SA keep state (if-bound) label "id=0100000101" label "gw=1:INT_LoadBalancer" label "tags=user_rule" label "descr=Default allow LAN to any rule" ridentifier 100000101
igb1 tcp 192.0.2.17:43377 (10.1.1.33:63124) -> 198.51.100.20:443       ESTABLISHED:ESTABLISHED
   [256838606 + 314112] wscale 7  [2303324971 + 92672] wscale 7
   age 30:16:13, expires in 23:59:36, 10515:5701 pkts, 3907948:432061 bytes, anchor 2, rule 84, allow-opts
   id: 86330a6b00000000 creatorid: 9f733488 route-to: 192.0.2.1@igb1
   rule: pass out route-to  inet from 192.0.2.17 to ! 192.0.2.0/24 flags S/SA keep state (if-bound) allow-opts label "gw=1:INT_LoadBalancer" label "descr=let out anything from firewall host itself" ridentifier 1000005811
re0 tcp 198.51.100.30:9898 <- 10.1.1.70:37116       ESTABLISHED:ESTABLISHED
   [1428161669 + 76560] wscale 9  [3296117462 + 169984] wscale 3
   age 30:14:43, expires in 23:59:36, 3783:1916 pkts, 429959:371650 bytes, anchor 1, rule 94
   id: 24340a6b00000000 creatorid: 9f733488 route-to: 192.0.2.1@igb1
   rule: pass in quick on re0 route-to  round-robin inet from <LAN__NETWORK> to any flags S/SA keep state (if-bound) label "id=0100000101" label "gw=1:INT_LoadBalancer" label "tags=user_rule" label "descr=Default allow LAN to any rule" ridentifier 100000101
igb1 tcp 192.0.2.17:44076 (10.1.1.70:37116) -> 198.51.100.30:9898       ESTABLISHED:ESTABLISHED
   [3296117462 + 169984] wscale 3  [1428161669 + 76560] wscale 9
   age 30:14:43, expires in 23:59:36, 3783:1916 pkts, 429959:371650 bytes, anchor 2, rule 84, allow-opts
   id: 25340a6b00000000 creatorid: 9f733488 route-to: 192.0.2.1@igb1
   rule: pass out route-to  inet from 192.0.2.17 to ! 192.0.2.0/24 flags S/SA keep state (if-bound) allow-opts label "gw=1:INT_LoadBalancer" label "descr=let out anything from firewall host itself" ridentifier 1000005811
re0 tcp 198.51.100.40:15301 <- 10.1.1.61:59048       ESTABLISHED:ESTABLISHED
   [480178881 + 100880] wscale 7  [4186820863 + 182999] wscale 3
   age 30:13:19, expires in 17:48:52, 2965:1495 pkts, 608218:366890 bytes, anchor 1, rule 94
   id: b1340a6b00000000 creatorid: 9f733488 route-to: 192.0.2.254@igb0
   rule: pass in quick on re0 route-to  round-robin inet from <LAN__NETWORK> to any flags S/SA keep state (if-bound) label "id=0100000101" label "gw=1:INT_LoadBalancer" label "tags=user_rule" label "descr=Default allow LAN to any rule" ridentifier 100000101
igb0 tcp 192.0.2.216:38465 (10.1.1.61:59048) -> 198.51.100.40:15301       ESTABLISHED:ESTABLISHED
   [4186820863 + 182999] wscale 3  [480178881 + 100880] wscale 7
   age 30:13:19, expires in 17:48:52, 2965:1495 pkts, 608218:366890 bytes, anchor 2, rule 85, allow-opts
   id: b2340a6b00000000 creatorid: 9f733488 route-to: 192.0.2.254@igb0
   rule: pass out route-to  inet from 192.0.2.216 to ! 192.0.2.0/24 flags S/SA keep state (if-bound) allow-opts label "gw=1:INT_LoadBalancer" label "descr=let out anything from firewall host itself" ridentifier 1000005812
PF;

$conns = FlowGuardPfStates::parse($SAMPLE);
t_eq(count($conns), 4, 'eight blocks in the sample make four connections (mirror blocks merged)');

$c = $conns[0];
t_eq($c['iface'], 're0', 'first connection is seen on the LAN interface');
t_eq($c['proto'], 'tcp', 'protocol');
t_eq($c['state'], 'ESTABLISHED:ESTABLISHED', 'state');
t_eq($c['client_ip'], '10.1.1.32', 'client is the LAN address, not the NAT address');
t_eq($c['client_port'], 53922, 'client port');
t_eq($c['remote_ip'], '198.51.100.10', 'remote address');
t_eq($c['remote_port'], 443, 'remote port');
t_eq($c['age_s'], 47 * 3600 + 56 * 60 + 13, 'age 47:56:13 in seconds');
t_eq($c['expires_s'], 23 * 3600 + 59 * 60 + 56, 'expires in 23:59:56 in seconds');
t_eq($c['pkts'], array(15475, 8332), 'packet counters, first and second as printed');
t_eq($c['bytes'], array(5444152, 639467), 'byte counters, first and second as printed');
t_eq($c['id'], 'e07a086b00000000', 'pf state id');
t_eq($c['key'], 'e07a086b00000000', 'key is the state id');
t_eq($c['descr'], 'Default allow LAN to any rule', 'rule description of the LAN-side block (not the firewall rule of the mirror)');

t_eq($conns[1]['client_ip'], '10.1.1.33', 'second connection client');
t_eq($conns[1]['age_s'], 30 * 3600 + 16 * 60 + 13, 'second connection age');
t_eq($conns[2]['remote_port'], 9898, 'third connection remote port');
t_eq($conns[2]['bytes'], array(429959, 371650), 'third connection bytes');
t_eq($conns[3]['iface'], 're0', 'fourth connection is kept on the LAN side even though its mirror is on igb0');
t_eq($conns[3]['id'], 'b1340a6b00000000', 'fourth connection id');
t_eq($conns[3]['expires_s'], 17 * 3600 + 48 * 60 + 52, 'fourth connection expiry');
t_eq($conns[3]['client_ip'], '10.1.1.61', 'fourth connection client');

/* ---- other shapes ----------------------------------------------------------- */
$udp = "igb0 udp 192.0.2.5:53 -> 198.51.100.9:53       MULTIPLE:SINGLE\n"
    . "   age 0:00:05, expires in 0:00:55, 1:1 pkts, 80:120 bytes, anchor 0, rule 3\n";
$u = FlowGuardPfStates::parse($udp);
t_eq(count($u), 1, 'a single block without a mirror is kept');
t_eq(array($u[0]['client_ip'], $u[0]['client_port'], $u[0]['remote_ip'], $u[0]['remote_port']),
    array('192.0.2.5', 53, '198.51.100.9', 53), 'udp without NAT: source is the client');
t_eq($u[0]['state'], 'MULTIPLE:SINGLE', 'udp state');
t_eq($u[0]['age_s'], 5, 'short age');

$v6 = "re0 tcp 2001:db8::1[443] <- 2001:db8:1::5[52000]       ESTABLISHED:ESTABLISHED\n"
    . "   age 0:00:10, expires in 23:59:50, 5:5 pkts, 100:200 bytes, anchor 1, rule 9\n"
    . "   id: 0102030405060708 creatorid: 9f733488\n";
$i6 = FlowGuardPfStates::parse($v6);
t_eq(array($i6[0]['client_ip'], $i6[0]['client_port'], $i6[0]['remote_ip'], $i6[0]['remote_port']),
    array('2001:db8:1::5', 52000, '2001:db8::1', 443), 'IPv6 with pf bracket ports');

$junk = "pfctl: something unexpected\n"
    . "re0 tcp 192.0.2.1:1 <- 10.1.1.9:2       ESTABLISHED:ESTABLISHED\n"
    . "   id: 0102030405060709\n";
t_eq(count(FlowGuardPfStates::parse($junk)), 0, 'a block without counters and an unknown line are dropped, not guessed');
t_eq(count(FlowGuardPfStates::parse('')), 0, 'empty output gives no connections');
t_eq(count(FlowGuardPfStates::parse("\r\n\r\n")), 0, 'blank lines only');

/* ---- rates between two samples ----------------------------------------------- */
function fg_st($key, $age, $b, $p) {
	return array('key' => $key, 'age_s' => $age, 'bytes' => $b, 'pkts' => $p);
}
$prev = FlowGuardPfStates::keyed(array(
    fg_st('a', 100, array(1000, 500), array(10, 5)),
    fg_st('b', 50, array(5000, 0), array(4, 0)),
    fg_st('c', 200, array(9000, 9000), array(9, 9)),
));
$cur = FlowGuardPfStates::keyed(array(
    fg_st('a', 102, array(3000, 900), array(20, 9)),
    fg_st('b', 52, array(4000, 0), array(3, 0)),
    fg_st('c', 10, array(9999, 9999), array(99, 99)),
    fg_st('d', 1, array(7, 7), array(1, 1)),
));
$r = FlowGuardPfStates::rates($prev, $cur, 2);
t_eq(array_map('floatval', $r['a']['bytes']), array(1000.0, 200.0), 'rate: bytes delta over 2 s, per second');
t_eq(array_map('floatval', $r['a']['pkts']), array(5.0, 2.0), 'rate: packets per second');
t_eq(array_map('floatval', $r['b']['bytes']), array(0.0, 0.0), 'a counter that went down gives no negative rate');
t_ok(!isset($r['c']), 'a reused id (age went down) gives no rate');
t_ok(!isset($r['d']), 'a new state has no rate until the next sample');
t_eq(FlowGuardPfStates::rates($prev, $cur, 0), array(), 'zero interval gives no rates (no division by zero)');

t_finish('pfstates');
