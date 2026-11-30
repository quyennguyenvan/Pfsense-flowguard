<?php
/*
 * detection.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Deterministic, explainable anomaly rules over the hourly host aggregates
 * (SRS Module 12, first slice). An alert is a signal to investigate, never a
 * verdict and never an automatic action: this module cannot change the
 * firewall. Each alert states what was observed, the baseline it was compared
 * with, and what to check next. The same hour never produces the same alert
 * twice (deterministic alert id).
 *
 * Rules (thresholds are constants, listed in docs/OPERATIONS.md):
 *   volume_spike       a LAN host sent >= 50 MiB in the last complete hour and at
 *                      least 5x its average of the previous hours (needs 6+ hours of history)
 *   destination_fanout a LAN host contacted >= 200 distinct destinations in the last
 *                      complete hour and at least 5x its previous hourly average
 *   inbound_burst      a public address delivered >= 50 MiB into the LAN in the last
 *                      complete hour (first time in the lookback, or >= 5x its own average)
 *   inbound_host_fanout one public address contacted >= 20 distinct LAN hosts
 *   inbound_port_sweep one public address hit >= 30 distinct ports on LAN hosts
 * The three inbound rules watch the remote address (stored as destination_ip).
 * They never block and they never call the network. The same rule and address
 * is not raised again for 6 hours (Phase 11).
 */

require_once('/usr/local/pkg/flowguard/engine.inc');
require_once('/usr/local/pkg/flowguard/storage.inc');

final class FlowGuardDetect {
	const MIN_HISTORY_HOURS = 6;
	const LOOKBACK_HOURS = 24;
	const SPIKE_MIN_BYTES = 52428800;   /* 50 MiB */
	const SPIKE_FACTOR = 5;
	const FANOUT_MIN = 200;
	const FANOUT_FACTOR = 5;
	const INBOUND_MIN_BYTES = 52428800;   /* 50 MiB delivered into the LAN */
	const INBOUND_FACTOR = 5;
	const INBOUND_HOSTS = 20;
	const INBOUND_PORTS = 30;
	const INBOUND_SUPPRESS_MS = 21600000; /* 6 hours */

	/** Rule names that describe a public address sending traffic into the LAN. */
	public static function inboundRuleNames() {
		return array('inbound_burst', 'inbound_host_fanout', 'inbound_port_sweep');
	}

	/** Evaluate the last complete hour. Returns the number of NEW alerts. */
	public static function run(FlowGuardStore $store, $nowMs) {
		$nowS = intdiv($nowMs, 1000);
		$hour = $nowS - ($nowS % 3600) - 3600;       /* last complete hour */
		$from = $hour - self::LOOKBACK_HOURS * 3600;
		$rows = $store->all("SELECT source_ip, hour_ts, SUM(sum_bytes_sent) AS sent,
			COUNT(DISTINCT destination_ip) AS dests FROM hourly_flow_aggregates
			WHERE hour_ts >= :from AND hour_ts <= :to GROUP BY source_ip, hour_ts",
		    array('from' => $from, 'to' => $hour));
		$by = array();
		foreach ($rows as $r) {
			$by[$r['source_ip']][(int)$r['hour_ts']] = array((int)$r['sent'], (int)$r['dests']);
		}
		$new = 0;
		foreach ($by as $ip => $hours) {
			if (!isset($hours[$hour])) {
				continue;
			}
			$hist = $hours;
			unset($hist[$hour]);
			if (count($hist) < self::MIN_HISTORY_HOURS) {
				continue;
			}
			$avgSent = array_sum(array_column($hist, 0)) / count($hist);
			$avgDest = array_sum(array_column($hist, 1)) / count($hist);
			list($sent, $dests) = $hours[$hour];
			$when = date('Y-m-d H:00 T', $hour);

			if ($sent >= self::SPIKE_MIN_BYTES && $sent >= self::SPIKE_FACTOR * max(1.0, $avgSent)) {
				$ratio = $sent / max(1.0, $avgSent);
				$new += $store->addAlert(array(
					'alert_id' => FlowGuardUuid::v5("volume_spike|$ip|$hour"), 'created_at_ms' => $nowMs,
					'rule_name' => 'volume_spike', 'severity' => ($ratio >= 10 ? 'high' : 'medium'), 'source_ip' => $ip,
					'observed_behavior' => sprintf('%s sent %.1f MiB in the hour starting %s, %.1f times its average of %.1f MiB per hour.',
					    $ip, $sent / 1048576, $when, $ratio, $avgSent / 1048576),
					'baseline' => array('hours_compared' => count($hist), 'avg_bytes_sent_per_hour' => (int)$avgSent),
					'evidence' => array('hour_ts' => $hour, 'bytes_sent' => $sent),
					'recommended_steps' => 'Open the host page and check its top destinations for that hour. Confirm whether a backup, update or upload explains it. Nothing was blocked.',
				)) ? 1 : 0;
			}
			if ($dests >= self::FANOUT_MIN && $dests >= self::FANOUT_FACTOR * max(1.0, $avgDest)) {
				$new += $store->addAlert(array(
					'alert_id' => FlowGuardUuid::v5("destination_fanout|$ip|$hour"), 'created_at_ms' => $nowMs,
					'rule_name' => 'destination_fanout', 'severity' => 'medium', 'source_ip' => $ip,
					'observed_behavior' => sprintf('%s contacted %d distinct destinations in the hour starting %s (previous average %.1f per hour).',
					    $ip, $dests, $when, $avgDest),
					'baseline' => array('hours_compared' => count($hist), 'avg_distinct_destinations_per_hour' => round($avgDest, 1)),
					'evidence' => array('hour_ts' => $hour, 'distinct_destinations' => $dests),
					'recommended_steps' => 'Check whether the host is scanning or running a peer-to-peer or discovery application. Nothing was blocked.',
				)) ? 1 : 0;
			}
		}
		$new += self::inbound($store, $hour, $from, $nowMs);
		return $new;
	}

	/** Public address -> inbound bytes and distinct LAN hosts, per hour, over the lookback. */
	private static function inbound($store, $hour, $from, $nowMs) {
		$rows = $store->all("SELECT destination_ip, hour_ts, SUM(sum_bytes_received) AS recv,
			COUNT(DISTINCT source_ip) AS hosts FROM hourly_flow_aggregates
			WHERE hour_ts >= :from AND hour_ts <= :to GROUP BY destination_ip, hour_ts",
		    array('from' => $from, 'to' => $hour));
		$by = array();
		foreach ($rows as $r) {
			$ip = $r['destination_ip'];
			if (!self::isPublic($ip)) {
				continue;
			}
			$by[$ip][(int)$r['hour_ts']] = array((int)$r['recv'], (int)$r['hosts']);
		}
		$ports = array();
		foreach ($store->all("SELECT destination_ip AS ip, COUNT(DISTINCT source_port) AS ports
			FROM network_flows WHERE observation_role = 'lan' AND direction = 'inbound'
			AND flow_start_ms >= :a AND flow_start_ms < :b GROUP BY destination_ip",
		    array('a' => $hour * 1000, 'b' => ($hour + 3600) * 1000)) as $r) {
			if (self::isPublic($r['ip'])) {
				$ports[$r['ip']] = (int)$r['ports'];
			}
		}
		$new = 0;
		$when = date('Y-m-d H:00 T', $hour);
		foreach ($by as $ip => $hours) {
			if (!isset($hours[$hour])) {
				continue;
			}
			list($recv, $hosts) = $hours[$hour];
			$hist = $hours;
			unset($hist[$hour]);
			$steps = 'This is a signal about traffic from the Internet into the LAN, not a verdict. Nothing was blocked.';
			if ($recv >= self::INBOUND_MIN_BYTES && (count($hist) === 0 || (count($hist) >= self::MIN_HISTORY_HOURS
			    && $recv >= self::INBOUND_FACTOR * max(1.0, array_sum(array_column($hist, 0)) / count($hist))))) {
				$avg = count($hist) ? array_sum(array_column($hist, 0)) / count($hist) : 0.0;
				$ratio = $avg > 0 ? $recv / $avg : null;
				$high = ($recv >= 2 * self::INBOUND_MIN_BYTES) || ($ratio !== null && $ratio >= 2 * self::INBOUND_FACTOR);
				$obs = $ratio === null
				    ? sprintf('%s delivered %.1f MiB to the LAN in the hour starting %s (first time it was seen in the last %d hours).',
					$ip, $recv / 1048576, $when, self::LOOKBACK_HOURS)
				    : sprintf('%s delivered %.1f MiB to the LAN in the hour starting %s, %.1f times its average of %.1f MiB.',
					$ip, $recv / 1048576, $when, $ratio, $avg / 1048576);
				$new += self::raise($store, $nowMs, 'inbound_burst', $high ? 'high' : 'medium', $ip, $hour, $obs, $steps,
				    array('hours_compared' => count($hist), 'avg_bytes_received_per_hour' => (int)$avg),
				    array('hour_ts' => $hour, 'bytes_received' => $recv, 'lan_hosts' => $hosts,
					'ports' => isset($ports[$ip]) ? $ports[$ip] : 0, 'top_ports' => self::topRemotePorts($store, $ip, $hour)));
			}
			if ($hosts >= self::INBOUND_HOSTS) {
				$new += self::raise($store, $nowMs, 'inbound_host_fanout', ($hosts >= 2 * self::INBOUND_HOSTS ? 'high' : 'medium'),
				    $ip, $hour, sprintf('%s contacted %d distinct LAN hosts in the hour starting %s.', $ip, $hosts, $when), $steps,
				    array('lan_hosts' => $hosts),
				    array('hour_ts' => $hour, 'bytes_received' => $recv, 'lan_hosts' => $hosts,
					'ports' => isset($ports[$ip]) ? $ports[$ip] : 0, 'top_ports' => self::topRemotePorts($store, $ip, $hour)));
			}
		}
		foreach ($ports as $ip => $n) {
			if ($n < self::INBOUND_PORTS) {
				continue;
			}
			$new += self::raise($store, $nowMs, 'inbound_port_sweep', ($n >= 2 * self::INBOUND_PORTS ? 'high' : 'medium'),
			    $ip, $hour, sprintf('%s hit %d distinct ports on LAN hosts in the hour starting %s.', $ip, $n, $when),
			    'This is a signal about traffic from the Internet into the LAN, not a verdict. Nothing was blocked.',
			    array('distinct_lan_ports' => $n),
			    array('hour_ts' => $hour, 'bytes_received' => isset($by[$ip][$hour]) ? $by[$ip][$hour][0] : 0,
				'lan_hosts' => isset($by[$ip][$hour]) ? $by[$ip][$hour][1] : 0,
				'ports' => $n, 'top_ports' => self::topLanPorts($store, $ip, $hour)));
		}
		return $new;
	}

	private static function isPublic($ip) {
		$p = FlowGuardNet::parse($ip);
		return $p !== null && FlowGuardNet::classify($p) === FlowGuardNet::PUBLIC_;
	}

	/** True when this rule already reported this address in the last 6 hours. */
	private static function suppressed($store, $rule, $ip, $nowMs) {
		return $store->one("SELECT alert_id FROM security_alerts WHERE rule_name = :r AND source_ip = :ip
			AND created_at_ms >= :c LIMIT 1",
		    array('r' => $rule, 'ip' => $ip, 'c' => (int)$nowMs - self::INBOUND_SUPPRESS_MS)) !== null;
	}

	private static function raise($store, $nowMs, $rule, $severity, $ip, $hour, $obs, $steps, array $base, array $ev) {
		if (self::suppressed($store, $rule, $ip, $nowMs)) {
			return 0;
		}
		return $store->addAlert(array(
			'alert_id' => FlowGuardUuid::v5($rule . '|' . $ip . '|' . $hour), 'created_at_ms' => $nowMs,
			'rule_name' => $rule, 'severity' => $severity, 'source_ip' => $ip,
			'observed_behavior' => $obs, 'baseline' => $base, 'evidence' => $ev, 'recommended_steps' => $steps,
		)) ? 1 : 0;
	}

	private static function topRemotePorts($store, $ip, $hour) {
		$rows = $store->all("SELECT destination_port AS port, SUM(sum_bytes_received) AS b FROM hourly_flow_aggregates
			WHERE destination_ip = :ip AND hour_ts = :h GROUP BY destination_port ORDER BY b DESC LIMIT 3",
		    array('ip' => $ip, 'h' => $hour));
		$out = array();
		foreach ($rows as $r) {
			$out[] = (int)$r['port'];
		}
		return $out;
	}

	/** Ports on the LAN side of flows the remote started (a sweep), busiest first. */
	private static function topLanPorts($store, $ip, $hour) {
		$rows = $store->all("SELECT source_port AS port, SUM(bytes_received) AS b FROM network_flows
			WHERE observation_role = 'lan' AND direction = 'inbound' AND destination_ip = :ip
			AND flow_start_ms >= :a AND flow_start_ms < :b
			GROUP BY source_port ORDER BY b DESC LIMIT 3",
		    array('ip' => $ip, 'a' => $hour * 1000, 'b' => ($hour + 3600) * 1000));
		$out = array();
		foreach ($rows as $r) {
			$out[] = (int)$r['port'];
		}
		return $out;
	}
}
