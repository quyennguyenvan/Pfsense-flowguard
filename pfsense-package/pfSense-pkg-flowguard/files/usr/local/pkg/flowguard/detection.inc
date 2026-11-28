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
 *   volume_spike       a host sent >= 50 MiB in the last complete hour and at
 *                      least 5x its average of the previous hours (needs 6+ hours of history)
 *   destination_fanout a host contacted >= 200 distinct destinations in the last
 *                      complete hour and at least 5x its previous hourly average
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
			$when = gmdate('Y-m-d H:00', $hour) . ' UTC';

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
		return $new;
	}
}
