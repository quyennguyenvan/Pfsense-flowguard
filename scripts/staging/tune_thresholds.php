<?php
/*
 * tune_thresholds.php - suggest anomaly-rule thresholds from YOUR OWN traffic history (TASK-P9).
 *
 *   php tune_thresholds.php [/var/db/flowguard/flowguard.db] [--days 14] [--target 3]
 *
 * It REPLAYS the two rules of detection.inc (volume_spike, destination_fanout) over the hourly aggregates already
 * in the database, with a grid of candidate thresholds, and shows how many alerts each candidate would have
 * produced per day. It then names the MOST SENSITIVE candidate that stays at or below --target alerts per day.
 *
 * Read-only: the database is opened read-only; nothing is written, no setting is changed, nothing is sent anywhere.
 * To adopt a suggestion, edit the constants in /usr/local/pkg/flowguard/detection.inc (SPIKE_MIN_BYTES,
 * SPIKE_FACTOR, FANOUT_MIN, FANOUT_FACTOR) by hand, restart flowguardd, and note it in docs/OPERATIONS.md.
 * (They are constants on purpose: the rules stay explainable and a typo in a form cannot silence alerting.)
 *
 * Honest limits: the history may already contain the very anomalies you want to catch (then the suggestion is
 * too lax); with less than 7 days of data it is a rough guide only. A suggestion is a starting point for a human.
 */

const FG_TUNE_MIN_HISTORY = 6;
const FG_TUNE_LOOKBACK_H = 24;
const FG_TUNE_MIB = 1048576;

/** Load per source host and hour: array[ip][hour_ts] = array(bytes_sent, distinct_destinations). */
function fg_tune_load($path, $days) {
	$db = new SQLite3($path, SQLITE3_OPEN_READONLY);
	$db->busyTimeout(5000);
	$since = time() - (int)$days * 86400;
	$st = $db->prepare('SELECT source_ip, hour_ts, SUM(sum_bytes_sent) AS sent, COUNT(DISTINCT destination_ip) AS dests
		FROM hourly_flow_aggregates WHERE hour_ts >= :s GROUP BY source_ip, hour_ts');
	$st->bindValue(':s', $since, SQLITE3_INTEGER);
	$r = $st->execute();
	$by = array();
	while ($x = $r->fetchArray(SQLITE3_ASSOC)) {
		$by[$x['source_ip']][(int)$x['hour_ts']] = array((int)$x['sent'], (int)$x['dests']);
	}
	$db->close();
	return $by;
}

/**
 * Host-hours that have enough history to be judged, with their baseline. Mirrors detection.inc: the history is the
 * data hours of the previous 24 hours, at least 6 of them. Computed once (sliding window), then filtered per candidate.
 * @return list of array(ip, hour, sent, avgSent, dests, avgDest)
 */
function fg_tune_prepare(array $by) {
	$out = array();
	foreach ($by as $ip => $hours) {
		ksort($hours);
		$hs = array_keys($hours);
		$lo = 0;
		$sumS = 0;
		$sumD = 0;
		for ($i = 0; $i < count($hs); $i++) {
			/* window = hours in [h - 24h, h): add the previous hour, drop the ones that fell out */
			if ($i > 0) {
				$sumS += $hours[$hs[$i - 1]][0];
				$sumD += $hours[$hs[$i - 1]][1];
			}
			while ($lo < $i && $hs[$lo] < $hs[$i] - FG_TUNE_LOOKBACK_H * 3600) {
				$sumS -= $hours[$hs[$lo]][0];
				$sumD -= $hours[$hs[$lo]][1];
				$lo++;
			}
			$n = $i - $lo;
			if ($n >= FG_TUNE_MIN_HISTORY) {
				$out[] = array($ip, $hs[$i], $hours[$hs[$i]][0], $sumS / $n, $hours[$hs[$i]][1], $sumD / $n);
			}
		}
	}
	return $out;
}

/**
 * Replay both rules over the prepared host-hours.
 * @return array('spike' => events, 'fanout' => events) each event array(ip, hour, value, avg)
 */
function fg_tune_replay(array $prep, $spikeMin, $spikeFactor, $fanMin, $fanFactor) {
	$out = array('spike' => array(), 'fanout' => array());
	foreach ($prep as $p) {
		list($ip, $h, $sent, $avgSent, $dests, $avgDest) = $p;
		if ($sent >= $spikeMin && $sent >= $spikeFactor * max(1.0, $avgSent)) {
			$out['spike'][] = array($ip, $h, $sent, $avgSent);
		}
		if ($dests >= $fanMin && $dests >= $fanFactor * max(1.0, $avgDest)) {
			$out['fanout'][] = array($ip, $h, $dests, $avgDest);
		}
	}
	return $out;
}

/** Days of history that could have produced an alert (hours with enough history), at least 1. */
function fg_tune_days(array $by) {
	$lo = null;
	$hi = null;
	foreach ($by as $hours) {
		foreach ($hours as $h => $_) {
			$lo = $lo === null ? $h : min($lo, $h);
			$hi = $hi === null ? $h : max($hi, $h);
		}
	}
	return $lo === null ? 1.0 : max(1.0, ($hi - $lo) / 86400);
}

/**
 * Evaluate the candidate grid for one rule.
 * @return array list of array(min, factor, count, per_day), ordered from most to least sensitive
 */
function fg_tune_grid(array $prep, $rule, array $mins, array $factors, $days) {
	$rows = array();
	foreach ($mins as $m) {
		foreach ($factors as $f) {
			$ev = $rule === 'spike' ? fg_tune_replay($prep, $m, $f, PHP_INT_MAX, 1)['spike'] : fg_tune_replay($prep, PHP_INT_MAX, 1, $m, $f)['fanout'];
			$rows[] = array($m, $f, count($ev), count($ev) / $days);
		}
	}
	usort($rows, function ($a, $b) {
		return $a[0] <=> $b[0] ?: $a[1] <=> $b[1];
	});
	return $rows;
}

/** The most sensitive candidate (lowest minimum, then lowest factor) at or below the target alerts/day, or null. */
function fg_tune_pick(array $grid, $target) {
	foreach ($grid as $g) {
		if ($g[3] <= $target) {
			return $g;
		}
	}
	return null;
}

function fg_tune_percentiles(array $by, $col) {
	$v = array();
	foreach ($by as $hours) {
		foreach ($hours as $x) {
			$v[] = $x[$col];
		}
	}
	sort($v);
	if (!$v) {
		return null;
	}
	$p = function ($q) use ($v) {
		return $v[max(0, min(count($v) - 1, (int)ceil($q / 100 * count($v)) - 1))];
	};
	return array('n' => count($v), 'p50' => $p(50), 'p95' => $p(95), 'p99' => $p(99), 'max' => end($v));
}

function fg_tune_main(array $argv) {
	$path = '/var/db/flowguard/flowguard.db';
	$days = 14;
	$target = 3.0;
	$pathSet = false;
	for ($i = 1; $i < count($argv); $i++) {
		if (($argv[$i] === '--days' || $argv[$i] === '--target') && isset($argv[$i + 1]) && is_numeric($argv[$i + 1]) && $argv[$i + 1] > 0) {
			${substr($argv[$i], 2)} = $argv[++$i] + 0;
		} elseif (!$pathSet && $argv[$i][0] !== '-') {
			$path = $argv[$i];
			$pathSet = true;
		} else {
			fwrite(STDERR, "usage: php tune_thresholds.php [db-file] [--days N] [--target ALERTS_PER_DAY]\n");
			return 2;
		}
	}
	if (!is_readable($path) || !class_exists('SQLite3')) {
		fwrite(STDERR, "cannot read the database $path\n");
		return 2;
	}
	try {
		$by = fg_tune_load($path, $days);
	} catch (Throwable $e) {
		fwrite(STDERR, 'cannot read the aggregates: ' . $e->getMessage() . "\n");
		return 2;
	}
	if (!$by) {
		fwrite(STDERR, "no hourly aggregates yet: let FlowGuard collect for a few days first\n");
		return 2;
	}
	$span = fg_tune_days($by);
	$prep = fg_tune_prepare($by);
	$cur = array(50 * FG_TUNE_MIB, 5, 200, 5);
	$f = '/usr/local/pkg/flowguard/detection.inc';
	if (is_readable($f) && preg_match_all('/const (SPIKE_MIN_BYTES|SPIKE_FACTOR|FANOUT_MIN|FANOUT_FACTOR)\s*=\s*(\d+);/', file_get_contents($f), $m)) {
		$k = array_combine($m[1], $m[2]);
		$cur = array((int)$k['SPIKE_MIN_BYTES'], (int)$k['SPIKE_FACTOR'], (int)$k['FANOUT_MIN'], (int)$k['FANOUT_FACTOR']);
	}
	printf("FlowGuard threshold tuning (read-only)\n  database : %s\n  history  : %d hosts, %.1f days of hourly data (asked for %d)\n  target   : at most %.1f alerts per day\n",
	    $path, count($by), $span, $days, $target);
	if ($span < 7) {
		echo "  NOTE     : less than 7 days of data; treat everything below as a rough guide.\n";
	}
	echo "\nHow much do hosts normally send / contact in one hour (all host-hours)?\n";
	foreach (array(0 => 'bytes sent', 1 => 'distinct destinations') as $col => $label) {
		$p = fg_tune_percentiles($by, $col);
		if ($col === 0) {
			printf("  %-22s p50 %.1f MiB, p95 %.1f MiB, p99 %.1f MiB, max %.1f MiB\n", $label, $p['p50'] / FG_TUNE_MIB, $p['p95'] / FG_TUNE_MIB, $p['p99'] / FG_TUNE_MIB, $p['max'] / FG_TUNE_MIB);
		} else {
			printf("  %-22s p50 %d, p95 %d, p99 %d, max %d\n", $label, $p['p50'], $p['p95'], $p['p99'], $p['max']);
		}
	}

	$cuts = array(
	    'spike' => array('volume_spike (a host sent a lot more than usual)', array_map(function ($x) {
		return $x * FG_TUNE_MIB;
	}, array(10, 25, 50, 100, 250, 500, 1000)), array(3, 5, 8, 10), $cur[0], $cur[1], function ($v) {
		return sprintf('%.0f MiB', $v / FG_TUNE_MIB);
	}, 'SPIKE_MIN_BYTES', 'SPIKE_FACTOR'),
	    'fanout' => array('destination_fanout (a host contacted many more destinations than usual)', array(25, 50, 100, 200, 400, 800), array(3, 5, 8, 10), $cur[2], $cur[3], function ($v) {
		return (string)$v;
	}, 'FANOUT_MIN', 'FANOUT_FACTOR'),
	);
	foreach ($cuts as $rule => $c) {
		list($title, $mins, $factors, $curMin, $curFactor, $fmt, $nameMin, $nameFactor) = $c;
		echo "\n== $title\n";
		$grid = fg_tune_grid($prep, $rule, $mins, $factors, $span);
		printf("  %-14s %-8s %-8s %s\n", 'minimum', 'factor', 'alerts', 'per day');
		foreach ($grid as $g) {
			printf("  %-14s x%-7d %-8d %.2f%s\n", $fmt($g[0]), $g[1], $g[2], $g[3], ($g[0] === $curMin && $g[1] === $curFactor) ? '   <- current setting' : '');
		}
		$cu = $rule === 'spike' ? fg_tune_replay($prep, $curMin, $curFactor, PHP_INT_MAX, 1)['spike'] : fg_tune_replay($prep, PHP_INT_MAX, 1, $curMin, $curFactor)['fanout'];
		printf("  current setting (%s >= %s, %s x%d): %d alert(s) in this history = %.2f per day\n", $nameMin, $fmt($curMin), $nameFactor, $curFactor, count($cu), count($cu) / $span);
		$pick = fg_tune_pick($grid, $target);
		if ($pick) {
			printf("  SUGGESTION: %s = %s, %s = %d  (%d alerts, %.2f per day)\n", $nameMin, $rule === 'spike' ? (int)$pick[0] . ' (' . $fmt($pick[0]) . ')' : $pick[0], $nameFactor, $pick[1], $pick[2], $pick[3]);
		} else {
			echo "  SUGGESTION: no candidate in the grid stays within the target; keep the current setting and look at the events below.\n";
		}
		usort($cu, function ($a, $b) {
			return $b[2] <=> $a[2];
		});
		foreach (array_slice($cu, 0, 5) as $e) {
			printf("    would fire now: %s at %s UTC: %s (previous average %s)\n", $e[0], gmdate('Y-m-d H:00', $e[1]), $fmt($e[2]), $fmt((int)$e[3]));
		}
	}
	echo "\nNothing was changed. Edit /usr/local/pkg/flowguard/detection.inc by hand to adopt a suggestion, then restart flowguardd.\n";
	return 0;
}

if (PHP_SAPI === 'cli' && isset($argv[0]) && realpath($argv[0]) === __FILE__) {
	exit(fg_tune_main($argv));
}
