<?php
/*
 * burnin_report.php - turn a burnin.csv (from burnin_monitor.sh) into a PASS / FAIL verdict.
 *
 *   php burnin_report.php /root/flowguard-burnin/burnin.csv [--interval 60] [--max-db-mb 500] [--min-hours 24]
 *
 * Exit code: 0 = PASS (or PASS with warnings), 1 = FAIL, 2 = the file cannot be used.
 * Reads one file, changes nothing. The criteria are stated in the output and in docs/RELEASE_CHECKLIST.md;
 * a human still decides what to do about warnings. PASS here does NOT replace the staging tests T1-T20.
 *
 * Hard criteria (any failure = FAIL):
 *   coverage    at least 95% of the expected samples exist (the monitor itself kept running)
 *   duration    the run lasted at least --min-hours (default 24)
 *   alive       the daemon was running in at least 99% of the samples, and never restarted
 *   collecting  rows_written grew, and the health record was never older than 180 s while the daemon ran
 *   errors      write_errors never increased, the collector was never 'down'/'degraded'/'paused'
 *   memory      the daemon's resident memory never exceeded 100 MiB (php memory_limit is 128 MiB)
 *   cpu         average CPU of the daemon <= 10% of one core
 *   disk        the free space on /var/db never fell below 200 MiB
 * Warnings (reported, not failing): CPU p95 > 25%; memory grew > 20% between the first and last quarter
 * (possible leak); projected database size after 7 days above --max-db-mb; load average above 2.
 */

const FG_BURNIN_COLUMNS = array('epoch', 'time_utc', 'pid', 'rss_kb', 'cpu_pct', 'load1', 'db_bytes', 'wal_bytes', 'disk_free_kb',
    'collector_status', 'rows_written', 'write_errors', 'rows_dropped_paused', 'pending_legs', 'memory_bytes', 'storage_paused',
    'datagrams', 'health_age_s');

/** Parse the CSV text. Returns array of rows (assoc), or a string describing why it cannot be used. */
function fg_burnin_parse($text) {
	$lines = preg_split('/\r?\n/', trim((string)$text));
	if (count($lines) < 2) {
		return 'the file has no samples';
	}
	if (str_getcsv($lines[0]) !== FG_BURNIN_COLUMNS) {
		return 'unexpected header (was this file written by burnin_monitor.sh of the same version?)';
	}
	$rows = array();
	for ($i = 1; $i < count($lines); $i++) {
		if ($lines[$i] === '') {
			continue;
		}
		$f = str_getcsv($lines[$i]);
		if (count($f) !== count(FG_BURNIN_COLUMNS)) {
			continue; /* a line cut off by a power loss: skipped, and the coverage check will show it */
		}
		$rows[] = array_combine(FG_BURNIN_COLUMNS, $f);
	}
	if (count($rows) < 2) {
		return 'fewer than 2 usable samples';
	}
	return $rows;
}

function fg_burnin_num($v) {
	return ($v === 'NA' || $v === '' || !is_numeric($v)) ? null : (float)$v;
}

function fg_burnin_percentile(array $sorted, $p) {
	if (!$sorted) {
		return null;
	}
	$i = (int)ceil($p / 100 * count($sorted)) - 1;
	return $sorted[max(0, min(count($sorted) - 1, $i))];
}

/**
 * @return array('verdict' => 'PASS'|'PASS with warnings'|'FAIL', 'checks' => list of array(level, name, text), 'facts' => array)
 */
function fg_burnin_evaluate(array $rows, array $opt) {
	$interval = max(5, (int)$opt['interval']);
	$maxDbMb = (float)$opt['max_db_mb'];
	$minHours = (float)$opt['min_hours'];
	$checks = array();
	$add = function ($level, $name, $text) use (&$checks) {
		$checks[] = array($level, $name, $text);
	};
	$n = count($rows);
	$t0 = (int)$rows[0]['epoch'];
	$t1 = (int)$rows[$n - 1]['epoch'];
	$span = max(1, $t1 - $t0);
	$hours = $span / 3600;
	$expected = (int)floor($span / $interval) + 1;
	$cover = min(1.0, $n / max(1, $expected));

	$add($cover >= 0.95 ? 'PASS' : 'FAIL', 'coverage', sprintf('%d samples of about %d expected (%.1f%%)', $n, $expected, $cover * 100));
	$add($hours >= $minHours ? 'PASS' : 'FAIL', 'duration', sprintf('%.1f hours (need at least %.1f)', $hours, $minHours));

	/* alive / restarts */
	$running = 0;
	$restarts = 0;
	$lastPid = null;
	foreach ($rows as $r) {
		if ($r['pid'] !== 'NA') {
			$running++;
			if ($lastPid !== null && $r['pid'] !== $lastPid) {
				$restarts++;
			}
			$lastPid = $r['pid'];
		}
	}
	$add($running / $n >= 0.99 ? 'PASS' : 'FAIL', 'alive', sprintf('daemon running in %.2f%% of the samples', $running / $n * 100));
	$add($restarts === 0 ? 'PASS' : 'FAIL', 'restarts', $restarts === 0 ? 'no restart' : $restarts . ' restart(s): the process id changed (see events.log)');

	/* collecting */
	$rw = array_values(array_filter(array_map(function ($r) {
		return fg_burnin_num($r['rows_written']);
	}, $rows), function ($v) {
		return $v !== null;
	}));
	$grew = count($rw) >= 2 && end($rw) > $rw[0];
	$dg = array_values(array_filter(array_map(function ($r) {
		return fg_burnin_num($r['datagrams']);
	}, $rows), function ($v) {
		return $v !== null;
	}));
	$add($grew ? 'PASS' : 'FAIL', 'collecting', $rw ? sprintf('rows written %d -> %d, datagrams %d -> %d', $rw[0], end($rw), $dg ? $dg[0] : 0, $dg ? end($dg) : 0)
	    : 'no health data was ever read (is the database path right?)');
	$stale = 0;
	foreach ($rows as $r) {
		$a = fg_burnin_num($r['health_age_s']);
		if ($r['pid'] !== 'NA' && ($a === null || $a > 180)) {
			$stale++;
		}
	}
	$add($stale === 0 ? 'PASS' : 'FAIL', 'health fresh', $stale === 0 ? 'the health record was never older than 180 s' : $stale . ' sample(s) with a missing or stale health record while the daemon ran');

	/* errors */
	$we = array_values(array_filter(array_map(function ($r) {
		return fg_burnin_num($r['write_errors']);
	}, $rows), function ($v) {
		return $v !== null;
	}));
	$weGrew = $we && end($we) > $we[0];
	$bad = 0;
	foreach ($rows as $r) {
		if ($r['pid'] !== 'NA' && $r['collector_status'] !== 'ok') {
			$bad++;
		}
		if ($r['storage_paused'] === '1') {
			$bad++;
		}
	}
	$add(!$weGrew ? 'PASS' : 'FAIL', 'write errors', $we ? sprintf('write_errors %d -> %d', $we[0], end($we)) : 'no data');
	$add($bad === 0 ? 'PASS' : 'FAIL', 'status', $bad === 0 ? 'collector always ok, writes never paused' : $bad . ' sample(s) with a collector status other than ok, or writes paused');

	/* memory */
	$rss = array();
	foreach ($rows as $r) {
		$v = fg_burnin_num($r['rss_kb']);
		if ($v !== null) {
			$rss[] = $v;
		}
	}
	if ($rss) {
		$maxMib = max($rss) / 1024;
		$add($maxMib <= 100 ? 'PASS' : 'FAIL', 'memory', sprintf('peak resident memory %.1f MiB (limit 100)', $maxMib));
		$q = max(1, (int)floor(count($rss) / 4));
		$first = array_sum(array_slice($rss, 0, $q)) / $q;
		$last = array_sum(array_slice($rss, -$q)) / $q;
		$growth = $first > 0 ? ($last - $first) / $first : 0;
		if ($growth > 0.20) {
			$add('WARN', 'memory trend', sprintf('resident memory grew %.0f%% between the first and last quarter (%.1f -> %.1f MiB): possible leak, investigate', $growth * 100, $first / 1024, $last / 1024));
		}
	} else {
		$add('FAIL', 'memory', 'no process data (the daemon was never found)');
	}

	/* cpu */
	$cpu = array();
	foreach ($rows as $r) {
		$v = fg_burnin_num($r['cpu_pct']);
		if ($v !== null) {
			$cpu[] = $v;
		}
	}
	if ($cpu) {
		$avg = array_sum($cpu) / count($cpu);
		sort($cpu);
		$p95 = fg_burnin_percentile($cpu, 95);
		$add($avg <= 10 ? 'PASS' : 'FAIL', 'cpu', sprintf('average %.2f%%, p95 %.2f%%, max %.2f%% of one core (limit: average 10)', $avg, $p95, max($cpu)));
		if ($p95 > 25) {
			$add('WARN', 'cpu peaks', sprintf('p95 CPU is %.1f%% (above 25%%): look at what runs at those times (maintenance, reports)', $p95));
		}
	}

	/* disk */
	$free = array();
	foreach ($rows as $r) {
		$v = fg_burnin_num($r['disk_free_kb']);
		if ($v !== null) {
			$free[] = $v;
		}
	}
	if ($free) {
		$minMib = min($free) / 1024;
		$add($minMib >= 200 ? 'PASS' : 'FAIL', 'disk', sprintf('lowest free space %.0f MiB (need 200)', $minMib));
	}

	/* database growth: informational + one warning */
	$db = array();
	foreach ($rows as $r) {
		$v = fg_burnin_num($r['db_bytes']);
		$w = fg_burnin_num($r['wal_bytes']);
		if ($v !== null) {
			$db[] = array((int)$r['epoch'], $v + (float)$w);
		}
	}
	$growthMibPerHour = null;
	$projected = null;
	if (count($db) >= 2 && $hours > 0) {
		$growthMibPerHour = (end($db)[1] - $db[0][1]) / 1048576 / $hours;
		$projected = end($db)[1] / 1048576 + $growthMibPerHour * (7 * 24 - $hours);
		$add('INFO', 'database', sprintf('%.1f MiB now, growth %.2f MiB/hour; naive projection after 7 days: %.0f MiB (cap %.0f). Retention and the size cap bound the real size.', end($db)[1] / 1048576, $growthMibPerHour, $projected, $maxDbMb));
		if ($projected > $maxDbMb) {
			$add('WARN', 'database size', sprintf('the naive 7-day projection (%.0f MiB) is above the configured cap (%.0f MiB): check retention/aggregation settings and that the cap pauses writes safely', $projected, $maxDbMb));
		}
	}
	$loads = array();
	foreach ($rows as $r) {
		$v = fg_burnin_num($r['load1']);
		if ($v !== null) {
			$loads[] = $v;
		}
	}
	if ($loads && max($loads) > 2) {
		$add('WARN', 'load', sprintf('1-minute load average peaked at %.2f', max($loads)));
	}

	$fail = false;
	$warn = false;
	foreach ($checks as $c) {
		$fail = $fail || $c[0] === 'FAIL';
		$warn = $warn || $c[0] === 'WARN';
	}
	return array('verdict' => $fail ? 'FAIL' : ($warn ? 'PASS with warnings' : 'PASS'), 'checks' => $checks,
	    'facts' => array('samples' => $n, 'hours' => $hours, 'growth_mib_per_hour' => $growthMibPerHour));
}

function fg_burnin_main(array $argv) {
	$opt = array('interval' => 60, 'max_db_mb' => 500, 'min_hours' => 24);
	$file = null;
	for ($i = 1; $i < count($argv); $i++) {
		$a = $argv[$i];
		if ($a === '--interval' || $a === '--max-db-mb' || $a === '--min-hours') {
			$k = str_replace('-', '_', substr($a, 2));
			if (!isset($argv[$i + 1]) || !is_numeric($argv[$i + 1]) || $argv[$i + 1] <= 0) {
				fwrite(STDERR, "$a needs a positive number\n");
				return 2;
			}
			$opt[$k] = $argv[++$i] + 0;
		} elseif ($file === null && $a[0] !== '-') {
			$file = $a;
		} else {
			fwrite(STDERR, "usage: php burnin_report.php burnin.csv [--interval S] [--max-db-mb N] [--min-hours H]\n");
			return 2;
		}
	}
	if ($file === null || !is_readable($file)) {
		fwrite(STDERR, "cannot read the csv file\n");
		return 2;
	}
	$rows = fg_burnin_parse(file_get_contents($file));
	if (is_string($rows)) {
		fwrite(STDERR, "cannot use $file: $rows\n");
		return 2;
	}
	$r = fg_burnin_evaluate($rows, $opt);
	echo "FlowGuard burn-in report\n";
	echo "  file    : $file\n";
	printf("  samples : %d over %.1f hours\n\n", $r['facts']['samples'], $r['facts']['hours']);
	foreach ($r['checks'] as $c) {
		printf("  [%-4s] %-14s %s\n", $c[0], $c[1], $c[2]);
	}
	echo "\nVERDICT: {$r['verdict']}\n";
	if ($r['verdict'] !== 'FAIL') {
		echo "This only covers resource use and health over time. It does not replace the staging tests T1-T20.\n";
	}
	return $r['verdict'] === 'FAIL' ? 1 : 0;
}

if (PHP_SAPI === 'cli' && isset($argv[0]) && realpath($argv[0]) === __FILE__) {
	exit(fg_burnin_main($argv));
}
