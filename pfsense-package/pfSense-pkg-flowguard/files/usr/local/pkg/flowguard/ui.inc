<?php
/*
 * ui.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Small, pure helpers shared by the WebGUI pages and the dashboard widget:
 * output escaping, number formatting, strict request-parameter parsing, CSV
 * cell hardening, a dependency-free SVG chart, and the collector status
 * summary. Nothing here calls a pfSense function, so all of it is unit tested.
 *
 * Output rule (SEC-IN-05): every dynamic value reaching HTML goes through
 * fg_h(). Request parameters are never echoed unless parsed by the fg_*_param
 * functions below.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');

function fg_h($v) {
	return htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function fg_bytes($n) {
	if ($n === null) {
		return 'Unknown';
	}
	$n = (float)$n;
	$units = array('B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB');
	$i = 0;
	while ($n >= 1024 && $i < count($units) - 1) {
		$n /= 1024;
		$i++;
	}
	return ($i === 0 ? (string)(int)$n : number_format($n, $n >= 100 ? 0 : ($n >= 10 ? 1 : 2))) . ' ' . $units[$i];
}

function fg_num($n) {
	return $n === null ? 'Unknown' : number_format((float)$n, 0, '.', ',');
}

/**
 * Epoch milliseconds -> "2026-11-28 19:15:03 +07" in the firewall's own timezone
 * (System > General Setup > Timezone, which pfSense gives to PHP). The zone
 * abbreviation is printed so nobody has to guess which clock they are reading.
 * Stored values stay UTC epoch milliseconds; only the display changes.
 */
function fg_time($ms) {
	if ($ms === null || $ms === '') {
		return 'Unknown';
	}
	return date('Y-m-d H:i:s T', intdiv((int)$ms, 1000));
}

function fg_age($ms, $nowMs) {
	if ($ms === null) {
		return 'never';
	}
	$s = max(0, intdiv($nowMs - (int)$ms, 1000));
	if ($s < 90) {
		return $s . ' s ago';
	}
	if ($s < 5400) {
		return intdiv($s, 60) . ' min ago';
	}
	if ($s < 172800) {
		return intdiv($s, 3600) . ' h ago';
	}
	return intdiv($s, 86400) . ' d ago';
}

function fg_proto_name($p) {
	$names = array(1 => 'ICMP', 6 => 'TCP', 17 => 'UDP', 58 => 'ICMPv6', 47 => 'GRE', 50 => 'ESP');
	return isset($names[(int)$p]) ? $names[(int)$p] : (string)(int)$p;
}

/** Selectable time ranges: key => seconds. */
function fg_ranges() {
	return array('1h' => 3600, '6h' => 21600, '24h' => 86400, '7d' => 604800, '30d' => 2592000, '90d' => 7776000);
}

function fg_range_param($v, $default = '24h') {
	$r = fg_ranges();
	return (is_string($v) && isset($r[$v])) ? $v : $default;
}

/** Whole number in [min,max], else the default. Never echoes the input. */
function fg_int_param($v, $min, $max, $default) {
	if ((!is_string($v) && !is_int($v)) || !preg_match('/\A[0-9]{1,12}\z/', (string)$v)) {
		return $default;
	}
	$n = (int)$v;
	return ($n < $min || $n > $max) ? $default : $n;
}

/** A valid IP address (canonical text) or null. */
function fg_ip_param($v) {
	if (!is_string($v)) {
		return null;
	}
	return FlowGuardNet::canonical($v);
}

/** One of the allowed strings, else the default. */
function fg_enum_param($v, array $allowed, $default) {
	return (is_string($v) && in_array($v, $allowed, true)) ? $v : $default;
}

/** Make a CSV cell safe against spreadsheet formula injection and quoting. */
function fg_csv_cell($v) {
	$s = (string)$v;
	if ($s !== '' && strpos("=+-@\t\r", $s[0]) !== false) {
		$s = "'" . $s;
	}
	return '"' . str_replace('"', '""', $s) . '"';
}

function fg_csv_line(array $cells) {
	return implode(',', array_map('fg_csv_cell', $cells)) . "\r\n";
}

/**
 * Inline SVG stacked bars (sent / received per hour). No script, no external
 * asset. $series: rows with hour_ts, sent, recv.
 */
function fg_svg_bars(array $series, $w = 600, $h = 90) {
	$w = (int)$w;
	$h = (int)$h;
	if (!$series) {
		return '<svg xmlns="http://www.w3.org/2000/svg" width="' . $w . '" height="' . $h . '" role="img" aria-label="No data"></svg>';
	}
	$max = 1;
	foreach ($series as $r) {
		$max = max($max, (int)$r['sent'] + (int)$r['recv']);
	}
	$n = count($series);
	$bw = max(2, intdiv($w, max(1, $n)) - 1);
	$svg = '<svg xmlns="http://www.w3.org/2000/svg" width="' . $w . '" height="' . $h . '" role="img" aria-label="Traffic per hour">';
	$x = 0;
	foreach ($series as $r) {
		$sh = (int)round(((int)$r['sent'] / $max) * ($h - 4));
		$rh = (int)round(((int)$r['recv'] / $max) * ($h - 4));
		$title = fg_h(date('Y-m-d H:00 T', (int)$r['hour_ts'])) . ': sent ' . fg_h(fg_bytes($r['sent'])) .
		    ', received ' . fg_h(fg_bytes($r['recv']));
		$svg .= '<g><title>' . $title . '</title>' .
		    '<rect x="' . $x . '" y="' . ($h - $rh - $sh) . '" width="' . $bw . '" height="' . $sh . '" fill="#d9534f"/>' .
		    '<rect x="' . $x . '" y="' . ($h - $rh) . '" width="' . $bw . '" height="' . $rh . '" fill="#337ab7"/></g>';
		$x += $bw + 1;
	}
	return $svg . '</svg>';
}

/**
 * Collector status for the widget and the Status page, from system_health rows.
 * A row older than 45 s means the daemon is not reporting: status 'down'.
 * Returns array(state, detail, collector(array|null), storage(array|null)).
 */
function fg_collector_status(array $healthRows, $nowMs, $daemonRunning) {
	$by = array();
	foreach ($healthRows as $r) {
		$by[$r['component']] = $r;
	}
	$col = isset($by['collector']) ? $by['collector'] : null;
	$sto = isset($by['storage']) ? $by['storage'] : null;
	if (!$daemonRunning) {
		return array('down', 'flowguardd is not running', $col, $sto);
	}
	if ($col === null) {
		return array('degraded', 'flowguardd is running but has not reported yet', $col, $sto);
	}
	if ($nowMs - (int)$col['checked_at_ms'] > 45000) {
		return array('down', 'no report from flowguardd for ' . intdiv($nowMs - (int)$col['checked_at_ms'], 1000) . ' s', $col, $sto);
	}
	if ($col['status'] !== 'ok') {
		return array($col['status'], $col['detail'], $col, $sto);
	}
	if ($sto !== null && $sto['status'] !== 'ok') {
		return array($sto['status'], $sto['detail'], $col, $sto);
	}
	return array('ok', $col['detail'], $col, $sto);
}

function fg_state_class($state) {
	return $state === 'ok' ? 'success' : ($state === 'degraded' ? 'warning' : 'danger');
}
