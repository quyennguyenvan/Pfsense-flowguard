<?php
/* Minimal test harness: no third-party dependency (Rule 16). */

$GLOBALS['fg_pass'] = 0;
$GLOBALS['fg_fail'] = 0;

function t_ok($cond, $name, $detail = '') {
	if ($cond) {
		$GLOBALS['fg_pass']++;
		return;
	}
	$GLOBALS['fg_fail']++;
	fwrite(STDERR, "FAIL: {$name}" . ($detail !== '' ? " -- {$detail}" : '') . "\n");
}

function t_eq($actual, $expected, $name) {
	t_ok($actual === $expected, $name,
	    'expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
}

function t_finish($suite) {
	$p = $GLOBALS['fg_pass'];
	$f = $GLOBALS['fg_fail'];
	echo "{$suite}: {$p} passed, {$f} failed\n";
	exit($f === 0 ? 0 : 1);
}
