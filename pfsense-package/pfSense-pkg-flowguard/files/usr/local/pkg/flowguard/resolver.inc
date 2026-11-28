<?php
/*
 * resolver.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Learns MAC addresses and host names of LAN clients from data the firewall
 * already has (the ARP table and the ISC DHCP lease file). Parsing is pure and
 * tested offline; the file locations and the `arp -an` output format are
 * UNVERIFIED on pfSense CE 2.9.2 (staging test T13). Anything not learned stays
 * NULL and is shown as "Unknown" - never guessed.
 *
 * Kea DHCP lease files are not read in this version.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');

/** Parse `arp -an` output into ip => mac. Incomplete entries are skipped. */
function flowguard_parse_arp($text) {
	$out = array();
	foreach (preg_split('/\r?\n/', (string)$text) as $line) {
		if (preg_match('/\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\b/', $line, $m)) {
			if (FlowGuardNet::parse($m[1]) === null) {
				continue;
			}
			$mac = array();
			foreach (explode(':', strtolower($m[2])) as $o) {
				$mac[] = str_pad($o, 2, '0', STR_PAD_LEFT);
			}
			$out[$m[1]] = implode(':', $mac);
		}
	}
	return $out;
}

/** A host name is accepted only if it is a plain DNS label sequence. */
function flowguard_clean_hostname($h) {
	$h = trim((string)$h);
	if ($h === '' || strlen($h) > 63 || !preg_match('/\A[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?\z/', $h)) {
		return null;
	}
	return $h;
}

/**
 * Parse ISC dhcpd.leases: active leases only; the last block for an address wins.
 * Returns ip => array(mac, hostname).
 */
function flowguard_parse_dhcpd_leases($text) {
	$out = array();
	if (!preg_match_all('/lease\s+(\d{1,3}(?:\.\d{1,3}){3})\s*\{(.*?)\n\}/s', (string)$text, $blocks, PREG_SET_ORDER)) {
		return $out;
	}
	foreach ($blocks as $b) {
		$ip = $b[1];
		if (FlowGuardNet::parse($ip) === null) {
			continue;
		}
		$body = $b[2];
		if (!preg_match('/binding\s+state\s+active\s*;/', $body)) {
			unset($out[$ip]);
			continue;
		}
		$mac = null;
		if (preg_match('/hardware\s+ethernet\s+([0-9a-fA-F:]{11,17})\s*;/', $body, $m)) {
			$mac = strtolower($m[1]);
		}
		$host = null;
		if (preg_match('/client-hostname\s+"([^"]{1,80})"\s*;/', $body, $m)) {
			$host = flowguard_clean_hostname($m[1]);
		}
		$out[$ip] = array($mac, $host);
	}
	return $out;
}

/**
 * Combine ARP and DHCP knowledge for the given IPs: ip => array(mac|null, host|null).
 * DHCP names take precedence; the ARP MAC fills a missing MAC.
 */
function flowguard_identities(array $ips, array $arp, array $leases) {
	$out = array();
	foreach ($ips as $ip) {
		$mac = isset($arp[$ip]) ? $arp[$ip] : null;
		$host = null;
		if (isset($leases[$ip])) {
			if ($leases[$ip][0] !== null && $mac === null) {
				$mac = $leases[$ip][0];
			}
			$host = $leases[$ip][1];
		}
		if ($mac !== null || $host !== null) {
			$out[$ip] = array($mac, $host);
		}
	}
	return $out;
}

/** Run `arp -an` without a shell, with a hard time limit. Returns text or ''. */
function flowguard_read_arp_table() {
	if (!is_executable('/usr/sbin/arp')) {
		return '';
	}
	$p = @proc_open(array('/usr/sbin/arp', '-an'), array(1 => array('pipe', 'w'), 2 => array('file', '/dev/null', 'w')), $pipes);
	if (!is_resource($p)) {
		return '';
	}
	stream_set_blocking($pipes[1], false);
	$buf = '';
	$deadline = microtime(true) + 3.0;
	while (microtime(true) < $deadline && strlen($buf) < 2000000) {
		$chunk = fread($pipes[1], 65536);
		if ($chunk === false || ($chunk === '' && feof($pipes[1]))) {
			break;
		}
		if ($chunk === '') {
			usleep(20000);
		}
		$buf .= $chunk;
	}
	fclose($pipes[1]);
	$st = proc_get_status($p);
	if ($st['running']) {
		proc_terminate($p);
	}
	proc_close($p);
	return $buf;
}

function flowguard_read_dhcp_leases() {
	foreach (array('/var/dhcpd/var/db/dhcpd.leases') as $f) {
		if (is_readable($f) && filesize($f) < 20000000) {
			return (string)file_get_contents($f);
		}
	}
	return '';
}
