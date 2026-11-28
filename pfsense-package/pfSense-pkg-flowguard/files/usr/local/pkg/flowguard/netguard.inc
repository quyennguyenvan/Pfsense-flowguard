<?php
/*
 * netguard.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * The one place that decides whether the firewall may make an outbound HTTPS
 * request to a URL (SSRF guard). Used by the RDAP client, the GeoIP downloader
 * and the AbuseIPDB client. A URL is acceptable only if:
 *  - it is https, port 443 (or none), no credentials, no control characters;
 *  - the host is a DNS name (never an IP literal, decimal or hex form);
 *  - if a host allowlist is given, the host is on it (exact match);
 *  - every address the name resolves to is public (private, CGNAT, loopback,
 *    link-local, multicast, reserved are refused, so a poisoned list or a hostile
 *    redirect cannot aim the firewall at its own LAN or at cloud metadata).
 * DNS is injected (callable host => list of address strings) so tests need no network.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');

final class FlowGuardUrlGuard {
	/** @var callable */
	private $resolve;
	private $allowed;

	public function __construct($resolve, array $allowedHosts = null) {
		$this->resolve = $resolve;
		$this->allowed = $allowedHosts;
	}

	/** Why a URL may not be fetched, or null if it is acceptable. */
	public function problem($url) {
		if (!is_string($url) || strlen($url) > 2048 || preg_match('/[\x00-\x20\x7f]/', $url)) {
			return 'invalid URL';
		}
		$p = parse_url($url);
		if (!is_array($p) || !isset($p['scheme'], $p['host'])) {
			return 'invalid URL';
		}
		if (strtolower($p['scheme']) !== 'https') {
			return 'only https is allowed';
		}
		if (isset($p['user']) || isset($p['pass'])) {
			return 'credentials in a URL are not allowed';
		}
		if (isset($p['port']) && (int)$p['port'] !== 443) {
			return 'only port 443 is allowed';
		}
		$host = strtolower($p['host']);
		if (!preg_match('/\A[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\z/', $host) || strpos($host, '..') !== false) {
			return 'invalid host name';
		}
		if (filter_var($host, FILTER_VALIDATE_IP) !== false || preg_match('/\A[0-9.]+\z/', $host)) {
			return 'an IP address is not allowed as a host';
		}
		if ($this->allowed !== null && !in_array($host, $this->allowed, true)) {
			return 'host is not on the allowlist';
		}
		$ips = call_user_func($this->resolve, $host);
		if (!is_array($ips) || !$ips) {
			return 'the host name does not resolve';
		}
		foreach ($ips as $ip) {
			$pk = FlowGuardNet::parse($ip);
			if ($pk === null || FlowGuardNet::classify($pk) !== FlowGuardNet::PUBLIC_) {
				return 'the host resolves to a non-public address';
			}
		}
		return null;
	}
}
