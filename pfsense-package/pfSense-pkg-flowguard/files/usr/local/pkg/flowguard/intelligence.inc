<?php
/*
 * intelligence.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Who owns an Internet address: RDAP (RFC 7480-7484, RFC 9224) looked up on
 * demand. The registry that holds an address is found with IANA's official
 * bootstrap files (data.iana.org/rdap/ipv4.json, ipv6.json), then that
 * registry's RDAP server is asked about the single address.
 *
 * What the answer means, and does not mean (shown in the GUI too):
 *  - it names the organisation and country the registry has on file for the
 *    address block. It is NOT a measured physical location: a company can hold
 *    a block registered in one country and use it in another;
 *  - some registries (ARIN) often give no country at all; then it is "Unknown".
 *
 * Privacy / safety:
 *  - nothing is looked up unless the administrator presses a button; the only
 *    data sent is the one public address being asked about;
 *  - only PUBLIC addresses are accepted (FlowGuardNet::classify);
 *  - requests go out over HTTPS with certificate verification; redirects are
 *    followed by hand (3 at most) and every URL must be https, port 443, a host
 *    name (not an IP literal) that resolves only to public addresses; this
 *    stops a poisoned bootstrap file or a hostile redirect from steering the
 *    firewall at its own LAN (SSRF);
 *  - a response larger than 256 KiB is refused; every string taken from a
 *    response is stripped of control characters and truncated before storage.
 *
 * The network access is injected (callables) so the whole module is tested
 * offline with canned registry answers. Whether the firewall's own PHP can make
 * HTTPS requests (openssl, allow_url_fopen, CA bundle) is unverified: staging T16.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
require_once('/usr/local/pkg/flowguard/netguard.inc');

final class FlowGuardRdap {
	const BOOTSTRAP_V4 = 'https://data.iana.org/rdap/ipv4.json';
	const BOOTSTRAP_V6 = 'https://data.iana.org/rdap/ipv6.json';
	const MAX_BYTES = 262144;
	const MAX_REDIRECTS = 3;
	const BOOTSTRAP_TTL = 604800;	/* 7 days */
	const TIMEOUT = 6;

	/** @var callable function (string $url): array|null  [status, headers(lowercase name => value), body] */
	private $http;
	/** @var callable function (string $host): array  list of IP strings */
	private $resolve;
	private $cacheDir;
	private $now;

	public function __construct($http, $resolve, $cacheDir, $now = null) {
		$this->http = $http;
		$this->resolve = $resolve;
		$this->cacheDir = rtrim($cacheDir, '/');
		$this->now = $now;
	}

	private function time() {
		return $this->now === null ? time() : call_user_func($this->now);
	}

	/* ----------------------------------------------------------- public API */

	/**
	 * Look up one address. Always returns an array with 'status':
	 * ok | unavailable (the registry has no record) | error (could not ask).
	 */
	public function lookup($ip) {
		$packed = FlowGuardNet::parse($ip);
		if ($packed === null) {
			return self::fail('error', 'Not a valid IP address.');
		}
		$ip = FlowGuardNet::text($packed);
		if (FlowGuardNet::classify($packed) !== FlowGuardNet::PUBLIC_) {
			return self::fail('error', 'Only public addresses are looked up.');
		}
		$v6 = strlen($packed) === 16;
		$base = $this->serviceFor($packed, $v6, $err);
		if ($base === null) {
			return self::fail('error', $err);
		}
		$url = rtrim($base, '/') . '/ip/' . $ip;
		list($status, $body, $server) = $this->fetchGuarded($url, $err);
		if ($status === null) {
			return self::fail('error', $err);
		}
		if ($status === 404) {
			return array_merge(self::fail('unavailable', 'The registry has no record for this address.'), array('server' => $server));
		}
		if ($status === 429) {
			return self::fail('error', 'The registry is rate limiting requests; try again later.');
		}
		if ($status !== 200) {
			return self::fail('error', 'The registry answered with HTTP ' . (int)$status . '.');
		}
		if (strlen($body) > self::MAX_BYTES) {
			return self::fail('error', 'The registry answer is too large.');
		}
		$j = json_decode($body, true, 12);
		if (!is_array($j) || !isset($j['objectClassName']) || $j['objectClassName'] !== 'ip network') {
			return self::fail('error', 'The registry answer was not an RDAP IP network record.');
		}
		return self::parseNetwork($j, $server);
	}

	private static function fail($status, $msg) {
		return array('status' => $status, 'message' => $msg);
	}

	/* ------------------------------------------------------------ bootstrap */

	/** RDAP base URL of the registry responsible for $packed, or null with $err set. */
	private function serviceFor($packed, $v6, &$err) {
		$boot = $this->bootstrap($v6, $err);
		if ($boot === null) {
			return null;
		}
		$best = null;
		$bestLen = -1;
		foreach ($boot['services'] as $svc) {
			if (!is_array($svc) || count($svc) < 2 || !is_array($svc[0]) || !is_array($svc[1])) {
				continue;
			}
			foreach ($svc[0] as $cidr) {
				if (!is_string($cidr)) {
					continue;
				}
				$n = FlowGuardNet::parseCidr($cidr);
				if ($n === null) {
					continue;
				}
				list($base, $prefix) = $n;
				if (strlen($base) === strlen($packed) && FlowGuardNet::inNet($packed, $base, $prefix) && $prefix > $bestLen) {
					$url = null;
					foreach ($svc[1] as $u) {
						if (is_string($u) && strncmp($u, 'https://', 8) === 0) {
							$url = $u;
							break;
						}
					}
					if ($url !== null) {
						$best = $url;
						$bestLen = $prefix;
					}
				}
			}
		}
		if ($best === null) {
			$err = 'No RDAP service is registered for this address range.';
		}
		return $best;
	}

	private function bootstrap($v6, &$err) {
		$file = $this->cacheDir . '/rdap_' . ($v6 ? 'ipv6' : 'ipv4') . '.json';
		$stale = null;
		if (is_file($file)) {
			$j = json_decode((string)@file_get_contents($file), true, 12);
			if (self::validBootstrap($j)) {
				$stale = $j;
				if ($this->time() - (int)@filemtime($file) < self::BOOTSTRAP_TTL) {
					return $j;
				}
			}
		}
		list($status, $body) = $this->fetchGuarded($v6 ? self::BOOTSTRAP_V6 : self::BOOTSTRAP_V4, $e);
		if ($status === 200 && strlen($body) <= self::MAX_BYTES) {
			$j = json_decode($body, true, 12);
			if (self::validBootstrap($j)) {
				$this->writeCache($file, $body);
				return $j;
			}
		}
		if ($stale !== null) {
			return $stale;	/* an old copy of IANA's list is better than none */
		}
		$err = 'Could not load the IANA RDAP bootstrap list' . ($e ? ': ' . $e : '.');
		return null;
	}

	private static function validBootstrap($j) {
		return is_array($j) && isset($j['services']) && is_array($j['services']) && count($j['services']) > 0;
	}

	private function writeCache($file, $body) {
		if (!is_dir($this->cacheDir) && !@mkdir($this->cacheDir, 0700, true) && !is_dir($this->cacheDir)) {
			return;
		}
		$tmp = $file . '.tmp';
		$old = umask(0077);
		if (@file_put_contents($tmp, $body) !== false) {
			@chmod($tmp, 0600);
			@rename($tmp, $file);
		}
		umask($old);
	}

	/* --------------------------------------------------------------- fetching */

	/** Why a URL may not be fetched, or null if it is acceptable (see netguard.inc). */
	public function urlProblem($url) {
		$g = new FlowGuardUrlGuard($this->resolve);
		return $g->problem($url);
	}

	/** GET with manual, checked redirects. Returns array(status|null, body, host); sets $err on failure. */
	private function fetchGuarded($url, &$err = null) {
		$err = '';
		$deadline = microtime(true) + 25;
		for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
			$bad = $this->urlProblem($url);
			if ($bad !== null) {
				$err = 'Refused URL (' . $bad . ').';
				return array(null, '', '');
			}
			if (microtime(true) > $deadline) {
				$err = 'Timed out.';
				return array(null, '', '');
			}
			$host = strtolower(parse_url($url, PHP_URL_HOST));
			$r = call_user_func($this->http, $url);
			if (!is_array($r) || !isset($r[0])) {
				$err = 'The request failed (no HTTPS connection to ' . $host . ').';
				return array(null, '', $host);
			}
			$status = (int)$r[0];
			$headers = isset($r[1]) && is_array($r[1]) ? $r[1] : array();
			$body = isset($r[2]) ? (string)$r[2] : '';
			if (in_array($status, array(301, 302, 303, 307, 308), true)) {
				if (empty($headers['location']) || !is_string($headers['location'])) {
					$err = 'Redirect without a Location header.';
					return array(null, '', $host);
				}
				$url = self::absoluteUrl($url, $headers['location']);
				continue;
			}
			return array($status, $body, $host);
		}
		$err = 'Too many redirects.';
		return array(null, '', '');
	}

	private static function absoluteUrl($base, $loc) {
		if (preg_match('#\A[a-z][a-z0-9+.-]*://#i', $loc)) {
			return $loc;
		}
		$p = parse_url($base);
		if (!is_array($p) || !isset($p['scheme'], $p['host'])) {
			return $loc;
		}
		if (isset($loc[0]) && $loc[0] === '/') {
			return $p['scheme'] . '://' . $p['host'] . $loc;
		}
		$dir = isset($p['path']) ? preg_replace('#/[^/]*\z#', '/', $p['path']) : '/';
		return $p['scheme'] . '://' . $p['host'] . $dir . $loc;
	}

	/* ----------------------------------------------------------------- parsing */

	private static function clean($v, $max = 120) {
		if (!is_string($v)) {
			return '';
		}
		$v = preg_replace('/[\x00-\x1f\x7f]+/', ' ', $v);
		$v = trim(preg_replace('/\s+/', ' ', $v));
		return function_exists('mb_substr') ? mb_substr($v, 0, $max, 'UTF-8') : substr($v, 0, $max);
	}

	private static function countryValue($v) {
		$v = self::clean($v, 60);
		if ($v === '') {
			return '';
		}
		if (preg_match('/\A[A-Za-z]{2}\z/', $v)) {
			return strtoupper($v);
		}
		return $v;
	}

	private static function registryName($host) {
		$map = array('arin' => 'ARIN', 'ripe' => 'RIPE NCC', 'apnic' => 'APNIC', 'lacnic' => 'LACNIC', 'afrinic' => 'AFRINIC');
		foreach ($map as $k => $name) {
			if (strpos($host, $k) !== false) {
				return $name;
			}
		}
		return self::clean($host, 80);
	}

	/** vCard property list -> array(name => array(params, value)) (first occurrence). */
	private static function vcard($entity) {
		$out = array();
		if (isset($entity['vcardArray'][1]) && is_array($entity['vcardArray'][1])) {
			foreach ($entity['vcardArray'][1] as $prop) {
				if (is_array($prop) && isset($prop[0]) && is_string($prop[0]) && !isset($out[$prop[0]])) {
					$out[$prop[0]] = array(isset($prop[1]) && is_array($prop[1]) ? $prop[1] : array(), isset($prop[3]) ? $prop[3] : null);
				}
			}
		}
		return $out;
	}

	private static function walkEntities($j, $depth = 0) {
		$list = array();
		if ($depth > 3 || !isset($j['entities']) || !is_array($j['entities'])) {
			return $list;
		}
		foreach ($j['entities'] as $e) {
			if (is_array($e)) {
				$list[] = $e;
				$list = array_merge($list, self::walkEntities($e, $depth + 1));
			}
		}
		return $list;
	}

	/** Turn an RDAP "ip network" object into the fields FlowGuard stores and shows. */
	public static function parseNetwork(array $j, $serverHost) {
		$r = array('status' => 'ok', 'server' => self::clean($serverHost, 80), 'registry' => self::registryName($serverHost),
		    'name' => self::clean(isset($j['name']) ? $j['name'] : '', 100),
		    'handle' => self::clean(isset($j['handle']) ? $j['handle'] : '', 80),
		    'type' => self::clean(isset($j['type']) ? $j['type'] : '', 60),
		    'country' => '', 'region' => '', 'organization' => '', 'network_range' => '', 'abuse_contact' => '');

		if (isset($j['country'])) {
			$r['country'] = self::countryValue($j['country']);
		}

		if (isset($j['cidr0_cidrs']) && is_array($j['cidr0_cidrs'])) {
			$cidrs = array();
			foreach (array_slice($j['cidr0_cidrs'], 0, 6) as $c) {
				if (is_array($c) && isset($c['length']) && is_int($c['length'])) {
					$prefix = isset($c['v4prefix']) ? $c['v4prefix'] : (isset($c['v6prefix']) ? $c['v6prefix'] : null);
					if (is_string($prefix) && FlowGuardNet::parse($prefix) !== null) {
						$cidrs[] = $prefix . '/' . $c['length'];
					}
				}
			}
			$r['network_range'] = implode(', ', $cidrs);
		}
		if ($r['network_range'] === '' && isset($j['startAddress'], $j['endAddress'])
		    && FlowGuardNet::parse($j['startAddress']) !== null && FlowGuardNet::parse($j['endAddress']) !== null) {
			$r['network_range'] = $j['startAddress'] . ' - ' . $j['endAddress'];
		}

		$entities = self::walkEntities($j);
		$orgRole = array();
		foreach ($entities as $e) {
			$roles = isset($e['roles']) && is_array($e['roles']) ? $e['roles'] : array();
			$vc = self::vcard($e);
			$fn = isset($vc['fn'][1]) && is_string($vc['fn'][1]) ? self::clean($vc['fn'][1], 120) : '';
			if (in_array('registrant', $roles, true) && $fn !== '' && $r['organization'] === '') {
				$r['organization'] = $fn;
			}
			if ($fn !== '' && !isset($orgRole['any'])) {
				$orgRole['any'] = $fn;
			}
			if (in_array('abuse', $roles, true) && $r['abuse_contact'] === '' && isset($vc['email'][1]) && is_string($vc['email'][1])) {
				$mail = self::clean($vc['email'][1], 120);
				if (filter_var($mail, FILTER_VALIDATE_EMAIL) !== false) {
					$r['abuse_contact'] = $mail;
				}
			}
			/* registrant address: structured value first, else the last line of the label */
			if (isset($vc['adr']) && (in_array('registrant', $roles, true) || $r['country'] === '')) {
				$val = is_array($vc['adr'][1]) ? $vc['adr'][1] : array();
				$cc = isset($val[6]) ? self::countryValue($val[6]) : '';
				$region = isset($val[4]) ? self::clean($val[4], 60) : '';
				if ($cc === '' && isset($vc['adr'][0]['label']) && is_string($vc['adr'][0]['label'])) {
					$lines = array_values(array_filter(array_map('trim', preg_split('/\R/', $vc['adr'][0]['label']))));
					if ($lines) {
						$last = self::countryValue(end($lines));
						if ($last !== '' && strlen($last) <= 40 && !preg_match('/\d/', $last)) {
							$cc = $last;
						}
					}
				}
				if ($r['country'] === '' && $cc !== '') {
					$r['country'] = $cc;
				}
				if ($r['region'] === '' && $region !== '') {
					$r['region'] = $region;
				}
			}
		}
		if ($r['organization'] === '') {
			$r['organization'] = isset($orgRole['any']) ? $orgRole['any'] : $r['name'];
		}
		return $r;
	}

	/* ---------------------------------------------------- production wiring */

	/** TLS options: verify the peer and the name, using the system CA bundle when one is found. */
	public static function sslOptions() {
		$ssl = array('verify_peer' => true, 'verify_peer_name' => true);
		foreach (array('/usr/local/share/certs/ca-root-nss.crt', '/etc/ssl/cert.pem') as $ca) {
			if (is_file($ca)) {
				$ssl['cafile'] = $ca;
				break;
			}
		}
		return $ssl;
	}

	/** The real HTTPS GET. Returns array(status, headers, body) or null. Never follows redirects. */
	public static function phpHttp($url, array $extraHeaders = array()) {
		$ssl = self::sslOptions();
		$ctx = stream_context_create(array(
		    'http' => array('method' => 'GET', 'timeout' => self::TIMEOUT, 'follow_location' => 0, 'max_redirects' => 0,
		        'ignore_errors' => true, 'protocol_version' => 1.1,
		        'header' => (isset($extraHeaders['Accept']) ? '' : "Accept: application/rdap+json, application/json\r\n") . "User-Agent: FlowGuard-pfSense\r\nConnection: close\r\n" . self::headerLines($extraHeaders)),
		    'ssl' => $ssl));
		$fh = @fopen($url, 'rb', false, $ctx);
		if ($fh === false) {
			return null;
		}
		stream_set_timeout($fh, self::TIMEOUT);
		$body = (string)stream_get_contents($fh, self::MAX_BYTES + 1);
		$meta = stream_get_meta_data($fh);
		fclose($fh);
		$status = null;
		$headers = array();
		foreach (isset($meta['wrapper_data']) && is_array($meta['wrapper_data']) ? $meta['wrapper_data'] : array() as $line) {
			if (!is_string($line)) {
				continue;
			}
			if (preg_match('#\AHTTP/\S+\s+(\d{3})#', $line, $m)) {
				$status = (int)$m[1];
				$headers = array();
			} elseif (($pos = strpos($line, ':')) !== false) {
				$headers[strtolower(trim(substr($line, 0, $pos)))] = trim(substr($line, $pos + 1));
			}
		}
		return $status === null ? null : array($status, $headers, $body);
	}

	/** "Name: value" lines for fixed header names and cleaned values (no line breaks possible). */
	public static function headerLines(array $h) {
		$out = '';
		foreach ($h as $k => $v) {
			if (is_string($k) && preg_match('/\A[A-Za-z][A-Za-z0-9-]{0,40}\z/', $k) && is_string($v)) {
				$out .= $k . ': ' . preg_replace('/[\x00-\x1f\x7f]/', '', $v) . "\r\n";
			}
		}
		return $out;
	}

	public static function phpResolve($host) {
		$ips = @gethostbynamel($host);
		return is_array($ips) ? $ips : array();
	}
}
