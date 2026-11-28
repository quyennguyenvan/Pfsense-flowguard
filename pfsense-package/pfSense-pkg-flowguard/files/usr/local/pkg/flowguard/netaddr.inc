<?php
/*
 * netaddr.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * IP address validation and classification (SEC-IN-01 / SEC-IN-02). Port of the
 * retired Revision 1.0 Python module netaddr_util.py (ADR-023, not included in this repository); the
 * tests compare this code with outputs frozen from the Python code
 * (tests/fixtures/php_oracle.json).
 *
 * Pure PHP, no pfSense function is called, so it is testable offline.
 * Addresses are handled as packed binary strings (4 bytes IPv4, 16 bytes IPv6).
 */

final class FlowGuardNet {
	const MAX_LEN = 45;

	/* Classes (same strings as the Python AddrClass values). */
	const PUBLIC_ = 'public';
	const PRIVATE_ = 'private';
	const LOOPBACK = 'loopback';
	const LINK_LOCAL = 'link_local';
	const MULTICAST = 'multicast';
	const UNSPECIFIED = 'unspecified';
	const CGNAT = 'cgnat';
	const DOCUMENTATION = 'documentation';
	const RESERVED = 'reserved';

	private static $nets = array();

	private static $docNets = array('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32');
	private static $privateNets = array('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7');
	private static $reservedNets = array(
		'0.0.0.0/8', '192.0.0.0/24', '192.88.99.0/24', '198.18.0.0/15',
		'240.0.0.0/4', '255.255.255.255/32',
		'64:ff9b::/96', '100::/64', '2001::/32', '2001:10::/28', '2002::/16',
	);
	/* IPv6 outside 2000::/3 is never "public" (fail closed). */
	private static $globalV6 = '2000::/3';

	/**
	 * Strictly parse an address. Returns the packed form or null.
	 * Rejects empty, whitespace, zone ids, brackets, ports, CIDR, leading-zero
	 * IPv4 octets, over-long input and non-hex characters. IPv4-mapped IPv6 is
	 * returned as the embedded IPv4 so one address has one canonical form.
	 */
	public static function parse($text) {
		if (!is_string($text) || $text === '' || strlen($text) > self::MAX_LEN) {
			return null;
		}
		if (!preg_match('/\A[0-9A-Fa-f:.]+\z/', $text)) {
			return null;
		}
		$octet = '(?:0|[1-9][0-9]{0,2})';
		if (strpos($text, ':') === false) {
			if (!preg_match('/\A' . $octet . '(?:\.' . $octet . '){3}\z/', $text)) {
				return null;
			}
		} elseif (strpos($text, '.') !== false) {
			/* embedded IPv4 tail: same octet rule */
			$tail = substr($text, strrpos($text, ':') + 1);
			if (!preg_match('/\A' . $octet . '(?:\.' . $octet . '){3}\z/', $tail)) {
				return null;
			}
		}
		$packed = @inet_pton($text);
		if ($packed === false) {
			return null;
		}
		if (strlen($packed) === 16 && strncmp($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) === 0) {
			return substr($packed, 12, 4);
		}
		return $packed;
	}

	/** Canonical text of a valid address, or null. */
	public static function canonical($text) {
		$p = self::parse($text);
		return $p === null ? null : inet_ntop($p);
	}

	/** Canonical text from packed bytes (v4-mapped IPv6 shown as IPv4). */
	public static function text($packed) {
		if (strlen($packed) === 16 && strncmp($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) === 0) {
			$packed = substr($packed, 12, 4);
		}
		return inet_ntop($packed);
	}

	/** "a.b.c.d/n" or "x::/n" -> array(packed, prefix) or null. */
	public static function parseCidr($cidr) {
		if (!is_string($cidr)) {
			return null;
		}
		$cidr = trim($cidr);
		$pos = strpos($cidr, '/');
		if ($pos === false) {
			$p = self::parse($cidr);
			return $p === null ? null : array($p, strlen($p) * 8);
		}
		$p = self::parse(substr($cidr, 0, $pos));
		$len = substr($cidr, $pos + 1);
		if ($p === null || !preg_match('/\A(0|[1-9][0-9]{0,2})\z/', $len)) {
			return null;
		}
		$len = (int)$len;
		if ($len > strlen($p) * 8) {
			return null;
		}
		return array($p, $len);
	}

	private static function net($cidr) {
		if (!isset(self::$nets[$cidr])) {
			$pos = strpos($cidr, '/');
			$p = inet_pton(substr($cidr, 0, $pos));
			self::$nets[$cidr] = array($p, (int)substr($cidr, $pos + 1));
		}
		return self::$nets[$cidr];
	}

	/** Is the packed address inside the network (packed base, prefix)? */
	public static function inNet($packed, $base, $prefix) {
		if (strlen($packed) !== strlen($base)) {
			return false;
		}
		$full = intdiv($prefix, 8);
		if ($full > 0 && substr($packed, 0, $full) !== substr($base, 0, $full)) {
			return false;
		}
		$rem = $prefix % 8;
		if ($rem === 0) {
			return true;
		}
		$mask = (0xFF << (8 - $rem)) & 0xFF;
		return ((ord($packed[$full]) & $mask) === (ord($base[$full]) & $mask));
	}

	/** $networks: list of array(packed, prefix). */
	public static function inAny($packed, array $networks) {
		foreach ($networks as $n) {
			if (self::inNet($packed, $n[0], $n[1])) {
				return true;
			}
		}
		return false;
	}

	private static function inList($packed, array $cidrs) {
		foreach ($cidrs as $c) {
			$n = self::net($c);
			if (self::inNet($packed, $n[0], $n[1])) {
				return true;
			}
		}
		return false;
	}

	private static function is($packed, $cidr) {
		$n = self::net($cidr);
		return self::inNet($packed, $n[0], $n[1]);
	}

	/** Classify a packed address. Order matters: most specific first. */
	public static function classify($packed) {
		$v4 = (strlen($packed) === 4);
		if ($packed === str_repeat("\0", strlen($packed))) {
			return self::UNSPECIFIED;
		}
		if ($v4 ? self::is($packed, '127.0.0.0/8') : $packed === (str_repeat("\0", 15) . "\1")) {
			return self::LOOPBACK;
		}
		if ($v4 ? self::is($packed, '224.0.0.0/4') : self::is($packed, 'ff00::/8')) {
			return self::MULTICAST;
		}
		if ($v4 ? self::is($packed, '169.254.0.0/16') : self::is($packed, 'fe80::/10')) {
			return self::LINK_LOCAL;
		}
		if ($v4 && self::is($packed, '100.64.0.0/10')) {
			return self::CGNAT;
		}
		if (self::inList($packed, self::$docNets)) {
			return self::DOCUMENTATION;
		}
		if (self::inList($packed, self::$privateNets)) {
			return self::PRIVATE_;
		}
		if (self::inList($packed, self::$reservedNets)) {
			return self::RESERVED;
		}
		if ($v4 || self::is($packed, self::$globalV6)) {
			return self::PUBLIC_;
		}
		return self::RESERVED;
	}

	/** Do two networks (packed base, prefix) share any address? CIDR blocks either nest or are disjoint. */
	public static function overlaps($baseA, $prefixA, $baseB, $prefixB) {
		if (strlen($baseA) !== strlen($baseB)) {
			return false;
		}
		return self::inNet($baseA, $baseB, $prefixB) || self::inNet($baseB, $baseA, $prefixA);
	}

	/**
	 * Is every address of the network public unicast? (Used before a whole network may be
	 * blocked: it must not contain, or touch, private, CGNAT, loopback, multicast, link-local,
	 * documentation or reserved space.) The base must be the network address (no host bits).
	 */
	public static function networkIsPublic($base, $prefix) {
		$v4 = strlen($base) === 4;
		if ($prefix < 0 || $prefix > strlen($base) * 8) {
			return false;
		}
		if (!self::inNet($base, $base, $prefix) || self::hostBits($base, $prefix)) {
			return false;
		}
		$bad = $v4 ? array('0.0.0.0/8', '127.0.0.0/8', '224.0.0.0/4', '169.254.0.0/16', '100.64.0.0/10')
		    : array('::/3', 'ff00::/8', 'fe80::/10', 'fc00::/7');
		foreach (array_merge($bad, self::$docNets, self::$privateNets, self::$reservedNets) as $c) {
			$n = self::net($c);
			if (self::overlaps($base, $prefix, $n[0], $n[1])) {
				return false;
			}
		}
		if (!$v4) {
			$g = self::net(self::$globalV6);
			if (!self::inNet($base, $g[0], $g[1])) {
				return false;
			}
		}
		return self::classify($base) === self::PUBLIC_;
	}

	/** Does the address have bits set beyond the prefix (so it is not a network address)? */
	public static function hostBits($packed, $prefix) {
		$len = strlen($packed);
		for ($i = 0; $i < $len; $i++) {
			$bits = max(0, min(8, $prefix - $i * 8));
			$mask = $bits === 0 ? 0 : ((0xFF << (8 - $bits)) & 0xFF);
			if ((ord($packed[$i]) & ~$mask & 0xFF) !== 0) {
				return true;
			}
		}
		return false;
	}

	/** Last address of a network. */
	public static function lastAddress($base, $prefix) {
		$len = strlen($base);
		$out = '';
		for ($i = 0; $i < $len; $i++) {
			$bits = max(0, min(8, $prefix - $i * 8));
			$mask = $bits === 0 ? 0 : ((0xFF << (8 - $bits)) & 0xFF);
			$out .= chr((ord($base[$i]) & $mask) | (~$mask & 0xFF));
		}
		return $out;
	}

	/** Canonical text of a network "base/prefix" from packed base. */
	public static function cidrText($base, $prefix) {
		return self::text($base) . '/' . $prefix;
	}

	/** Only PUBLIC addresses may ever be block targets (SEC-IN-02). */
	public static function isBlockable($class, $allowDocumentation = false) {
		if ($class === self::PUBLIC_) {
			return true;
		}
		return ($allowDocumentation && $class === self::DOCUMENTATION);
	}
}
