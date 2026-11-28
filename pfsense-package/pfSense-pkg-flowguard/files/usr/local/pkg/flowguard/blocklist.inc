<?php
/*
 * blocklist.inc
 *
 * Part of FlowGuard (pfSense package). License: Apache-2.0 (see LICENSE).
 *
 * Block / unblock public Internet addresses on the pfSense firewall (Phase 7,
 * ADR-024). THIS IS THE ONLY MODULE THAT CHANGES THE FIREWALL. tests/php/
 * glue_test.php fails if any other file calls write_config or filter_configure.
 *
 * What it changes, and nothing else:
 *   1. ONE host alias named FLOWGUARD_BLOCKLIST (Firewall > Aliases): single addresses.
 *   1b. ONE network alias named FLOWGUARD_BLOCKNETS: whole networks (CIDR), created
 *      with the first network block (0.4.0).
 *   2. TWO floating block rules per alias in use (Firewall > Rules > Floating), quick, any
 *      direction, on every assigned interface: "from alias to any" and
 *      "from any to alias". They are created once, at the top, and only removed
 *      by Emergency Disable. Administrators can see, and delete, both in the
 *      normal pfSense screens; the alias is recorded in config.xml so it
 *      survives reboot and appears in configuration backups (config-first, ADR-006).
 *
 * Safety rules (each is tested):
 *   - only PUBLIC addresses can be blocked (FlowGuardNet::isBlockable); private,
 *     loopback, link-local, multicast, CGNAT (Tailscale, ISP CGNAT), documentation
 *     and reserved ranges never can;
 *   - addresses the firewall depends on are protected: its own interface
 *     addresses, gateways and their monitor addresses, DNS servers, and the
 *     address of the administrator making the request;
 *   - at most 50 entries per request, at most 2000 active, at most 200 networks;
 *   - a network must be entirely public (no private, CGNAT, loopback, multicast,
 *     link-local, documentation or reserved space inside it), at least /16 (IPv4) or
 *     /48 (IPv6), must not contain a protected address, and must be given as its
 *     network address (no host bits);
 *   - a temporary block carries an expiry time (at most 365 days); the daemon asks
 *     flowguard_job.php expire to unblock it through this same module;
 *   - the in-memory configuration is restored if writing the configuration fails;
 *   - an alias with our name but a different type, or rules the administrator
 *     disabled, stop the operation with an explanation instead of guessing;
 *   - operations are serialised with a lock file;
 *   - every action is appended to the audit log with the actor and address.
 *
 * pfSense reloads the packet filter asynchronously (filter_configure only
 * queues "filter reload"), so after saving the module waits up to 10 s for the
 * address to show up in (or leave) the pf table before it kills existing
 * connections to a newly blocked address (a block rule does not end connections
 * that are already established). If the reload is slow the result says so.
 *
 * All pfSense access goes through an injected environment (see
 * flowguard_blocklist_env() in flowguard.inc), so the logic is tested offline
 * against a fake configuration. Behaviour on a real pfSense is unverified:
 * staging tests T15-T18.
 */

require_once('/usr/local/pkg/flowguard/netaddr.inc');
require_once('/usr/local/pkg/flowguard/engine.inc');	/* FlowGuardUuid */
require_once('/usr/local/pkg/flowguard/storage.inc');	/* FlowGuardStore */

final class FlowGuardBlocklist {
	const ALIAS = 'FLOWGUARD_BLOCKLIST';
	const NET_ALIAS = 'FLOWGUARD_BLOCKNETS';
	const RULE_DESCR_OUT = 'FlowGuard block list: traffic to blocked addresses (managed by FlowGuard)';
	const RULE_DESCR_IN = 'FlowGuard block list: traffic from blocked addresses (managed by FlowGuard)';
	const NET_RULE_DESCR_OUT = 'FlowGuard block list: traffic to blocked networks (managed by FlowGuard)';
	const NET_RULE_DESCR_IN = 'FlowGuard block list: traffic from blocked networks (managed by FlowGuard)';
	const ALIAS_DESCR = 'Addresses blocked from FlowGuard (managed by FlowGuard; change them in Services > FlowGuard > Blocked)';
	const NET_ALIAS_DESCR = 'Networks blocked from FlowGuard (managed by FlowGuard; change them in Services > FlowGuard > Blocked)';
	const MAX_ACTIVE = 2000;
	const MAX_NETS = 200;
	const MAX_PER_REQUEST = 50;
	const MIN_PREFIX_V4 = 16;
	const MIN_PREFIX_V6 = 48;
	const MAX_EXPIRY_DAYS = 365;
	const POLL_SECONDS = 10;

	private $e;

	/**
	 * $env callables:
	 *   get(path, default)   config_get_path          set(path, value)   config_set_path
	 *   del(path)            config_del_path          write(desc)        true or an error string
	 *   reload()             filter_configure         pfctl(array args)  array(exit, output) or null
	 *   sleep(seconds)       now()  float seconds     interfaces()       list of friendly interface names
	 *   protected()          map canonical ip => reason
	 *   lockfile()           path of the lock file
	 */
	public function __construct(array $env) {
		foreach (array('get', 'set', 'del', 'write', 'reload', 'pfctl', 'sleep', 'now', 'interfaces', 'protected', 'lockfile') as $k) {
			if (!isset($env[$k]) || !is_callable($env[$k])) {
				throw new InvalidArgumentException("missing environment function: $k");
			}
		}
		$this->e = $env;
	}

	private function c($name) {
		$a = func_get_args();
		array_shift($a);
		return call_user_func_array($this->e[$name], $a);
	}

	/* ----------------------------------------------------------- entries */

	/**
	 * Parse one address or network. Returns null if invalid, else
	 * array('kind' => 'ip'|'net'|'badnet', 'text' => canonical, 'packed' =>, 'prefix' =>, 'suggest' => text for badnet).
	 * "1.2.3.4/32" and "::1/128" style full-length networks are single addresses.
	 */
	public static function entry($raw) {
		if (!is_string($raw)) {
			return null;
		}
		$raw = trim($raw);
		if ($raw === '' || strlen($raw) > 64) {
			return null;
		}
		$c = FlowGuardNet::parseCidr($raw);
		if ($c === null) {
			return null;
		}
		list($packed, $prefix) = $c;
		if ($prefix === strlen($packed) * 8) {
			return array('kind' => 'ip', 'text' => FlowGuardNet::text($packed), 'packed' => $packed, 'prefix' => $prefix);
		}
		if (FlowGuardNet::hostBits($packed, $prefix)) {
			$base = self::networkBase($packed, $prefix);
			return array('kind' => 'badnet', 'text' => FlowGuardNet::text($packed) . '/' . $prefix, 'packed' => $packed,
			    'prefix' => $prefix, 'suggest' => FlowGuardNet::cidrText($base, $prefix));
		}
		return array('kind' => 'net', 'text' => FlowGuardNet::cidrText($packed, $prefix), 'packed' => $packed, 'prefix' => $prefix);
	}

	private static function networkBase($packed, $prefix) {
		$out = '';
		for ($i = 0; $i < strlen($packed); $i++) {
			$bits = max(0, min(8, $prefix - $i * 8));
			$mask = $bits === 0 ? 0 : ((0xFF << (8 - $bits)) & 0xFF);
			$out .= chr(ord($packed[$i]) & $mask);
		}
		return $out;
	}

	public static function isNetwork($text) {
		return is_string($text) && strpos($text, '/') !== false;
	}

	/* ----------------------------------------------------------- validation */

	/**
	 * Split a list of addresses/networks into those that may be blocked and those that may not.
	 * $alreadyBlocked is the map text => row of active blocks.
	 * Returns array('ok' => list of canonical texts, 'rejected' => map text => reason).
	 */
	public function check(array $items, array $alreadyBlocked = array()) {
		$ok = array();
		$rejected = array();
		$protected = $this->c('protected');
		$protPacked = array();
		foreach ($protected as $pip => $why) {
			$pp = FlowGuardNet::parse($pip);
			if ($pp !== null) {
				$protPacked[] = array($pp, $why);
			}
		}
		$activeNets = array();
		foreach (array_keys($alreadyBlocked) as $k) {
			if (self::isNetwork($k)) {
				$c = FlowGuardNet::parseCidr($k);
				if ($c !== null) {
					$activeNets[$k] = $c;
				}
			}
		}
		foreach ($items as $raw) {
			if (is_int($raw)) {
				$raw = (string)$raw;
			}
			if (!is_string($raw) || trim($raw) === '') {
				continue;
			}
			$e = self::entry($raw);
			if ($e === null) {
				$rejected[substr(trim($raw), 0, 60)] = 'not a valid IP address or network';
				continue;
			}
			$text = $e['text'];
			if ($e['kind'] === 'badnet') {
				$rejected[$text] = 'not a network address (host bits are set); did you mean ' . $e['suggest'] . '?';
				continue;
			}
			if (isset($alreadyBlocked[$text])) {
				$rejected[$text] = 'already blocked';
				continue;
			}
			$covering = null;
			foreach ($activeNets as $nt => $c) {
				if (FlowGuardNet::overlaps($e['packed'], $e['prefix'], $c[0], $c[1]) && $c[1] <= $e['prefix']) {
					$covering = $nt;
					break;
				}
			}
			if ($covering !== null) {
				$rejected[$text] = 'already covered by the blocked network ' . $covering;
				continue;
			}
			if ($e['kind'] === 'ip') {
				$class = FlowGuardNet::classify($e['packed']);
				if (isset($protected[$text])) {
					$rejected[$text] = 'protected: ' . $protected[$text];
				} elseif (!FlowGuardNet::isBlockable($class)) {
					$rejected[$text] = 'not a public Internet address (' . $class . ')';
				} elseif (!in_array($text, $ok, true)) {
					$ok[] = $text;
				}
				continue;
			}
			/* network */
			$min = strlen($e['packed']) === 4 ? self::MIN_PREFIX_V4 : self::MIN_PREFIX_V6;
			if ($e['prefix'] < $min) {
				$rejected[$text] = 'too large: a network must be at least /' . $min . ' (' . (strlen($e['packed']) === 4 ? 'IPv4' : 'IPv6') . ')';
				continue;
			}
			if (!FlowGuardNet::networkIsPublic($e['packed'], $e['prefix'])) {
				$rejected[$text] = 'not entirely public Internet space (it contains or touches private, CGNAT, loopback, multicast, link-local, documentation or reserved addresses)';
				continue;
			}
			$hit = null;
			foreach ($protPacked as $pp) {
				if (strlen($pp[0]) === strlen($e['packed']) && FlowGuardNet::inNet($pp[0], $e['packed'], $e['prefix'])) {
					$hit = $pp[1];
					break;
				}
			}
			if ($hit !== null) {
				$rejected[$text] = 'protected: it contains an address the firewall depends on (' . $hit . ')';
				continue;
			}
			if (!in_array($text, $ok, true)) {
				$ok[] = $text;
			}
		}
		return array('ok' => $ok, 'rejected' => $rejected);
	}

	/* ------------------------------------------------------- config access */

	private function aliasIndex(array $aliases, $name = self::ALIAS) {
		foreach ($aliases as $i => $a) {
			if (is_array($a) && isset($a['name']) && $a['name'] === $name) {
				return $i;
			}
		}
		return null;
	}

	/** Parsed state of one of our aliases in the configuration: array(exists, type, addresses, details). */
	public function aliasState($name = self::ALIAS) {
		$aliases = $this->c('get', 'aliases/alias', array());
		$aliases = is_array($aliases) ? $aliases : array();
		$i = $this->aliasIndex($aliases, $name);
		if ($i === null) {
			return array('exists' => false, 'type' => null, 'addresses' => array(), 'details' => array());
		}
		$a = $aliases[$i];
		$addr = isset($a['address']) && is_string($a['address']) ? preg_split('/\s+/', trim($a['address']), -1, PREG_SPLIT_NO_EMPTY) : array();
		$det = isset($a['detail']) && is_string($a['detail']) ? explode('||', $a['detail']) : array();
		return array('exists' => true, 'type' => isset($a['type']) ? $a['type'] : null, 'addresses' => $addr, 'details' => $det);
	}

	/** Every entry the firewall configuration holds in our two aliases (hosts and networks). */
	private function configEntries() {
		return array_merge($this->aliasState(self::ALIAS)['addresses'], $this->aliasState(self::NET_ALIAS)['addresses']);
	}

	private static function isOurRule($r, $alias = self::ALIAS) {
		if (!is_array($r) || !isset($r['descr']) || !is_string($r['descr']) || strncmp($r['descr'], 'FlowGuard block list', 20) !== 0) {
			return false;
		}
		$srcOk = isset($r['source']['address']) && $r['source']['address'] === $alias;
		$dstOk = isset($r['destination']['address']) && $r['destination']['address'] === $alias;
		return ($srcOk || $dstOk) && isset($r['type']) && $r['type'] === 'block';
	}

	/** array(indexes of our rules for this alias, whether any is disabled) */
	private function ourRules(array $rules, $alias = self::ALIAS) {
		$idx = array();
		$disabled = false;
		foreach ($rules as $i => $r) {
			if (self::isOurRule($r, $alias)) {
				$idx[] = $i;
				if (isset($r['disabled'])) {
					$disabled = true;
				}
			}
		}
		return array($idx, $disabled);
	}

	private function newTracker(array $rules, $offset) {
		$used = array();
		foreach ($rules as $r) {
			if (is_array($r) && isset($r['tracker'])) {
				$used[(string)$r['tracker']] = true;
			}
		}
		$t = (int)$this->c('now') + $offset;
		while (isset($used[(string)$t])) {
			$t++;
		}
		return $t;
	}

	private function rule($tracker, $inbound, $alias) {
		$net = $alias === self::NET_ALIAS;
		$stamp = array('time' => (string)(int)$this->c('now'), 'username' => 'FlowGuard');
		return array(
		    'tracker' => (string)$tracker, 'type' => 'block', 'interface' => implode(',', $this->c('interfaces')),
		    'ipprotocol' => 'inet46', 'floating' => 'yes', 'direction' => 'any', 'quick' => 'yes',
		    'source' => $inbound ? array('address' => $alias) : array('any' => true),
		    'destination' => $inbound ? array('any' => true) : array('address' => $alias),
		    'descr' => $inbound ? ($net ? self::NET_RULE_DESCR_IN : self::RULE_DESCR_IN) : ($net ? self::NET_RULE_DESCR_OUT : self::RULE_DESCR_OUT),
		    'created' => $stamp, 'updated' => $stamp);
	}

	private static function detailText($nowSec) {
		return 'FlowGuard ' . gmdate('Y-m-d', $nowSec);
	}

	/** Set one alias to hold exactly $addresses. Returns an error text or null. Does not write the configuration. */
	private function setAlias($name, $type, $descr, array $addresses) {
		$aliases = $this->c('get', 'aliases/alias', array());
		$aliases = is_array($aliases) ? array_values($aliases) : array();
		$i = $this->aliasIndex($aliases, $name);
		$state = $this->aliasState($name);
		if ($state['exists'] && $state['type'] !== $type) {
			return 'An alias named ' . $name . ' already exists and is not a ' . $type . ' alias. FlowGuard will not change it. Rename or delete it in Firewall > Aliases first.';
		}
		$old = array();
		foreach ($state['addresses'] as $k => $a) {
			$old[$a] = isset($state['details'][$k]) ? $state['details'][$k] : '';
		}
		$detail = array();
		foreach ($addresses as $a) {
			$d = isset($old[$a]) && $old[$a] !== '' ? $old[$a] : self::detailText((int)$this->c('now'));
			$detail[] = str_replace('|', '', $d);
		}
		$entry = array('name' => $name, 'type' => $type, 'address' => implode(' ', $addresses),
		    'descr' => $descr, 'detail' => implode('||', $detail));
		if ($i === null) {
			$aliases[] = $entry;
		} else {
			$aliases[$i] = array_merge($aliases[$i], $entry);
		}
		$this->c('set', 'aliases/alias', $aliases);
		return null;
	}

	/** Make sure the rule pair for one alias exists and is enabled. Returns an error text or null. */
	private function ensurePair($alias) {
		$rules = $this->c('get', 'filter/rule', array());
		$rules = is_array($rules) ? array_values($rules) : array();
		list($have, $disabled) = $this->ourRules($rules, $alias);
		if ($disabled) {
			return 'FlowGuard\'s floating block rules are disabled in Firewall > Rules > Floating. Enable them (or use Emergency Disable and block again): blocking would otherwise have no effect.';
		}
		if (count($have) >= 2) {
			return null;
		}
		if (!$this->c('interfaces')) {
			return 'No interfaces were found to put the block rules on.';
		}
		/* keep a single complete pair: drop a half-pair left by a manual edit */
		foreach (array_reverse($have) as $h) {
			array_splice($rules, $h, 1);
		}
		$out = $this->rule($this->newTracker($rules, 0), false, $alias);
		$in = $this->rule($this->newTracker(array_merge($rules, array($out)), 1), true, $alias);
		array_unshift($rules, $out, $in);
		$this->c('set', 'filter/rule', $rules);
		return null;
	}

	/**
	 * Make the aliases hold exactly $entries (hosts and networks split by kind), keeping the
	 * detail text of entries that stay, and (if $ensureRules) make sure the rule pair exists for
	 * every alias that has entries. Returns null on success or an error text. Does not write.
	 */
	private function applyToConfig(array $entries, $ensureRules) {
		$hosts = array();
		$nets = array();
		foreach ($entries as $x) {
			if (self::isNetwork($x)) {
				$nets[] = $x;
			} else {
				$hosts[] = $x;
			}
		}
		$err = $this->setAlias(self::ALIAS, 'host', self::ALIAS_DESCR, $hosts);
		if ($err !== null) {
			return $err;
		}
		$netState = $this->aliasState(self::NET_ALIAS);
		if ($nets || $netState['exists']) {
			$err = $this->setAlias(self::NET_ALIAS, 'network', self::NET_ALIAS_DESCR, $nets);
			if ($err !== null) {
				return $err;
			}
		}
		if ($ensureRules) {
			if ($hosts || !$nets) {
				$err = $this->ensurePair(self::ALIAS);
				if ($err !== null) {
					return $err;
				}
			}
			if ($nets) {
				$err = $this->ensurePair(self::NET_ALIAS);
				if ($err !== null) {
					return $err;
				}
			}
		}
		return null;
	}

	/** Restore the in-memory configuration after a failed write. */
	private function restore($aliases, $rules) {
		if ($aliases === null) {
			$this->c('del', 'aliases/alias');
		} else {
			$this->c('set', 'aliases/alias', $aliases);
		}
		if ($rules === null) {
			$this->c('del', 'filter/rule');
		} else {
			$this->c('set', 'filter/rule', $rules);
		}
	}

	/**
	 * Common path: change the aliases (and rules), save, ask for a filter reload.
	 * Returns array(error|null, wrote bool).
	 */
	private function commit(array $entries, $ensureRules, $desc) {
		$aliasesBefore = $this->c('get', 'aliases/alias', null);
		$rulesBefore = $this->c('get', 'filter/rule', null);
		$err = $this->applyToConfig($entries, $ensureRules);
		if ($err !== null) {
			$this->restore($aliasesBefore, $rulesBefore);
			return array($err, false);
		}
		$w = $this->c('write', $desc);
		if ($w !== true) {
			$this->restore($aliasesBefore, $rulesBefore);
			return array('pfSense could not save the configuration' . (is_string($w) && $w !== '' ? ': ' . $w : '.') . ' Nothing was changed.', false);
		}
		$this->c('reload');
		return array(null, true);
	}

	/* ------------------------------------------------------------- pf table */

	/**
	 * Entries currently in a pf table (empty if the table does not exist), or null if pfctl could not
	 * be run. Map canonical text => true; networks are "base/prefix", single addresses plain.
	 */
	public function tableMembers($alias = self::ALIAS) {
		$r = $this->c('pfctl', array('-t', $alias, '-T', 'show'));
		if (is_array($r) && $r[0] !== 0 && stripos((string)$r[1], 'does not exist') !== false) {
			return array();	/* pf drops a table nothing refers to: that means "no addresses", not "unknown" */
		}
		if (!is_array($r) || $r[0] !== 0) {
			return null;
		}
		$out = array();
		foreach (preg_split('/\R/', (string)$r[1]) as $line) {
			$line = trim($line);
			if ($line === '') {
				continue;
			}
			$e = self::entry($line);
			if ($e !== null && ($e['kind'] === 'ip' || $e['kind'] === 'net')) {
				$out[$e['text']] = true;
			}
		}
		return $out;
	}

	/** Wait for the reload to finish: all $entries present ($present true) or absent. */
	private function waitForTable(array $entries, $present) {
		$deadline = $this->c('now') + self::POLL_SECONDS;
		$hosts = array();
		$nets = array();
		foreach ($entries as $x) {
			if (self::isNetwork($x)) {
				$nets[] = $x;
			} else {
				$hosts[] = $x;
			}
		}
		do {
			$ok = true;
			foreach (array(array(self::ALIAS, $hosts), array(self::NET_ALIAS, $nets)) as $pair) {
				if (!$pair[1]) {
					continue;
				}
				$m = $this->tableMembers($pair[0]);
				if ($m === null) {
					$ok = false;
					break;
				}
				foreach ($pair[1] as $x) {
					if (isset($m[$x]) !== $present) {
						$ok = false;
						break 2;
					}
				}
			}
			if ($ok) {
				return true;
			}
			$this->c('sleep', 1.0);
		} while ($this->c('now') < $deadline);
		return false;
	}

	/** End existing connections from/to an address or network. Returns how many commands succeeded. */
	private function killStates($target) {
		$any = (strpos($target, ':') !== false) ? '::/0' : '0.0.0.0/0';
		$n = 0;
		foreach (array(array('-k', $target), array('-k', $any, '-k', $target)) as $args) {
			$r = $this->c('pfctl', $args);
			if (is_array($r) && $r[0] === 0) {
				$n++;
			}
		}
		return $n;
	}

	/* -------------------------------------------------------------- actions */

	private function lock() {
		$fh = @fopen($this->c('lockfile'), 'c');
		if ($fh === false) {
			return null;
		}
		@chmod($this->c('lockfile'), 0600);
		$end = $this->c('now') + 15;
		while (!flock($fh, LOCK_EX | LOCK_NB)) {
			if ($this->c('now') > $end) {
				fclose($fh);
				return null;
			}
			$this->c('sleep', 0.2);
		}
		return $fh;
	}

	private static function unlock($fh) {
		if ($fh) {
			flock($fh, LOCK_UN);
			fclose($fh);
		}
	}

	private function audit(FlowGuardStore $w, $nowMs, array $actor, $action, $target, $reason, $result, $expiresAtMs = null) {
		try {
			$w->auditAppend(array('event_id' => FlowGuardUuid::v5('audit|' . $action . '|' . $target . '|' . $nowMs . '|' . mt_rand()),
			    'occurred_at_ms' => $nowMs, 'actor' => $actor['name'], 'actor_ip' => $actor['ip'], 'action' => $action,
			    'mode' => 'enforce', 'destination_ip' => $target, 'block_scope' => self::isNetwork($target) ? 'network' : 'ip',
			    'reason' => substr((string)$reason, 0, 300), 'firewall_result' => $result, 'rollback_status' => 'not_needed',
			    'expires_at_ms' => $expiresAtMs));
		} catch (Throwable $t) {
			/* the firewall change already happened; never fail the request because the audit insert failed */
			if (function_exists('log_error')) {
				log_error('FlowGuard: could not write the audit entry: ' . $t->getMessage());
			}
		}
	}

	private static function result() {
		return array('applied' => array(), 'rejected' => array(), 'error' => null, 'saved' => false, 'verified' => false, 'states_killed' => 0);
	}

	/**
	 * Block addresses and/or networks. $w is a short writer (FlowGuardStore::openShortWriter).
	 * $expiresAtMs (optional) makes the block temporary. Returns array(
	 *   'applied' => list, 'rejected' => map, 'error' => string|null, 'saved' => bool,
	 *   'verified' => bool (all in the pf tables), 'states_killed' => int)
	 */
	public function block(FlowGuardStore $w, array $items, $reason, array $actor, $nowMs, $expiresAtMs = null) {
		$res = self::result();
		if (count($items) > self::MAX_PER_REQUEST) {
			$res['error'] = 'At most ' . self::MAX_PER_REQUEST . ' entries can be blocked at once. Nothing was changed.';
			return $res;
		}
		if ($expiresAtMs !== null) {
			$expiresAtMs = (int)$expiresAtMs;
			if ($expiresAtMs <= $nowMs || $expiresAtMs > $nowMs + self::MAX_EXPIRY_DAYS * 86400000) {
				$res['error'] = 'The expiry time must be in the future and at most ' . self::MAX_EXPIRY_DAYS . ' days away. Nothing was changed.';
				return $res;
			}
		}
		$w->ensureBlockSchema();
		$active = $w->activeBlocks();
		$chk = $this->check($items, $active);
		$res['rejected'] = $chk['rejected'];
		if (!$chk['ok']) {
			$res['error'] = $res['rejected'] ? 'Nothing could be blocked.' : 'No address was given.';
			return $res;
		}
		$activeNets = 0;
		foreach (array_keys($active) as $k) {
			$activeNets += self::isNetwork($k) ? 1 : 0;
		}
		$newNets = count(array_filter($chk['ok'], array('FlowGuardBlocklist', 'isNetwork')));
		if (count($active) + count($chk['ok']) > self::MAX_ACTIVE) {
			$res['error'] = 'The block list is limited to ' . self::MAX_ACTIVE . ' entries. Nothing was changed.';
			return $res;
		}
		if ($activeNets + $newNets > self::MAX_NETS) {
			$res['error'] = 'The block list is limited to ' . self::MAX_NETS . ' networks. Nothing was changed.';
			return $res;
		}
		$lock = $this->lock();
		if (!$lock) {
			$res['error'] = 'Another firewall change is in progress. Try again in a moment. Nothing was changed.';
			return $res;
		}
		try {
			$all = $this->configEntries();
			foreach ($chk['ok'] as $x) {
				if (!in_array($x, $all, true)) {
					$all[] = $x;
				}
			}
			list($err, $wrote) = $this->commit($all, true, 'FlowGuard: block ' . count($chk['ok']) . ' entr' . (count($chk['ok']) === 1 ? 'y' : 'ies'));
			if ($err !== null) {
				$res['error'] = $err;
				foreach ($chk['ok'] as $x) {
					$this->audit($w, $nowMs, $actor, 'block', $x, $reason, 'failed', $expiresAtMs);
				}
				return $res;
			}
			$res['saved'] = true;
			$res['verified'] = $this->waitForTable($chk['ok'], true);
			$killed = 0;
			if ($res['verified']) {
				foreach ($chk['ok'] as $x) {
					$killed += $this->killStates($x) > 0 ? 1 : 0;
				}
			}
			$res['states_killed'] = $killed;
			foreach ($chk['ok'] as $x) {
				$w->addBlock($x, $reason, $actor['name'], $actor['ip'], $nowMs, 0, $expiresAtMs);
				$this->audit($w, $nowMs, $actor, 'block', $x, $reason, $res['verified'] ? 'success' : 'verify_failed', $expiresAtMs);
				$res['applied'][] = $x;
			}
		} finally {
			self::unlock($lock);
		}
		return $res;
	}

	/** Unblock entries (those not active are reported, not an error). Same result shape as block(). */
	public function unblock(FlowGuardStore $w, array $items, array $actor, $nowMs, $reason = 'Unblocked') {
		$res = self::result();
		$w->ensureBlockSchema();
		$active = $w->activeBlocks();
		$want = array();
		foreach ($items as $raw) {
			$e = self::entry($raw);
			if ($e === null || $e['kind'] === 'badnet') {
				$res['rejected'][is_string($raw) ? substr($raw, 0, 60) : '?'] = 'not a valid IP address or network';
				continue;
			}
			if (isset($active[$e['text']])) {
				$want[$e['text']] = true;
			} else {
				$res['rejected'][$e['text']] = 'not in the block list';
			}
		}
		$want = array_keys($want);
		if (!$want) {
			$res['error'] = 'Nothing to unblock.';
			return $res;
		}
		$lock = $this->lock();
		if (!$lock) {
			$res['error'] = 'Another firewall change is in progress. Try again in a moment. Nothing was changed.';
			return $res;
		}
		try {
			$keep = array();
			foreach ($this->configEntries() as $a) {
				if (!in_array($a, $want, true)) {
					$keep[] = $a;
				}
			}
			list($err, $wrote) = $this->commit($keep, false, 'FlowGuard: unblock ' . count($want) . ' entr' . (count($want) === 1 ? 'y' : 'ies'));
			if ($err !== null) {
				$res['error'] = $err;
				foreach ($want as $x) {
					$this->audit($w, $nowMs, $actor, 'unblock', $x, $reason, 'failed');
				}
				return $res;
			}
			$res['saved'] = true;
			$res['verified'] = $this->waitForTable($want, false);
			foreach ($want as $x) {
				$w->removeBlock($x, $actor['name'], $reason, $nowMs);
				$this->audit($w, $nowMs, $actor, 'unblock', $x, $reason, $res['verified'] ? 'success' : 'verify_failed');
				$res['applied'][] = $x;
			}
		} finally {
			self::unlock($lock);
		}
		return $res;
	}

	/**
	 * Emergency Disable: remove FlowGuard's rules and empty both aliases, and mark
	 * every active block as removed. Keeps the audit log and the history.
	 */
	public function emergencyDisable(FlowGuardStore $w, array $actor, $nowMs) {
		$res = self::result();
		$w->ensureBlockSchema();
		$active = $w->activeBlocks();
		$lock = $this->lock();
		if (!$lock) {
			$res['error'] = 'Another firewall change is in progress. Try again in a moment. Nothing was changed.';
			return $res;
		}
		try {
			$aliasesBefore = $this->c('get', 'aliases/alias', null);
			$rulesBefore = $this->c('get', 'filter/rule', null);
			$hs = $this->aliasState(self::ALIAS);
			$ns = $this->aliasState(self::NET_ALIAS);
			if ($hs['exists'] && $hs['type'] !== 'host') {
				$res['error'] = 'The alias ' . self::ALIAS . ' is not a host alias; FlowGuard will not touch it.';
				return $res;
			}
			if ($ns['exists'] && $ns['type'] !== 'network') {
				$res['error'] = 'The alias ' . self::NET_ALIAS . ' is not a network alias; FlowGuard will not touch it.';
				return $res;
			}
			$rules = is_array($rulesBefore) ? array_values($rulesBefore) : array();
			$drop = array();
			foreach (array(self::ALIAS, self::NET_ALIAS) as $a) {
				list($have, ) = $this->ourRules($rules, $a);
				$drop = array_merge($drop, $have);
			}
			rsort($drop);
			foreach (array_unique($drop) as $h) {
				array_splice($rules, $h, 1);
			}
			$this->c('set', 'filter/rule', $rules);
			if ($hs['exists'] || $ns['exists']) {
				$err = $this->applyToConfig(array(), false);
				if ($err !== null) {
					$this->restore($aliasesBefore, $rulesBefore);
					$res['error'] = $err;
					return $res;
				}
			}
			$wr = $this->c('write', 'FlowGuard: Emergency Disable (block rules removed, block lists emptied)');
			if ($wr !== true) {
				$this->restore($aliasesBefore, $rulesBefore);
				$res['error'] = 'pfSense could not save the configuration' . (is_string($wr) && $wr !== '' ? ': ' . $wr : '.') . ' Nothing was changed.';
				return $res;
			}
			$this->c('reload');
			$res['saved'] = true;
			$res['verified'] = $this->waitForTable(array_keys($active), false);
			foreach ($active as $x => $row) {
				$w->removeBlock($x, $actor['name'], 'Emergency Disable', $nowMs);
				$this->audit($w, $nowMs, $actor, 'emergency_disable', $x, 'Emergency Disable', $res['verified'] ? 'success' : 'verify_failed');
				$res['applied'][] = $x;
			}
			if (!$active) {
				$this->audit($w, $nowMs, $actor, 'emergency_disable', null, 'Emergency Disable (no active blocks)', 'success');
			}
		} finally {
			self::unlock($lock);
		}
		return $res;
	}

	/** Re-apply the recorded list to the firewall (after a configuration restore or a manual edit). */
	public function resync(FlowGuardStore $w, array $actor, $nowMs) {
		$res = self::result();
		$w->ensureBlockSchema();
		$active = array_keys($w->activeBlocks());
		$lock = $this->lock();
		if (!$lock) {
			$res['error'] = 'Another firewall change is in progress. Try again in a moment. Nothing was changed.';
			return $res;
		}
		try {
			list($err, $wrote) = $this->commit($active, (bool)$active, 'FlowGuard: re-apply block list (' . count($active) . ' entr' . (count($active) === 1 ? 'y' : 'ies') . ')');
			if ($err !== null) {
				$res['error'] = $err;
				return $res;
			}
			$res['saved'] = true;
			$res['verified'] = $this->waitForTable($active, true);
			$res['applied'] = $active;
			$this->audit($w, $nowMs, $actor, 'resync', null, 'Re-applied ' . count($active) . ' entr' . (count($active) === 1 ? 'y' : 'ies'), $res['verified'] ? 'success' : 'verify_failed');
		} finally {
			self::unlock($lock);
		}
		return $res;
	}

	/**
	 * Read-only view for the Blocked page: what the firewall really holds, compared
	 * with FlowGuard's record.
	 * Returns array(alias_exists, alias_ok, net_alias_exists, rules_found, rules_expected, rules_disabled,
	 *   config_addresses, table (map|null), only_in_firewall (list), only_in_record (list), problems (list of text)).
	 */
	public function status(array $recordedActive) {
		$hs = $this->aliasState(self::ALIAS);
		$ns = $this->aliasState(self::NET_ALIAS);
		$rules = $this->c('get', 'filter/rule', array());
		$rules = is_array($rules) ? array_values($rules) : array();
		list($haveH, $disH) = $this->ourRules($rules, self::ALIAS);
		list($haveN, $disN) = $this->ourRules($rules, self::NET_ALIAS);
		$disabled = $disH || $disN;
		$recHosts = array_values(array_filter($recordedActive, function ($x) { return !FlowGuardBlocklist::isNetwork($x); }));
		$recNets = array_values(array_filter($recordedActive, array('FlowGuardBlocklist', 'isNetwork')));
		$cfg = array_merge($hs['addresses'], $ns['addresses']);
		$tableH = $this->tableMembers(self::ALIAS);
		$tableN = $recNets || $ns['exists'] ? $this->tableMembers(self::NET_ALIAS) : array();
		$table = ($tableH === null || $tableN === null) ? null : array_merge($tableH, $tableN);
		$problems = array();
		if ($hs['exists'] && $hs['type'] !== 'host') {
			$problems[] = 'The alias ' . self::ALIAS . ' exists but is not a host alias.';
		}
		if ($ns['exists'] && $ns['type'] !== 'network') {
			$problems[] = 'The alias ' . self::NET_ALIAS . ' exists but is not a network alias.';
		}
		$onlyFw = array_values(array_diff($cfg, $recordedActive));
		$onlyRec = array_values(array_diff($recordedActive, $cfg));
		if ($recHosts && !$hs['exists']) {
			$problems[] = 'FlowGuard lists blocked addresses but the alias ' . self::ALIAS . ' is missing from the firewall configuration (was a configuration restored?). Use "Re-apply".';
		} elseif ($recNets && !$ns['exists']) {
			$problems[] = 'FlowGuard lists blocked networks but the alias ' . self::NET_ALIAS . ' is missing from the firewall configuration (was a configuration restored?). Use "Re-apply".';
		} elseif ($onlyRec) {
			$problems[] = count($onlyRec) . ' recorded entr' . (count($onlyRec) === 1 ? 'y is' : 'ies are') . ' not in the firewall aliases. Use "Re-apply".';
		}
		if ($onlyFw) {
			$problems[] = count($onlyFw) . ' entr' . (count($onlyFw) === 1 ? 'y is' : 'ies are') . ' in the firewall aliases but not in FlowGuard\'s record (edited in Firewall > Aliases?).';
		}
		$expected = ($recHosts ? 2 : 0) + ($recNets ? 2 : 0);
		$found = count($haveH) + count($haveN);
		if ($recordedActive && (($recHosts && count($haveH) < 2) || ($recNets && count($haveN) < 2))) {
			$problems[] = 'FlowGuard\'s floating block rules are missing: the entries are NOT being blocked. Use "Re-apply".';
		}
		if ($disabled) {
			$problems[] = 'FlowGuard\'s floating block rules are disabled in Firewall > Rules > Floating: the entries are NOT being blocked.';
		}
		if ($table !== null && $recordedActive) {
			$missing = array_diff($recordedActive, array_keys($table));
			if ($missing) {
				$problems[] = count($missing) . ' recorded entr' . (count($missing) === 1 ? 'y is' : 'ies are') . ' not in the live packet-filter table yet (a reload may still be running).';
			}
		}
		return array('alias_exists' => $hs['exists'], 'alias_ok' => $hs['exists'] && $hs['type'] === 'host',
		    'net_alias_exists' => $ns['exists'], 'rules_found' => $found, 'rules_expected' => $expected ?: 2,
		    'rules_disabled' => $disabled, 'config_addresses' => $cfg,
		    'table' => $table, 'only_in_firewall' => $onlyFw, 'only_in_record' => $onlyRec, 'problems' => $problems);
	}
}
